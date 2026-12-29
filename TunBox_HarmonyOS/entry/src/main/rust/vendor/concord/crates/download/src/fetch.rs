use std::io::{self, Seek as _};
use std::path::Path;
use std::pin::Pin;
use std::task::{Context, Poll, ready};
use std::time::Duration;

use async_trait::async_trait;
use concord_common::budget::{BudgetExceeded, ByteBudget};
use concord_platform::mmap::MappedFile;
use concord_platform::{HomeDir, ReplaceError};
use sha2::{Digest as _, Sha256};
use tokio::io::{AsyncWrite, AsyncWriteExt};

use crate::error::FetchError;

pub struct FetchRequest {
    pub url: String,
    pub headers: Vec<(String, String)>,
    pub via_proxy: Option<String>,
    /// The most bytes accepted, off the wire and again after gunzip.
    pub limit: u64,
    pub timeout: Duration,
}

pub struct FetchHead {
    pub status: u16,
    pub headers: Vec<(String, String)>,
}

impl FetchHead {
    pub fn is_success(&self) -> bool {
        (200..=299).contains(&self.status)
    }

    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }
}

/// Streams remote HTTP resources; a body longer than [`FetchRequest::limit`] on the wire is an
/// error, and [`download_spilled`] holds the decoded body to the same limit.
#[async_trait]
pub trait Fetcher: Send + Sync {
    /// Streams the decoded response body into `sink` as it arrives, whatever the status.
    async fn get_into(
        &self,
        request: FetchRequest,
        sink: &mut (dyn AsyncWrite + Send + Unpin),
    ) -> Result<FetchHead, FetchError>;
}

/// Read-only seekable view of a [`Spilled`] temporary file; prevents callers from mutating
/// the underlying descriptor.
pub struct SpilledReader<'a>(&'a std::fs::File);

impl io::Read for SpilledReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.0.read(buf)
    }
}

impl io::Seek for SpilledReader<'_> {
    fn seek(&mut self, pos: io::SeekFrom) -> io::Result<u64> {
        self.0.seek(pos)
    }
}

/// A downloaded body written to an unnamed temporary file as it arrived, digested on the way so
/// that a large resource is never held twice in memory.
pub struct Spilled {
    file: std::fs::File,
    len: u64,
    sha256: [u8; 32],
}

impl Spilled {
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub fn len(&self) -> u64 {
        self.len
    }

    pub fn sha256(&self) -> [u8; 32] {
        self.sha256
    }

    /// Rewinds and returns a read-only seekable reader for streaming decoders such as `GeoSite.dat`.
    pub fn reader(&self) -> io::Result<SpilledReader<'_>> {
        (&self.file).rewind()?;
        Ok(SpilledReader(&self.file))
    }

    /// Maps the spilled body read-only (bounded heap read on Windows), refusing files over `limit`.
    pub fn bytes_bounded(&self, limit: u64) -> io::Result<MappedFile> {
        MappedFile::from_file_bounded(&self.file, limit)
    }

    /// Copies the spilled body atomically into `path`, distinguishing pre-rename failures
    /// ([`ReplaceError::Kept`]) from post-rename parent-directory sync failures
    /// ([`ReplaceError::Unsynced`]).
    pub fn replace(&self, home: &HomeDir, path: impl AsRef<Path>) -> Result<(), ReplaceError> {
        (&self.file).rewind().map_err(ReplaceError::Kept)?;
        home.replace_atomic_with(path, |out| io::copy(&mut &self.file, out).map(drop))
    }

    /// Copies the spilled body atomically into `path` via [`HomeDir::replace_atomic_with`].
    pub fn store(&self, home: &HomeDir, path: impl AsRef<Path>) -> io::Result<()> {
        Ok(self.replace(home, path)?)
    }
}

struct SpillSink {
    file: tokio::fs::File,
    budget: ByteBudget,
    sha256: Sha256,
}

impl AsyncWrite for SpillSink {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if let Err(err) = this.budget.check_write(buf.len()) {
            return Poll::Ready(Err(err.into_io()));
        }
        let written = ready!(Pin::new(&mut this.file).poll_write(cx, buf))?;
        let slice = buf.get(..written).unwrap_or_default();
        this.budget
            .charge_usize(written)
            .map_err(BudgetExceeded::into_io)?;
        this.sha256.update(slice);
        Poll::Ready(Ok(written))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().file).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().file).poll_shutdown(cx)
    }
}

/// Streams a resource through `fetcher` into an unnamed temporary file under `dir`, enforcing
/// `request.limit` on the decoded body at the disk sink.
pub async fn download_spilled(
    fetcher: &dyn Fetcher,
    request: FetchRequest,
    home: &HomeDir,
    dir: &Path,
) -> Result<(FetchHead, Spilled), FetchError> {
    let limit = request.limit;
    let file = home.create_temp_file(dir).map_err(FetchError::from_io)?;
    let mut sink = SpillSink {
        file: tokio::fs::File::from_std(file),
        budget: ByteBudget::new(limit),
        sha256: Sha256::new(),
    };
    let written = match fetcher.get_into(request, &mut sink).await {
        Ok(head) => sink
            .flush()
            .await
            .map(|()| head)
            .map_err(FetchError::from_io),
        Err(err) => Err(err),
    };
    // Taking the file back waits for a write still running with its handle: Windows removes the
    // delete-on-close entry of a failed download only once that handle is closed.
    let mut file = sink.file.into_std().await;
    let head = written?;
    let len = sink.budget.used();
    file.rewind().map_err(FetchError::from_io)?;
    Ok((
        head,
        Spilled {
            file,
            len,
            sha256: sink.sha256.finalize().into(),
        },
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    struct RawFetcher(Vec<u8>);

    #[async_trait]
    impl Fetcher for RawFetcher {
        async fn get_into(
            &self,
            _request: FetchRequest,
            sink: &mut (dyn AsyncWrite + Send + Unpin),
        ) -> Result<FetchHead, FetchError> {
            sink.write_all(&self.0).await.map_err(FetchError::from_io)?;
            Ok(FetchHead {
                status: 200,
                headers: Vec::new(),
            })
        }
    }

    #[tokio::test]
    async fn download_spilled_enforces_disk_sink_budget_and_hashes_stream() {
        let dir = tempfile::tempdir().unwrap();
        let home = HomeDir::new(dir.path());
        let ok_fetcher = RawFetcher(b"hello world".to_vec());
        let (head, spilled) = download_spilled(
            &ok_fetcher,
            FetchRequest {
                url: "http://example.test/a".into(),
                headers: Vec::new(),
                via_proxy: None,
                limit: 11,
                timeout: Duration::from_secs(5),
            },
            &home,
            home.root(),
        )
        .await
        .unwrap();
        assert_eq!(head.status, 200);
        assert!(!spilled.is_empty());
        assert_eq!(
            spilled.sha256(),
            <[u8; 32]>::from(Sha256::digest(b"hello world"))
        );
        assert_eq!(&*spilled.bytes_bounded(11).unwrap(), b"hello world");

        let over = download_spilled(
            &ok_fetcher,
            FetchRequest {
                url: "http://example.test/a".into(),
                headers: Vec::new(),
                via_proxy: None,
                limit: 10,
                timeout: Duration::from_secs(5),
            },
            &home,
            home.root(),
        )
        .await
        .err()
        .unwrap();
        let text = over.to_string();
        assert!(text.contains("length limit exceeded"), "{over}");
        assert!(text.contains("10"), "{over}");
        let exceeded = std::error::Error::source(&over)
            .and_then(|src| src.downcast_ref::<BudgetExceeded>())
            .expect("BudgetExceeded source");
        assert_eq!(exceeded.limit, 10);
    }

    #[test]
    fn a_failed_download_closes_its_spill_before_returning() {
        struct Overrun;

        #[async_trait]
        impl Fetcher for Overrun {
            async fn get_into(
                &self,
                _: FetchRequest,
                sink: &mut (dyn AsyncWrite + Send + Unpin),
            ) -> Result<FetchHead, FetchError> {
                sink.write_all(b"abcd").await.map_err(FetchError::from_io)?;
                sink.write_all(b"efgh").await.map_err(FetchError::from_io)?;
                Ok(FetchHead {
                    status: 200,
                    headers: Vec::new(),
                })
            }
        }

        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .max_blocking_threads(1)
            .build()
            .unwrap();
        runtime.block_on(async {
            let dir = tempfile::tempdir().unwrap();
            let home = HomeDir::new(dir.path());
            let path = dir.path().to_path_buf();
            // Holding the only blocking thread keeps the spill's first write queued with its file.
            let (release, held) = std::sync::mpsc::channel::<()>();
            let blocker = tokio::task::spawn_blocking(move || held.recv());
            let download = tokio::spawn(async move {
                let request = FetchRequest {
                    url: "https://example.test/".into(),
                    headers: Vec::new(),
                    via_proxy: None,
                    limit: 4,
                    timeout: Duration::from_secs(5),
                };
                let refused = download_spilled(&Overrun, request, &home, home.root())
                    .await
                    .err()
                    .and_then(|err| {
                        std::error::Error::source(&err)
                            .and_then(|src| src.downcast_ref::<BudgetExceeded>())
                            .map(|exceeded| exceeded.limit)
                    });
                (refused, path.read_dir().unwrap().count())
            });
            tokio::time::sleep(Duration::from_millis(100)).await;
            release.send(()).unwrap();
            let (refused, left) = download.await.unwrap();
            blocker.await.unwrap().unwrap();
            assert_eq!(refused, Some(4), "the second write must be the one refused");
            assert_eq!(left, 0, "the spill outlived its failed download");
        });
    }

    #[tokio::test]
    async fn cancelling_a_partial_download_drops_the_fetch_and_cleans_the_spill() {
        use tokio::sync::Notify;
        use tokio_util::sync::CancellationToken;

        struct Partial {
            flushed: Notify,
            dropped: CancellationToken,
        }

        #[async_trait]
        impl Fetcher for Partial {
            async fn get_into(
                &self,
                _: FetchRequest,
                sink: &mut (dyn AsyncWrite + Send + Unpin),
            ) -> Result<FetchHead, FetchError> {
                let _guard = self.dropped.clone().drop_guard();
                sink.write_all(b"partial").await.unwrap();
                sink.flush().await.unwrap();
                self.flushed.notify_one();
                std::future::pending().await
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let home = HomeDir::new(dir.path());
        let fetcher = Partial {
            flushed: Notify::new(),
            dropped: CancellationToken::new(),
        };
        let request = FetchRequest {
            url: "https://example.test/".into(),
            headers: Vec::new(),
            via_proxy: None,
            limit: 10,
            timeout: Duration::from_secs(5),
        };
        tokio::select! {
            _ = download_spilled(&fetcher, request, &home, home.root()) => panic!("unexpected completion"),
            _ = fetcher.flushed.notified() => {}
        }
        assert!(fetcher.dropped.is_cancelled());
        assert!(dir.path().read_dir().unwrap().next().is_none());
    }
}
