use std::io;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use concord_common::Refresh;
use concord_common::budget::{DEFAULT_RESOURCE_LIMIT, read_chunks_bounded};
use concord_common::stream_buffer::COPY_BUFFER_SIZE;
use concord_download::{FetchHead, Spilled};
use concord_platform::{HomeDir, ReplaceError};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};

const ETAG_DIR: &str = "etag-cache";

/// Held while one source's body is read, written or published. It holds the digest of the body
/// last published, which only the holder changes.
pub type CacheGate = tokio::sync::Mutex<Option<[u8; 32]>>;

pub type CacheGuard = tokio::sync::OwnedMutexGuard<Option<[u8; 32]>>;

/// A body to publish and, unless it was read from the source's own file, where it is cached.
pub enum Payload {
    Read(Vec<u8>),
    Downloaded(Spilled, PathBuf, Option<[u8; 32]>),
    SideLoad(Vec<u8>, PathBuf),
}

impl Payload {
    /// What tells bodies apart, so collision resistant: an equal one is not parsed again.
    pub fn sha256(&self) -> [u8; 32] {
        match self {
            Payload::Downloaded(spilled, ..) => spilled.sha256(),
            Payload::Read(bytes) | Payload::SideLoad(bytes, _) => Sha256::digest(bytes).into(),
        }
    }

    pub fn with_bytes<R>(&self, limit: u64, parse: impl FnOnce(&[u8]) -> R) -> io::Result<R> {
        match self {
            Payload::Downloaded(spilled, ..) => Ok(parse(&spilled.bytes_bounded(limit)?)),
            Payload::Read(bytes) | Payload::SideLoad(bytes, _) => Ok(parse(bytes)),
        }
    }
}

/// Writes the cache of a downloaded or side-loaded body and gives the gate back for publishing. A
/// download the file was read to hold only has its time set, as in mihomo's `Fetcher.loadBuf`.
pub async fn commit_cache(
    provider: &str,
    gate: CacheGuard,
    home: &Arc<HomeDir>,
    payload: Arc<Payload>,
) -> io::Result<CacheGuard> {
    if matches!(*payload, Payload::Read(_)) {
        return Ok(gate);
    }
    let home = home.clone();
    let (gate, written) = with_cache_gate(gate, move || match &*payload {
        Payload::Read(_) => Ok(()),
        Payload::Downloaded(spilled, dest, held) => {
            if *held == Some(spilled.sha256()) && home.touch(dest).is_ok() {
                return Ok(());
            }
            spilled.replace(&home, dest)
        }
        Payload::SideLoad(bytes, dest) => home.replace_atomic(dest, bytes),
    })
    .await
    .map_err(|err| {
        io::Error::other(format!(
            "cache commit task failed (disk state unknown): {err}"
        ))
    })?;
    match written {
        Ok(()) => {}
        Err(ReplaceError::Unsynced(err)) => {
            tracing::warn!("[Provider] {provider} cache replaced but directory sync failed: {err}")
        }
        Err(ReplaceError::Kept(err)) => return Err(err),
    }
    Ok(gate)
}

/// Keeps the gate in the blocking task until its I/O completes, including on cancellation.
pub async fn with_cache_gate<T: Send + 'static>(
    gate: CacheGuard,
    work: impl FnOnce() -> T + Send + 'static,
) -> Result<(CacheGuard, T), tokio::task::JoinError> {
    tokio::task::spawn_blocking(move || (gate, work())).await
}

/// True when a local cache file's modification time is older than `interval`.
pub fn is_stale(modified: Option<SystemTime>, interval: Duration) -> bool {
    modified
        .and_then(|at| at.elapsed().ok())
        .is_some_and(|age| age > interval)
}

/// Logs why a source's local file could not be used; one that does not exist yet says nothing.
pub fn warn_unusable_cache(provider: &str, path: &Path, err: &dyn std::error::Error) {
    let missing = err
        .source()
        .and_then(|source| source.downcast_ref::<io::Error>())
        .is_some_and(|source| source.kind() == io::ErrorKind::NotFound);
    if !missing {
        tracing::warn!(
            "[Provider] {provider} local cache unusable ({}): {err}",
            path.display()
        );
    }
}

fn file_digest(home: &HomeDir, path: &Path, limit: u64) -> Option<[u8; 32]> {
    let digest = home.open_read(path).and_then(|file| {
        let mut sha256 = Sha256::new();
        read_chunks_bounded(file, limit, COPY_BUFFER_SIZE, |chunk| sha256.update(chunk))?;
        Ok(sha256.finalize().into())
    });
    digest
        .inspect_err(|err| {
            if err.kind() != io::ErrorKind::NotFound {
                tracing::debug!("[Provider] {} not compared: {err}", path.display());
            }
        })
        .ok()
}

pub enum Response {
    NotModified,
    Body { body: Spilled, etag: Option<String> },
}

/// mihomo's `HTTPVehicle.Read` asks with `If-None-Match` only while the body its ETag was given for
/// is the one held; here that is the body in the file, not the one published.
#[derive(Clone)]
pub struct Revalidation {
    path: PathBuf,
    limit: u64,
    record: Option<PathBuf>,
    sent: Option<(String, [u8; 32])>,
}

impl Revalidation {
    /// Without `etag_support` nothing is asked or kept, but the file is still not rewritten.
    pub fn new(path: &Path, url: &str, limit: u64, etag_support: bool) -> Revalidation {
        let digest: [u8; 32] = Sha256::digest(url.as_bytes()).into();
        Revalidation {
            path: path.to_path_buf(),
            limit,
            record: etag_support.then(|| Path::new(ETAG_DIR).join(hex(&digest))),
            sent: None,
        }
    }

    pub async fn read(
        home: &Arc<HomeDir>,
        path: &Path,
        url: &str,
        limit: u64,
        etag_support: bool,
    ) -> Revalidation {
        let mut this = Revalidation::new(path, url, limit, etag_support);
        let Some(record) = this.record.clone() else {
            return this;
        };
        let (home, path) = (home.clone(), path.to_path_buf());
        let read = tokio::task::spawn_blocking(move || {
            let (sha256, etag) = recorded(&home, &record)?;
            let held = file_digest(&home, &path, limit)?;
            (hex(&held) == sha256).then_some((etag, held))
        });
        this.sent = read.await.ok().flatten();
        this
    }

    fn without_condition(&self) -> Revalidation {
        Revalidation {
            sent: None,
            ..self.clone()
        }
    }

    pub fn condition(&self, headers: &mut Vec<(String, String)>) {
        if let Some((etag, _)) = &self.sent {
            headers.retain(|(name, _)| !name.eq_ignore_ascii_case("if-none-match"));
            headers.push(("If-None-Match".to_string(), etag.clone()));
        }
    }

    /// `Err` carries a status that is neither a body nor the 304 this download asked for.
    pub fn answer(&self, head: &FetchHead, body: Spilled) -> Result<Response, u16> {
        if self.sent.is_some() && head.status == 304 {
            return Ok(Response::NotModified);
        }
        if !head.is_success() {
            return Err(head.status);
        }
        Ok(Response::Body {
            body,
            etag: head.header("etag").map(str::to_string),
        })
    }

    async fn held(&self, home: &Arc<HomeDir>) -> Option<[u8; 32]> {
        let (home, path, limit) = (home.clone(), self.path.clone(), self.limit);
        tokio::task::spawn_blocking(move || file_digest(&home, &path, limit))
            .await
            .ok()
            .flatten()
    }

    /// mihomo's `Fetcher.Update` over an `HTTPVehicle`. The file is read again before the gate is
    /// taken, and a 304 it no longer backs is followed by a download of the whole body.
    pub async fn run<E, Fetched, Loaded>(
        mut self,
        gate: &Arc<CacheGate>,
        home: &Arc<HomeDir>,
        download: impl Fn(Revalidation) -> Fetched,
        load: impl FnOnce(CacheGuard, Payload) -> Loaded,
        kept: impl FnOnce(),
        io_error: impl Fn(io::Error) -> E,
    ) -> Result<Refresh, E>
    where
        Fetched: Future<Output = Result<Response, E>>,
        Loaded: Future<Output = Result<Refresh, E>>,
    {
        loop {
            match download(self.clone()).await? {
                Response::Body { body, etag } => {
                    let held = self.held(home).await;
                    let payload = Payload::Downloaded(body, self.path.clone(), held);
                    let digest = payload.sha256();
                    let refresh = load(gate.clone().lock_owned().await, payload).await?;
                    self.remember(home, digest, etag).await;
                    return Ok(refresh);
                }
                Response::NotModified => {
                    if let Some(_gate) = self.keep(gate, home).await.map_err(&io_error)? {
                        kept();
                        return Ok(Refresh::Unchanged);
                    }
                    tracing::debug!(
                        "[Provider] {} not modified, but the file is not what was published",
                        self.path.display()
                    );
                    self = self.without_condition();
                }
            }
        }
    }

    async fn keep(
        &self,
        gate: &Arc<CacheGate>,
        home: &Arc<HomeDir>,
    ) -> io::Result<Option<CacheGuard>> {
        let Some((_, sent)) = self.sent else {
            return Ok(None);
        };
        if self.held(home).await != Some(sent) {
            return Ok(None);
        }
        let gate = gate.clone().lock_owned().await;
        if *gate != Some(sent) {
            return Ok(None);
        }
        let (home, path) = (home.clone(), self.path.clone());
        let (gate, touched) = with_cache_gate(gate, move || home.touch(&path))
            .await
            .map_err(io::Error::other)?;
        Ok(touched.is_ok().then_some(gate))
    }

    /// Keeps the ETag a loaded body came with, after it is published and outside the gate: a
    /// record counts only while the file holds the body it names.
    pub async fn remember(&self, home: &Arc<HomeDir>, sha256: [u8; 32], etag: Option<String>) {
        let Some(record) = self.record.clone() else {
            return;
        };
        let home = home.clone();
        let kept =
            tokio::task::spawn_blocking(move || match etag.filter(|etag| !etag.is_empty()) {
                Some(etag) => {
                    let text = json!({ "sha256": hex(&sha256), "etag": etag }).to_string();
                    home.write_private(&record, text.as_bytes())
                }
                None => match home.remove_file(&record) {
                    Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
                    removed => removed,
                },
            })
            .await;
        if let Ok(Err(err)) = kept {
            tracing::debug!("[Provider] ETag not kept: {err}");
        }
    }
}

fn recorded(home: &HomeDir, record: &Path) -> Option<(String, String)> {
    let bytes = home.read_bounded(record, DEFAULT_RESOURCE_LIMIT).ok()?;
    let value: Value = serde_json::from_slice(&bytes).ok()?;
    let field = |name| Some(value.get(name)?.as_str()?.to_string());
    Some((field("sha256")?, field("etag")?)).filter(|(_, etag)| !etag.is_empty())
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// A source's path under the home directory, refused in the core's own ETag records.
pub fn confine_source(home: &HomeDir, path: impl AsRef<Path>) -> io::Result<PathBuf> {
    let confined = home.confine(path)?;
    let relative = confined.strip_prefix(home.root()).unwrap_or(&confined);
    let reserved = relative
        .components()
        .find_map(|component| match component {
            Component::Normal(name) => Some(name),
            _ => None,
        })
        .is_some_and(|name| name.eq_ignore_ascii_case(ETAG_DIR));
    if reserved {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "the path is where the core keeps ETags",
        ));
    }
    Ok(confined)
}
