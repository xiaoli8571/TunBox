use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio_util::sync::CancellationToken;

use super::dest::REALITY_SIZE;
use super::limit::{FallbackLimit, Limiter};

/// Go's `io.Copy` buffer (`io/io.go:416-418`), which sets what one charge of a limit covers.
const COPY_BUFFER: usize = 32 * 1024;

/// The relay a connection falls back to (`reality.go:449`, `:567-572`): what `dest` has
/// sent goes to the client first and uncharged, then each direction is its own `io.Copy`,
/// which ends on its source's end or a failed write and passes no half close on. Done when
/// both are, or at once when `dest` ends before its first byte (`:461-466`).
pub(crate) async fn relay<CR, CW, DR, DW>(
    client: (&mut CR, &mut CW),
    dest: (&mut DR, &mut DW),
    saved: Vec<u8>,
    upload: &FallbackLimit,
    download: &FallbackLimit,
) where
    CR: AsyncRead + Unpin + ?Sized,
    CW: AsyncWrite + Unpin + ?Sized,
    DR: AsyncRead + Unpin + ?Sized,
    DW: AsyncWrite + Unpin + ?Sized,
{
    let (client_read, client_write) = client;
    let (dest_read, dest_write) = dest;
    let ended = CancellationToken::new();
    let down = answer(dest_read, client_write, saved, download, &ended);
    let up = forward(client_read, dest_write, upload, &ended);
    tokio::pin!(up, down);
    tokio::select! {
        () = &mut up => {
            down.await;
        }
        spoke = &mut down => {
            if spoke {
                up.await;
            }
        }
    }
}

/// `dest`'s half of [`relay`]; `false` when `dest` ended before it sent anything.
async fn answer<DR, CW>(
    dest: &mut DR,
    client: &mut CW,
    mut saved: Vec<u8>,
    download: &FallbackLimit,
    ended: &CancellationToken,
) -> bool
where
    DR: AsyncRead + Unpin + ?Sized,
    CW: AsyncWrite + Unpin + ?Sized,
{
    if saved.is_empty() {
        let mut first = vec![0; REALITY_SIZE];
        match dest.read(&mut first).await {
            Ok(read) if read > 0 => saved.extend(first.iter().take(read)),
            _ => return false,
        }
    }
    answer_prefixed(dest, client, &saved, download, ended).await;
    true
}

/// The tunnel closes mihomo's pipe when dest ends (`listener/inner/tcp.go:26`).
/// End an in-flight or subsequent upload write at the same point here.
pub(super) async fn answer_prefixed<DR, CW>(
    dest: &mut DR,
    client: &mut CW,
    saved: &[u8],
    download: &FallbackLimit,
    ended: &CancellationToken,
) where
    DR: AsyncRead + Unpin + ?Sized,
    CW: AsyncWrite + Unpin + ?Sized,
{
    let _ = client.write_all(saved).await;
    let _ = client.flush().await;
    copy(dest, client, Limiter::new(download), None).await;
    ended.cancel();
}

pub(super) async fn forward<CR, DW>(
    client: &mut CR,
    dest: &mut DW,
    upload: &FallbackLimit,
    ended: &CancellationToken,
) where
    CR: AsyncRead + Unpin + ?Sized,
    DW: AsyncWrite + Unpin + ?Sized,
{
    copy(client, dest, Limiter::new(upload), Some(ended)).await;
}

/// Go's `io.Copy` until `from` ends or a write fails, where a write fails once `ended`:
/// read, wait out the limit (`reality.go:143-153`), then write.
async fn copy<R, W>(
    from: &mut R,
    to: &mut W,
    mut limit: Option<Limiter>,
    ended: Option<&CancellationToken>,
) where
    R: AsyncRead + Unpin + ?Sized,
    W: AsyncWrite + Unpin + ?Sized,
{
    let mut buf = vec![0; COPY_BUFFER];
    loop {
        let read = match from.read(&mut buf).await {
            Ok(read) if read > 0 => read,
            _ => return,
        };
        if let Some(limit) = limit.as_mut() {
            limit.charge(read).await;
        }
        let chunk = buf.get(..read).unwrap_or_default();
        let write = async { to.write_all(chunk).await.is_ok() && to.flush().await.is_ok() };
        let written = match ended {
            None => write.await,
            Some(ended) => tokio::select! {
                biased;
                () = ended.cancelled() => false,
                written = write => written,
            },
        };
        if !written {
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use tokio::io::{DuplexStream, duplex, split};
    use tokio::time::{Instant, timeout};

    use super::*;

    const OPEN: FallbackLimit = FallbackLimit {
        after_bytes: 0,
        bytes_per_sec: 0,
        burst_bytes_per_sec: 0,
    };

    fn relayed(
        saved: &[u8],
        upload: FallbackLimit,
        download: FallbackLimit,
    ) -> (tokio::task::JoinHandle<()>, DuplexStream, DuplexStream) {
        let (client, far_client) = duplex(1 << 20);
        let (dest, far_dest) = duplex(1 << 20);
        let saved = saved.to_vec();
        let relay = tokio::spawn(async move {
            let (mut client_read, mut client_write) = split(client);
            let (mut dest_read, mut dest_write) = split(dest);
            relay(
                (&mut client_read, &mut client_write),
                (&mut dest_read, &mut dest_write),
                saved,
                &upload,
                &download,
            )
            .await;
        });
        (relay, far_client, far_dest)
    }

    async fn ended(relay: tokio::task::JoinHandle<()>) {
        let ended = timeout(Duration::from_secs(60), relay).await;
        ended.expect("relay left open").unwrap();
    }

    async fn read_some(stream: &mut DuplexStream, len: usize) -> Vec<u8> {
        let mut got = vec![0; len];
        stream.read_exact(&mut got).await.unwrap();
        got
    }

    #[tokio::test(start_paused = true)]
    async fn what_dest_sent_goes_first_then_both_ways_are_copied() {
        let (_relay, mut client, mut dest) = relayed(b"saved", OPEN, OPEN);
        assert_eq!(read_some(&mut client, 5).await, b"saved");
        client.write_all(b"up").await.unwrap();
        assert_eq!(read_some(&mut dest, 2).await, b"up");
        dest.write_all(b"down").await.unwrap();
        assert_eq!(read_some(&mut client, 4).await, b"down");
    }

    /// `reality.go:577-578`: nothing passes `dest`'s end on until the client's side ends too.
    #[tokio::test(start_paused = true)]
    async fn a_client_sees_no_end_from_a_dest_that_closed_until_it_writes() {
        let (relay, mut client, mut dest) = relayed(b"", OPEN, OPEN);
        dest.write_all(b"reply").await.unwrap();
        drop(dest);
        assert_eq!(read_some(&mut client, 5).await, b"reply");
        let mut more = [0; 1];
        let waited = timeout(Duration::from_secs(3600), client.read(&mut more)).await;
        assert!(waited.is_err(), "the client saw dest's end");
        client.write_all(b"x").await.unwrap();
        ended(relay).await;
        assert_eq!(client.read(&mut more).await.unwrap(), 0);
    }

    /// A dest that ended but whose writes still succeed, as a TCP peer's do until its reset.
    #[tokio::test(start_paused = true)]
    async fn what_the_client_sends_after_dest_ended_ends_the_relay() {
        let (client, mut far_client) = duplex(1 << 16);
        let (mut client_read, mut client_write) = split(client);
        let mut dest_read: &[u8] = b"reply";
        let mut dest_write = tokio::io::sink();
        let relay = relay(
            (&mut client_read, &mut client_write),
            (&mut dest_read, &mut dest_write),
            Vec::new(),
            &OPEN,
            &OPEN,
        );
        let talk = async {
            assert_eq!(read_some(&mut far_client, 5).await, b"reply");
            far_client.write_all(b"x").await.unwrap();
        };
        let finished = timeout(Duration::from_secs(60), async { tokio::join!(relay, talk) });
        finished.await.expect("relay left open");
    }

    /// mihomo's write into the closed pipe fails once the limit's wait is over.
    #[tokio::test(start_paused = true)]
    async fn a_dest_that_ends_while_the_upload_waits_ends_the_relay_when_the_wait_does() {
        let upload = FallbackLimit {
            after_bytes: 0,
            bytes_per_sec: 1000,
            burst_bytes_per_sec: 0,
        };
        let (client, mut far_client) = duplex(1 << 16);
        let (mut client_read, mut client_write) = split(client);
        let (dest, mut far_dest) = duplex(1 << 16);
        let mut dest_read = split(dest).0;
        let mut dest_write = tokio::io::sink();
        let start = Instant::now();
        let relay = relay(
            (&mut client_read, &mut client_write),
            (&mut dest_read, &mut dest_write),
            Vec::new(),
            &upload,
            &OPEN,
        );
        let talk = async {
            far_dest.write_all(b"reply").await.unwrap();
            assert_eq!(read_some(&mut far_client, 5).await, b"reply");
            far_client.write_all(&[0; 1500]).await.unwrap();
            tokio::time::sleep(Duration::from_millis(100)).await;
            drop(far_dest);
        };
        let finished = timeout(Duration::from_secs(60), async { tokio::join!(relay, talk) });
        finished.await.expect("relay left open");
        assert_eq!(start.elapsed(), Duration::from_millis(500));
    }

    /// A dest that stopped reading and then ended: mihomo's blocked write into the pipe
    /// fails on `remoteDone` (`common/net/deadline/pipe_sing.go:127-138`).
    #[tokio::test(start_paused = true)]
    async fn a_write_blocked_on_a_dest_that_stopped_reading_ends_when_dest_does() {
        let (client, mut far_client) = duplex(1 << 16);
        let (mut client_read, mut client_write) = split(client);
        let (dest, mut far_dest) = duplex(1 << 10);
        let (mut dest_read, mut dest_write) = split(dest);
        let start = Instant::now();
        let relay = relay(
            (&mut client_read, &mut client_write),
            (&mut dest_read, &mut dest_write),
            Vec::new(),
            &OPEN,
            &OPEN,
        );
        let talk = async {
            far_dest.write_all(b"reply").await.unwrap();
            assert_eq!(read_some(&mut far_client, 5).await, b"reply");
            far_client.write_all(&[0; 8000]).await.unwrap();
            tokio::time::sleep(Duration::from_millis(100)).await;
            far_dest.shutdown().await.unwrap();
            far_dest
        };
        let finished = timeout(Duration::from_secs(60), async { tokio::join!(relay, talk) });
        let ((), far_dest) = finished.await.expect("relay left open");
        assert_eq!(start.elapsed(), Duration::from_millis(100));
        drop(far_dest);
    }

    #[tokio::test(start_paused = true)]
    async fn a_dest_that_ends_before_its_first_byte_ends_the_relay_at_once() {
        let (relay, mut client, dest) = relayed(b"", OPEN, OPEN);
        drop(dest);
        ended(relay).await;
        let mut more = [0; 1];
        assert_eq!(client.read(&mut more).await.unwrap(), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn a_client_that_ends_leaves_dest_to_finish_its_answer() {
        let (relay, mut client, mut dest) = relayed(b"hi", OPEN, OPEN);
        client.shutdown().await.unwrap();
        assert_eq!(read_some(&mut client, 2).await, b"hi");
        dest.write_all(b"late").await.unwrap();
        assert_eq!(read_some(&mut client, 4).await, b"late");
        drop(dest);
        ended(relay).await;
    }

    #[tokio::test(start_paused = true)]
    async fn each_way_is_charged_to_its_own_limit_past_the_saved_bytes() {
        let download = FallbackLimit {
            after_bytes: 0,
            bytes_per_sec: 1000,
            burst_bytes_per_sec: 0,
        };
        let (_relay, mut client, mut dest) = relayed(&[7; 5000], OPEN, download);
        let start = Instant::now();
        assert_eq!(read_some(&mut client, 5000).await, [7; 5000]);
        assert_eq!(start.elapsed(), Duration::ZERO);
        dest.write_all(&[8; 1000]).await.unwrap();
        read_some(&mut client, 1000).await;
        assert_eq!(start.elapsed(), Duration::ZERO);
        dest.write_all(&[9; 2000]).await.unwrap();
        read_some(&mut client, 2000).await;
        assert_eq!(start.elapsed(), Duration::from_secs(2));
        client.write_all(&[1; 30_000]).await.unwrap();
        read_some(&mut dest, 30_000).await;
        assert_eq!(start.elapsed(), Duration::from_secs(2));
    }
}
