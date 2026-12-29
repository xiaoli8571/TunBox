//! Closing a connection after a reply while the peer may still be sending.

use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};

const LINGER_TIME: Duration = Duration::from_millis(500);
const LINGER_BYTES: u64 = 256 << 10;

/// Ends the write side of `io` and reads off what the peer still sends before the caller drops
/// it. Closing a socket with unread data resets the connection, and a Windows peer then loses a
/// reply it has received but not yet read (RFC 9112 section 9.6).
pub async fn linger<S: AsyncRead + AsyncWrite + Unpin + ?Sized>(io: &mut S) {
    let _ = tokio::time::timeout(LINGER_TIME, async {
        if io.shutdown().await.is_err() {
            return;
        }
        let mut rest = (&mut *io).take(LINGER_BYTES);
        let read = tokio::io::copy(&mut rest, &mut tokio::io::sink()).await;
        if matches!(read, Ok(LINGER_BYTES)) {
            // Closing now would reset at once; the peer keeps the rest of the time to read.
            std::future::pending::<()>().await;
        }
    })
    .await;
}

#[cfg(test)]
mod tests {
    use tokio::time::Instant;

    use super::*;

    #[tokio::test(start_paused = true)]
    async fn the_peer_reads_the_end_and_can_still_send_until_it_closes() {
        let (mut near, mut far) = tokio::io::duplex(1024);
        let start = Instant::now();
        let peer = async {
            let mut reply = Vec::new();
            far.read_to_end(&mut reply).await.unwrap();
            far.write_all(&[7; 4096]).await.unwrap();
            drop(far);
        };
        tokio::join!(linger(&mut near), peer);
        assert_eq!(start.elapsed(), Duration::ZERO);
    }

    #[tokio::test(start_paused = true)]
    async fn a_silent_peer_is_waited_for_no_longer_than_the_limit() {
        let (mut near, _far) = tokio::io::duplex(1024);
        let start = Instant::now();
        linger(&mut near).await;
        assert_eq!(start.elapsed(), LINGER_TIME);
    }

    #[tokio::test(start_paused = true)]
    async fn a_flooding_peer_is_read_up_to_the_allowance_and_then_waited_out() {
        const CHUNK: usize = 1024;
        let (mut near, mut far) = tokio::io::duplex(CHUNK);
        let start = Instant::now();
        let mut sent = 0;
        tokio::select! {
            () = linger(&mut near) => {}
            () = async {
                loop {
                    far.write_all(&[7; CHUNK]).await.unwrap();
                    sent += CHUNK;
                }
            } => {}
        }
        assert_eq!(start.elapsed(), LINGER_TIME);
        // The allowance, plus what fills the pipe once reading stops.
        assert_eq!(sent as u64, LINGER_BYTES + CHUNK as u64);
    }
}
