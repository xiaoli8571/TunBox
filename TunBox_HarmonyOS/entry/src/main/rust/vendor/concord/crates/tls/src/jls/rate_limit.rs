use std::io;
use std::time::Duration;

use concord_common::BoxStream;
use tokio::io::{AsyncReadExt, AsyncWriteExt, ReadHalf, WriteHalf, split};
use tokio::time::{Instant, sleep_until};

/// `mihomo/transport/jls/jls.go:22-25`.
const BITS_PER_BYTE: u64 = 8;
const RATE_LIMIT_CYCLE: Duration = Duration::from_millis(10);
const MAX_RATE_LIMIT_BURST: usize = 64 * 1024;
const UNLIMITED_CHUNK: usize = 32 * 1024;

/// Burst size matching `newRateLimitedConn` (`transport/jls/jls.go:235-244`).
pub(crate) fn burst_bytes(rate_bps: u64) -> usize {
    if rate_bps == 0 {
        return UNLIMITED_CHUNK;
    }
    let cycles_per_sec =
        u64::try_from(1_000u128 / RATE_LIMIT_CYCLE.as_millis().max(1)).unwrap_or(100);
    let per_cycle = rate_bps / BITS_PER_BYTE / cycles_per_sec;
    let clamped = per_cycle.clamp(1, MAX_RATE_LIMIT_BURST as u64);
    usize::try_from(clamped).unwrap_or(MAX_RATE_LIMIT_BURST)
}

/// Replays `prefix` to `dest` and relays both directions, each paced on its own like
/// `relayFallback` (`transport/jls/jls.go:213-224`). The first I/O error drops both streams.
pub(crate) async fn relay_fallback(
    client: BoxStream,
    dest: BoxStream,
    prefix: Vec<u8>,
    rate_limit_bps: u64,
) -> io::Result<()> {
    let (mut client_r, mut client_w) = split(client);
    let (mut dest_r, mut dest_w) = split(dest);
    tokio::try_join!(
        copy_paced(&mut client_r, &mut dest_w, &prefix, rate_limit_bps),
        copy_paced(&mut dest_r, &mut client_w, &[], rate_limit_bps),
    )?;
    Ok(())
}

/// Copies in burst-sized writes, each waiting until the bytes before it have had their time at
/// `rate_bps` (`transport/jls/jls.go:304-336` `bitRateLimiter`); zero is unlimited.
async fn copy_paced(
    reader: &mut ReadHalf<BoxStream>,
    writer: &mut WriteHalf<BoxStream>,
    prefix: &[u8],
    rate_bps: u64,
) -> io::Result<()> {
    let mut buf = vec![0u8; burst_bytes(rate_bps)];
    let chunk = buf.len();
    let mut next = Instant::now();
    let mut pending = prefix;
    loop {
        for part in pending.chunks(chunk) {
            let bit_nanos = part.len() as u64 * BITS_PER_BYTE * 1_000_000_000;
            if let Some(nanos) = bit_nanos.checked_div(rate_bps) {
                let now = Instant::now();
                if next > now {
                    sleep_until(next).await;
                }
                next = next.max(now) + Duration::from_nanos(nanos);
            }
            writer.write_all(part).await?;
        }
        writer.flush().await?;
        let read = reader.read(&mut buf).await?;
        if read == 0 {
            break;
        }
        pending = buf.get(..read).unwrap_or_default();
    }
    let _ = writer.shutdown().await;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn burst_matches_mihomo_constants() {
        assert_eq!(burst_bytes(0), UNLIMITED_CHUNK);
        assert_eq!(burst_bytes(80), 1);
        assert_eq!(burst_bytes(800_000), 1000);
        assert_eq!(burst_bytes(1_000_000_000), MAX_RATE_LIMIT_BURST);
    }
}
