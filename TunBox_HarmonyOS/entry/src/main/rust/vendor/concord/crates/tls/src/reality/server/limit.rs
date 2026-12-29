use std::time::Duration;

use tokio::time::Instant;

/// Go's `RealityLimitFallback` (`reality.go:91-95`), one for each direction.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FallbackLimit {
    pub after_bytes: u64,
    pub bytes_per_sec: u64,
    pub burst_bytes_per_sec: u64,
}

/// Go's `rateLimitedConn` (`reality.go:137-170`) over a token bucket that starts full and may
/// owe: a read is charged once `after_bytes` are past, and the read that crosses it is not.
pub(crate) struct Limiter {
    after: u64,
    rate: f64,
    burst: f64,
    tokens: f64,
    filled: Instant,
}

impl Limiter {
    pub(crate) fn new(limit: &FallbackLimit) -> Option<Self> {
        if limit.bytes_per_sec == 0 {
            return None;
        }
        let burst = limit.burst_bytes_per_sec.max(limit.bytes_per_sec) as f64;
        Some(Self {
            after: limit.after_bytes,
            rate: limit.bytes_per_sec as f64,
            burst,
            tokens: burst,
            filled: Instant::now(),
        })
    }

    pub(crate) async fn charge(&mut self, read: usize) {
        if self.after > 0 {
            self.after = self.after.saturating_sub(read as u64);
            return;
        }
        let now = Instant::now();
        let refilled = now.duration_since(self.filled).as_secs_f64() * self.rate;
        self.tokens = (self.tokens + refilled).min(self.burst) - read as f64;
        self.filled = now;
        if self.tokens < 0.0 {
            tokio::time::sleep(Duration::from_secs_f64(-self.tokens / self.rate)).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn reads_are_free_until_after_bytes_are_past_and_the_crossing_one_too() {
        let limit = FallbackLimit {
            after_bytes: 100,
            bytes_per_sec: 1000,
            burst_bytes_per_sec: 0,
        };
        let mut limiter = Limiter::new(&limit).unwrap();
        let start = Instant::now();
        limiter.charge(60).await;
        limiter.charge(5000).await;
        assert_eq!(start.elapsed(), Duration::ZERO);
        limiter.charge(1000).await;
        assert_eq!(start.elapsed(), Duration::ZERO);
        limiter.charge(1500).await;
        assert_eq!(start.elapsed(), Duration::from_millis(1500));
    }

    #[tokio::test(start_paused = true)]
    async fn the_burst_sets_the_bucket_when_it_is_over_the_rate() {
        let limit = FallbackLimit {
            after_bytes: 0,
            bytes_per_sec: 1000,
            burst_bytes_per_sec: 4000,
        };
        let mut limiter = Limiter::new(&limit).unwrap();
        let start = Instant::now();
        limiter.charge(4000).await;
        assert_eq!(start.elapsed(), Duration::ZERO);
        limiter.charge(500).await;
        assert_eq!(start.elapsed(), Duration::from_millis(500));
    }

    #[tokio::test(start_paused = true)]
    async fn an_idle_bucket_holds_no_more_than_the_burst() {
        let limit = FallbackLimit {
            after_bytes: 0,
            bytes_per_sec: 1000,
            burst_bytes_per_sec: 0,
        };
        let mut limiter = Limiter::new(&limit).unwrap();
        limiter.charge(600).await;
        tokio::time::sleep(Duration::from_secs(60)).await;
        let start = Instant::now();
        limiter.charge(1000).await;
        assert_eq!(start.elapsed(), Duration::ZERO);
        limiter.charge(1).await;
        assert_eq!(start.elapsed(), Duration::from_millis(1));
    }

    #[test]
    fn no_rate_is_no_limit() {
        let limit = FallbackLimit {
            after_bytes: 10,
            bytes_per_sec: 0,
            burst_bytes_per_sec: 99,
        };
        assert!(Limiter::new(&limit).is_none());
    }
}
