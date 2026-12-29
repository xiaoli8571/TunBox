use std::time::Duration;

const MIN_BACKOFF: Duration = Duration::from_secs(10);
/// A GEO file the rules wait for retries up to mihomo's default `geo-update-interval`.
pub const GEO_RETRY_CAP: Duration = Duration::from_secs(24 * 3600);

/// The wait before the next fetch of a provider that has failed `failures` times, as mihomo's
/// resource fetcher backs off: from `min(10 s, interval)`, doubling, up to the interval. A
/// provider with `interval: 0` is not retried at all, as in mihomo, so callers skip it.
pub fn provider_backoff(failures: u32, interval: Duration) -> Duration {
    let min = MIN_BACKOFF.min(interval);
    min.saturating_mul(2u32.saturating_pow(failures))
        .min(interval)
}

/// What one initial-load attempt came to.
#[cfg(feature = "io")]
pub enum Attempt {
    Loaded,
    Retry,
    /// The load's owner is gone; nothing is left to load for.
    Gone,
}

/// Retries an initial load after each backoff until it loads. Cancellation interrupts
/// the wait, while an in-flight load keeps its caller's policy.
#[cfg(feature = "io")]
pub async fn retry_until_loaded<F>(
    interval: Duration,
    stop: &tokio_util::sync::CancellationToken,
    mut load: impl FnMut() -> F,
) -> bool
where
    F: Future<Output = Attempt> + Send,
{
    if interval.is_zero() {
        return false;
    }
    let mut failures = 0;
    loop {
        tokio::select! {
            () = stop.cancelled() => return false,
            () = tokio::time::sleep(provider_backoff(failures, interval)) => {}
        }
        match load().await {
            Attempt::Loaded => return true,
            Attempt::Gone => return false,
            Attempt::Retry => failures = failures.saturating_add(1),
        }
    }
}

/// Keeps a loaded resource fresh as mihomo's `Fetcher.pullLoop` does: the first pull is due
/// an interval after `updated_at`, at once without one and a whole interval away when it
/// lies ahead of the clock, with one at once before it when `force` is set, and each later
/// one an interval after the pull before it, or after the backoff while pulls fail. `pull`
/// answers how many pulls in a row have failed, or `None` once its owner is gone.
#[cfg(feature = "io")]
pub async fn keep_fresh<F>(
    interval: Duration,
    updated_at: Option<std::time::SystemTime>,
    force: bool,
    stop: &tokio_util::sync::CancellationToken,
    mut pull: impl FnMut() -> F,
) where
    F: Future<Output = Option<u32>> + Send,
{
    let mut wait = updated_at.map_or(Duration::ZERO, |at| {
        interval.saturating_sub(at.elapsed().unwrap_or_default())
    });
    let mut failures = if force { pull().await } else { Some(0) };
    while let Some(failed) = failures {
        if failed > 0 {
            wait = wait.min(provider_backoff(failed, interval));
        }
        tokio::select! {
            () = stop.cancelled() => return,
            () = tokio::time::sleep(wait) => {}
        }
        failures = pull().await;
        wait = interval;
    }
}

#[cfg(test)]
mod tests {
    #[cfg(feature = "io")]
    use std::time::SystemTime;

    use super::*;
    #[cfg(feature = "io")]
    use tokio_util::sync::CancellationToken;

    #[test]
    fn doubles_from_ten_seconds_up_to_the_interval() {
        let interval = Duration::from_secs(3600);
        let steps: Vec<u64> = (0..4)
            .map(|n| provider_backoff(n, interval).as_secs())
            .collect();
        assert_eq!(steps, [10, 20, 40, 80]);
        assert_eq!(provider_backoff(20, interval), interval);
        assert_eq!(
            provider_backoff(3, Duration::from_secs(5)),
            Duration::from_secs(5)
        );
    }

    #[test]
    fn a_day_long_interval_lets_a_dead_url_back_off_to_a_day() {
        let day = Duration::from_secs(86_400);
        assert_eq!(provider_backoff(40, day), day);
    }

    #[cfg(feature = "io")]
    #[tokio::test(start_paused = true)]
    async fn initial_load_retries_follow_the_backoff_until_success() {
        let stop = CancellationToken::new();
        let start = tokio::time::Instant::now();
        let mut waits = Vec::new();
        assert!(
            retry_until_loaded(Duration::from_secs(40), &stop, || {
                waits.push(start.elapsed().as_secs());
                std::future::ready(if waits.len() == 4 {
                    Attempt::Loaded
                } else {
                    Attempt::Retry
                })
            })
            .await
        );
        assert_eq!(waits, [10, 30, 70, 110]);
    }

    #[cfg(feature = "io")]
    #[tokio::test(start_paused = true)]
    async fn zero_interval_cancellation_and_owner_loss_end_initial_retries() {
        let stop = CancellationToken::new();
        let mut calls = 0;
        assert!(
            !retry_until_loaded(Duration::ZERO, &stop, || {
                calls += 1;
                std::future::ready(Attempt::Retry)
            })
            .await
        );
        assert_eq!(calls, 0);
        stop.cancel();
        assert!(
            !retry_until_loaded(Duration::from_secs(30), &stop, || {
                calls += 1;
                std::future::ready(Attempt::Retry)
            })
            .await
        );
        assert_eq!(calls, 0);
        let stop = CancellationToken::new();
        assert!(
            !retry_until_loaded(Duration::from_secs(30), &stop, || {
                calls += 1;
                std::future::ready(Attempt::Gone)
            })
            .await
        );
        assert_eq!(calls, 1);
    }

    /// The times `keep_fresh` pulled at, each pull answering the next of `outcomes`, for a
    /// resource updated `age` seconds ago.
    #[cfg(feature = "io")]
    async fn pulls(age: u64, force: bool, outcomes: &[Option<u32>]) -> Vec<u64> {
        let updated_at = SystemTime::now() - Duration::from_secs(age);
        pulls_since(Some(updated_at), force, outcomes).await
    }

    #[cfg(feature = "io")]
    async fn pulls_since(
        updated_at: Option<SystemTime>,
        force: bool,
        outcomes: &[Option<u32>],
    ) -> Vec<u64> {
        let stop = CancellationToken::new();
        let start = tokio::time::Instant::now();
        let mut at = Vec::new();
        keep_fresh(Duration::from_secs(3600), updated_at, force, &stop, || {
            // To the nearest second: the system clock moves while the paused one stands.
            at.push((start.elapsed() + Duration::from_millis(500)).as_secs());
            std::future::ready(outcomes[at.len() - 1])
        })
        .await;
        at
    }

    #[cfg(feature = "io")]
    #[tokio::test(start_paused = true)]
    async fn a_failed_pull_is_retried_after_the_backoff_and_a_loaded_one_after_the_interval() {
        let outcomes = [Some(0), Some(1), Some(2), Some(0), None];
        assert_eq!(
            pulls(600, false, &outcomes).await,
            [3000, 6600, 6620, 6660, 10260]
        );
    }

    #[cfg(feature = "io")]
    #[tokio::test(start_paused = true)]
    async fn a_forced_pull_runs_at_once_and_keeps_the_wait_the_age_left() {
        assert_eq!(pulls(600, true, &[Some(0), None]).await, [0, 3000]);
        assert_eq!(pulls(600, true, &[Some(1), None]).await, [0, 20]);
        assert_eq!(pulls(7200, true, &[Some(0), None]).await, [0, 0]);
        assert_eq!(pulls(3590, true, &[Some(1), None]).await, [0, 10]);
        assert_eq!(pulls(600, true, &[None]).await, [0]);
    }

    #[cfg(feature = "io")]
    #[tokio::test(start_paused = true)]
    async fn the_first_pull_is_timed_from_the_update_whatever_its_time() {
        assert_eq!(pulls(600, false, &[None]).await, [3000]);
        assert_eq!(pulls(7200, false, &[None]).await, [0]);
        assert_eq!(pulls_since(None, false, &[None]).await, [0]);
        let ahead = SystemTime::now() + Duration::from_secs(3600);
        assert_eq!(pulls_since(Some(ahead), false, &[None]).await, [3600]);
    }

    #[cfg(feature = "io")]
    #[tokio::test(start_paused = true)]
    async fn stopping_ends_the_wait_for_the_next_pull() {
        let stop = CancellationToken::new();
        let calls = std::cell::Cell::new(0);
        let fresh = keep_fresh(
            Duration::from_secs(30),
            Some(SystemTime::now()),
            false,
            &stop,
            || {
                calls.set(calls.get() + 1);
                std::future::ready(Some(0))
            },
        );
        tokio::pin!(fresh);
        tokio::select! {
            () = &mut fresh => panic!("ended before it was stopped"),
            () = tokio::time::sleep(Duration::from_secs(45)) => {}
        }
        stop.cancel();
        fresh.await;
        assert_eq!(calls.get(), 1);
    }
}
