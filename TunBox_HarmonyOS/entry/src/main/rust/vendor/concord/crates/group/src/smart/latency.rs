use std::sync::Arc;
use std::time::Duration;

use super::{SITE_TTL, Settings, Stamp};
use crate::health::Delays;

pub(super) fn ranked_delay(delays: Delays, tolerance: u16) -> u16 {
    let measured = |ms: u16| Delay::measured(Duration::from_millis(ms.into()));
    if measured(delays.third_slowest).slow(measured(delays.low_median), tolerance) {
        delays.median.max(delays.third_slowest)
    } else {
        delays.median
    }
}

#[derive(Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord)]
struct Delay(u64);

impl Delay {
    fn measured(elapsed: Duration) -> Self {
        Self(u64::try_from(elapsed.as_nanos()).unwrap_or(u64::MAX))
    }

    fn millis(self) -> f64 {
        self.0 as f64 / 1_000_000.0
    }

    fn slow(self, reference: Self, tolerance: u16) -> bool {
        // The first RFC 6298 estimate is R + 4(R/2). Compare before rounding to milliseconds.
        reference.0 != 0
            && self.0 > reference.0.saturating_mul(3)
            && self.0 - reference.0 > u64::from(tolerance) * 1_000_000
    }
}

pub(super) struct SlowDials {
    members: u64,
    site: Arc<str>,
    last: Delay,
    at: Stamp,
    confirmed: Option<(Delay, Stamp)>,
}

impl SlowDials {
    fn observe(
        slot: &mut Option<Box<Self>>,
        now: Stamp,
        site: &Arc<str>,
        members: u64,
        delay: Delay,
        interval: Duration,
    ) -> bool {
        let Some(last) = slot
            .as_mut()
            .filter(|last| last.members == members && now.since(&last.at) < interval)
        else {
            *slot = Some(Box::new(Self {
                members,
                site: site.clone(),
                last: delay,
                at: now,
                confirmed: None,
            }));
            return false;
        };
        let independent = last.site != *site;
        if independent {
            last.confirmed = Some((delay.min(last.last), now));
            last.site = site.clone();
        }
        last.at = now;
        last.last = delay;
        independent
    }

    pub fn floor(
        &self,
        members: Option<u64>,
        now: Stamp,
        interval: Duration,
    ) -> Option<(f64, Duration)> {
        let (delay, confirmed) = self.confirmed?;
        let age = now.since(&confirmed);
        (Some(self.members) == members && age < interval).then(|| (delay.millis(), interval - age))
    }
}

const TAIL_WINDOW: u32 = 10;
const DIAL_SPIKES: usize = 2;
// A site's own server is slow now and then whichever member carries it, which a reply includes and a dial
// through most protocols does not.
const REPLY_SPIKES: usize = 3;

struct Spike {
    site: Arc<str>,
    delay: Delay,
    sample: u32,
    at: Stamp,
}

/// The newest samples of one measure that were slow both against the member's tests and against the best
/// their own site has had through it, one per site.
struct Tail<const N: usize> {
    samples: u32,
    spikes: [Option<Spike>; N],
}

impl<const N: usize> Default for Tail<N> {
    fn default() -> Self {
        Self {
            samples: 0,
            spikes: std::array::from_fn(|_| None),
        }
    }
}

impl<const N: usize> Tail<N> {
    fn observe(&mut self, spike: Option<(&Arc<str>, Delay, Stamp)>) -> bool {
        let before = self.confirmed().is_some();
        let spiked = spike.is_some();
        self.samples = self.samples.wrapping_add(1);
        for slot in &mut self.spikes {
            if slot
                .as_ref()
                .is_some_and(|s| self.samples.wrapping_sub(s.sample) >= TAIL_WINDOW)
            {
                *slot = None;
            }
        }
        if let Some((site, delay, at)) = spike {
            let sample = self.samples;
            let slot = match self
                .spikes
                .iter()
                .position(|s| s.as_ref().is_some_and(|s| s.site == *site))
            {
                Some(held) => self.spikes.get_mut(held),
                None => self.spikes.iter_mut().max_by_key(|s| {
                    s.as_ref()
                        .map_or(u32::MAX, |s| sample.wrapping_sub(s.sample))
                }),
            };
            if let Some(slot) = slot {
                *slot = Some(Spike {
                    site: site.clone(),
                    delay,
                    sample,
                    at,
                });
            }
        }
        spiked || before != self.confirmed().is_some()
    }

    fn confirmed(&self) -> Option<(Delay, Stamp)> {
        let mut spikes = self.spikes.iter();
        let first = spikes.next()?.as_ref()?;
        let mut confirmed = (first.delay, first.at);
        for spike in spikes {
            let spike = spike.as_ref()?;
            confirmed.0 = confirmed.0.min(spike.delay);
            if spike.at.since(&confirmed.1).is_zero() {
                confirmed.1 = spike.at;
            }
        }
        Some(confirmed)
    }

    fn floor(&self, now: Stamp, interval: Duration) -> Option<(f64, Duration)> {
        let (delay, oldest) = self.confirmed()?;
        let age = now.since(&oldest);
        (age < interval).then(|| (delay.millis(), interval - age))
    }
}

#[derive(Default)]
struct Spikes {
    dial: Tail<DIAL_SPIKES>,
    reply: Tail<REPLY_SPIKES>,
}

/// A member's slow tail. The spike record is allocated by the first slow sample, so a healthy member holds
/// only the count.
#[derive(Default)]
pub(super) struct Tails {
    members: Option<u64>,
    usual_dials: u32,
    spikes: Option<Box<Spikes>>,
}

impl Tails {
    fn among(&mut self, members: u64) -> &mut Self {
        if self.members != Some(members) {
            *self = Self {
                members: Some(members),
                ..Self::default()
            };
        }
        self
    }

    fn observe<const N: usize>(
        &mut self,
        spike: Option<(&Arc<str>, Delay, Stamp)>,
        tail: impl FnOnce(&mut Spikes) -> &mut Tail<N>,
    ) -> bool {
        if spike.is_none() && self.spikes.is_none() {
            return false;
        }
        tail(self.spikes.get_or_insert_default()).observe(spike)
    }

    /// Takes one dial through the member into its window and its run of usual dials, with what the
    /// dial's site could say about it.
    pub fn dialed(
        &mut self,
        members: Option<u64>,
        now: Stamp,
        sample: Option<(&Arc<str>, Evidence)>,
    ) -> bool {
        if let Some(members) = members {
            self.among(members);
        }
        let usual = sample.is_some_and(|(_, evidence)| evidence.usual);
        self.count_dial(usual) | self.observe(spike(now, sample), |spikes| &mut spikes.dial)
    }

    pub fn replied(
        &mut self,
        members: Option<u64>,
        now: Stamp,
        sample: Option<(&Arc<str>, Evidence)>,
    ) -> bool {
        if let Some(members) = members {
            self.among(members);
        }
        self.observe(spike(now, sample), |spikes| &mut spikes.reply)
    }

    fn count_dial(&mut self, usual: bool) -> bool {
        let vouched = self.vouches();
        self.usual_dials = if usual {
            self.usual_dials.saturating_add(1)
        } else {
            0
        };
        vouched != self.vouches()
    }

    fn vouches(&self) -> bool {
        self.usual_dials >= TAIL_WINDOW
    }

    pub fn outweighs_tests(&self, members: Option<u64>) -> bool {
        self.members.is_some() && self.members == members && self.vouches()
    }

    pub fn floor(
        &self,
        members: Option<u64>,
        now: Stamp,
        interval: Duration,
    ) -> Option<(f64, Duration)> {
        let spikes = self.spikes.as_deref()?;
        if self.members != members {
            return None;
        }
        higher(
            spikes.dial.floor(now, interval),
            spikes.reply.floor(now, interval),
        )
    }
}

fn spike(now: Stamp, sample: Option<(&Arc<str>, Evidence)>) -> Option<(&Arc<str>, Delay, Stamp)> {
    let (site, evidence) = sample?;
    Some((site, evidence.spike?, now))
}

/// What a site's learning can say about one dial or first reply through its member.
#[derive(Clone, Copy)]
pub(super) struct Evidence {
    usual: bool,
    spike: Option<Delay>,
}

pub(super) fn higher(
    a: Option<(f64, Duration)>,
    b: Option<(f64, Duration)>,
) -> Option<(f64, Duration)> {
    match (a, b) {
        (Some(a), Some(b)) => Some(if b.0 > a.0 { b } else { a }),
        (a, b) => a.or(b),
    }
}

fn is_slow_for(baseline: Option<Delay>, delay: Delay, tolerance: u16) -> bool {
    baseline.is_some_and(|best| delay.slow(best, tolerance))
}

#[derive(Clone, Copy, PartialEq)]
enum Measure {
    Dial,
    Reply,
}

#[derive(Default)]
struct History {
    best: Delay,
    last_slow: Delay,
    pair: Delay,
}

impl History {
    fn add(&mut self, delay: Delay, tolerance: u16) {
        if delay.0 != 0 && (self.best.0 == 0 || delay < self.best) {
            self.best = delay;
        }
        let slow = if delay.slow(self.best, tolerance) {
            delay
        } else {
            Delay::default()
        };
        self.pair = self.last_slow.min(slow);
        self.last_slow = slow;
    }
}

#[derive(Clone, Copy)]
pub(super) struct Trial {
    measure: Measure,
    reference: Delay,
}

enum Phase {
    Watching { dial: History, reply: History },
    Trying(Trial),
}

pub(super) struct SiteLatency {
    members: u64,
    since: Stamp,
    first_flow: u64,
    pub probe_ms: Option<u16>,
    phase: Phase,
}

impl SiteLatency {
    pub fn new(members: u64, now: Stamp, first_flow: u64, trial: Option<Trial>) -> Self {
        Self {
            members,
            since: now,
            first_flow,
            probe_ms: None,
            phase: trial.map_or_else(Self::watch, Phase::Trying),
        }
    }

    fn watch() -> Phase {
        Phase::Watching {
            dial: History::default(),
            reply: History::default(),
        }
    }

    pub fn current(&self, members: Option<u64>, now: Stamp) -> bool {
        Some(self.members) == members && now.since(&self.since) < SITE_TTL
    }

    pub fn accepts(&self, id: u64, members: Option<u64>, now: Stamp) -> bool {
        id >= self.first_flow && self.current(members, now)
    }

    pub fn dial(
        &mut self,
        now: Stamp,
        site: &Arc<str>,
        elapsed: Duration,
        slot: &mut Option<Box<SlowDials>>,
        settings: &Settings,
    ) -> (Evidence, bool) {
        let delay = Delay::measured(elapsed);
        let baseline = self.observe(Measure::Dial, delay, settings.tolerance_ms);
        let slow = self.slow_against_tests(delay, settings.tolerance_ms);
        let spike = slow == Some(true) && is_slow_for(baseline, delay, settings.tolerance_ms);
        let evidence = Evidence {
            usual: slow == Some(false),
            spike: spike.then_some(delay),
        };
        let floor_changed = match slow {
            Some(true) => {
                SlowDials::observe(slot, now, site, self.members, delay, settings.half_life)
            }
            Some(false) => slot.take().is_some_and(|dials| {
                dials
                    .floor(Some(self.members), now, settings.half_life)
                    .is_some()
            }),
            None => false,
        };
        (evidence, floor_changed)
    }

    pub fn reply(&mut self, elapsed: Duration, tolerance: u16) -> Evidence {
        let delay = Delay::measured(elapsed);
        let baseline = self.observe(Measure::Reply, delay, tolerance);
        let slow = self.slow_against_tests(delay, tolerance);
        let spike = slow == Some(true) && is_slow_for(baseline, delay, tolerance);
        Evidence {
            usual: slow == Some(false),
            spike: spike.then_some(delay),
        }
    }

    /// `None` while the member has no test result to compare with.
    fn slow_against_tests(&self, delay: Delay, tolerance: u16) -> Option<bool> {
        let tests = Delay::measured(Duration::from_millis(self.probe_ms?.into()));
        Some(delay.slow(tests, tolerance))
    }

    /// Returns the best the bound member had measured here before this sample. A trial's reference is
    /// another member's time and only decides whether the trial is over.
    fn observe(&mut self, measure: Measure, delay: Delay, tolerance: u16) -> Option<Delay> {
        if let Phase::Trying(trial) = self.phase {
            if trial.measure != measure || delay.slow(trial.reference, tolerance) {
                return None;
            }
            self.phase = Self::watch();
        }
        let Phase::Watching { dial, reply } = &mut self.phase else {
            return None;
        };
        let history = match measure {
            Measure::Dial => dial,
            Measure::Reply => reply,
        };
        let best = (history.best.0 != 0).then_some(history.best);
        history.add(delay, tolerance);
        best
    }

    pub fn slowdown(&self, members: Option<u64>, now: Stamp) -> Option<(Trial, f64)> {
        let Phase::Watching { dial, reply } = &self.phase else {
            return None;
        };
        let (measure, history) = if dial.pair > reply.pair {
            (Measure::Dial, dial)
        } else {
            (Measure::Reply, reply)
        };
        if history.pair.0 == 0 || !self.current(members, now) {
            return None;
        }
        Some((
            Trial {
                measure,
                reference: history.best,
            },
            history.pair.millis(),
        ))
    }
}

#[cfg(test)]
mod fixtures {
    use std::time::Duration;

    use super::{Delay, Measure, Tails, Trial};

    impl Tails {
        pub fn holds_spikes(&self) -> bool {
            self.spikes.is_some()
        }
    }

    impl Trial {
        pub fn from_slow_dials(reference: Duration) -> Self {
            Self {
                measure: Measure::Dial,
                reference: Delay::measured(reference),
            }
        }

        pub fn from_slow_replies(reference: Duration) -> Self {
            Self {
                measure: Measure::Reply,
                reference: Delay::measured(reference),
            }
        }
    }
}
