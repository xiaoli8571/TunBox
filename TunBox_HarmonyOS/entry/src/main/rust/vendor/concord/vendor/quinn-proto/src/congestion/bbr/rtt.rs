use crate::{Duration, Instant};

use super::super::SpaceId;

const MIN_RTT_EXPIRY: Duration = Duration::from_secs(10);
const PROBE_RTT_TIME: Duration = Duration::from_millis(200);

/// Concord: the reference whose protocol-specific sending rules BBR follows.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum BbrReference {
    /// TUIC and ShadowQUIC: quiescence is an empty flight after the packet, and a flight
    /// below the bandwidth-delay product marks the sender application-limited.
    #[default]
    Mihomo,
    /// Hysteria2: quiescence is an application-limited packet sent into an empty flight, and
    /// an idle connection marks the sender application-limited.
    SingQuic,
}

/// Concord: the minimum RTT, the application-limited phase and the quiescence latch.
#[derive(Clone, Debug, Default)]
pub(super) struct BbrRtt {
    reference: BbrReference,
    min_rtt: Option<(Duration, Instant)>,
    exiting_quiescence: bool,
    app_limited_boundary: Option<[u64; 3]>,
    probe_rtt_exit_at: Option<Instant>,
}

impl BbrRtt {
    /// Construct the model state with the protocol's reference.
    pub(super) fn new(reference: BbrReference) -> Self {
        Self {
            reference,
            ..Self::default()
        }
    }

    pub(super) fn reference(&self) -> BbrReference {
        self.reference
    }

    /// Note whether this packet ends a quiescence.
    pub(super) fn on_sent(&mut self, ack_eliciting: bool, flight_was_empty: bool) {
        self.exiting_quiescence |= flight_was_empty
            && match self.reference {
                BbrReference::Mihomo => !ack_eliciting,
                BbrReference::SingQuic => self.is_app_limited(),
            };
    }

    /// Return whether the sender is application-limited.
    pub(super) fn is_app_limited(&self) -> bool {
        self.app_limited_boundary.is_some()
    }

    /// The first packet in each space whose delivery ends the application-limited phase.
    pub(super) fn mark_app_limited(&mut self, boundary: [u64; 3]) {
        self.app_limited_boundary = Some(boundary);
    }

    /// A packet of this model's was delivered.
    pub(super) fn on_delivered(&mut self, space: SpaceId, number: u64) {
        self.app_limited_boundary = self
            .app_limited_boundary
            .filter(|boundary| number < boundary[space as usize]);
    }

    /// Settle the event's RTT sample and report whether expiration warrants trying ProbeRTT.
    pub(super) fn finish_event(&mut self, now: Instant, sample: Option<Duration>) -> bool {
        let exiting_quiescence = std::mem::take(&mut self.exiting_quiescence);
        let Some(sample) = sample else {
            return false;
        };
        let expired = self
            .min_rtt
            .is_some_and(|(_, at)| now.saturating_duration_since(at) > MIN_RTT_EXPIRY);
        if expired || self.min_rtt.is_none_or(|(current, _)| sample < current) {
            self.min_rtt = Some((sample, now));
        }
        expired && !exiting_quiescence
    }

    /// The measured minimum for the congestion model, or zero before a sample.
    pub(super) fn duration(&self) -> Duration {
        self.min_rtt.map_or(Duration::ZERO, |(rtt, _)| rtt)
    }

    fn refresh(&mut self, now: Instant) {
        if let Some((_, at)) = &mut self.min_rtt {
            *at = now;
        }
    }
}

/// Concord: the model state and thresholds the ProbeRTT lifecycle reads.
pub(super) trait ProbeRttModel {
    /// Return the shared send and RTT state.
    fn bbr_rtt(&mut self) -> &mut BbrRtt;
    /// Return the model's current ProbeRTT mode.
    fn in_probe_rtt(&self) -> bool;
    /// Return the exclusive flight limit for starting the ProbeRTT timer.
    fn probe_rtt_exit_threshold(&self) -> u64;
    /// Set the model's mode and pacing gain for ProbeRTT.
    fn enter_probe_rtt(&mut self);
    /// Resume the mode appropriate for the model's bandwidth estimate.
    fn exit_probe_rtt(&mut self, now: Instant);

    /// Mark phase boundaries and drive the ProbeRTT timer from the current event.
    fn settle_probe_rtt(
        &mut self,
        now: Instant,
        round_start: bool,
        in_flight: u64,
        due: bool,
        next_packet_numbers: [u64; 3],
    ) {
        if !self.in_probe_rtt() {
            if !due {
                return;
            }
            self.enter_probe_rtt();
            self.bbr_rtt().probe_rtt_exit_at = None;
        }

        self.bbr_rtt().mark_app_limited(next_packet_numbers);
        let exit_at = self.bbr_rtt().probe_rtt_exit_at;
        match exit_at {
            None if in_flight < self.probe_rtt_exit_threshold() => {
                self.bbr_rtt().probe_rtt_exit_at = Some(now + PROBE_RTT_TIME);
            }
            Some(exit) if round_start && now >= exit => {
                self.bbr_rtt().refresh(now);
                self.exit_probe_rtt(now);
            }
            _ => {}
        }
    }
}
