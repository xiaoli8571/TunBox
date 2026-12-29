use std::any::Any;
use std::fmt::Debug;
use std::sync::Arc;

use rand::{RngExt, SeedableRng};
use rand_pcg::Pcg32;

use crate::congestion::ControllerMetrics;
use crate::congestion::bbr::min_max::MinMax;
use crate::connection::RttEstimator;
use crate::{Duration, Instant};

use super::{
    AckedSendTime, BASE_DATAGRAM_SIZE, Controller, ControllerFactory, DeliveryRecord, PacketSent,
};
pub use rtt::BbrReference;
use rtt::{BbrRtt, ProbeRttModel};
use sampler::{DeliverySampler, bytes_per_second};
mod rtt;

mod min_max;
mod sampler;

/// Experimental! Use at your own risk.
///
/// Aims for reduced buffer bloat and improved performance over high bandwidth-delay product networks.
/// Based on google's quiche implementation <https://source.chromium.org/chromium/chromium/src/+/master:net/third_party/quiche/src/quic/core/congestion_control/bbr_sender.cc>
/// of BBR <https://datatracker.ietf.org/doc/html/draft-cardwell-iccrg-bbr-congestion-control>.
/// More discussion and links at <https://groups.google.com/g/bbr-dev>.
#[derive(Debug, Clone)]
pub struct Bbr {
    config: Arc<BbrConfig>,
    current_mtu: u64,
    sampler: DeliverySampler,
    max_bandwidth: MinMax,
    mode: Mode,
    loss_state: LossState,
    recovery_state: RecoveryState,
    recovery_window: u64,
    is_at_full_bandwidth: bool,
    pacing_gain: f32,
    high_gain: f32,
    drain_gain: f32,
    cwnd_gain: f32,
    high_cwnd_gain: f32,
    last_cycle_start: Option<Instant>,
    current_cycle_offset: u8,
    init_cwnd: u64,
    min_cwnd: u64,
    rtt: BbrRtt,
    pacing_rate: u64,
    // Both order packets by the bytes sent through them, which holds across number spaces.
    end_recovery_after: u64,
    cwnd: u64,
    round_end: u64,
    round_count: u64,
    bw_at_last_round: u64,
    round_wo_bw_gain: u64,
    ack_aggregation: AckAggregationState,
    random_number_generator: Pcg32,
}

impl Bbr {
    /// Construct a state using the given `config` and current time `now`
    pub fn new(config: Arc<BbrConfig>, current_mtu: u16) -> Self {
        let initial_window = config.initial_window;
        let tuning = config.tuning;
        let rtt = BbrRtt::new(config.reference);
        Self {
            config,
            current_mtu: current_mtu as u64,
            sampler: DeliverySampler::default(),
            max_bandwidth: MinMax::default(),
            mode: Mode::Startup,
            loss_state: Default::default(),
            recovery_state: RecoveryState::NotInRecovery,
            recovery_window: 0,
            is_at_full_bandwidth: false,
            pacing_gain: tuning.high_gain,
            high_gain: tuning.high_gain,
            drain_gain: 1.0 / tuning.high_gain,
            cwnd_gain: tuning.high_cwnd_gain,
            high_cwnd_gain: tuning.high_cwnd_gain,
            last_cycle_start: None,
            current_cycle_offset: 0,
            init_cwnd: initial_window,
            min_cwnd: calculate_min_window(current_mtu as u64),
            rtt,
            pacing_rate: 0,
            end_recovery_after: 0,
            cwnd: initial_window,
            round_end: 0,
            round_count: 0,
            bw_at_last_round: 0,
            round_wo_bw_gain: 0,
            ack_aggregation: AckAggregationState::default(),
            random_number_generator: Pcg32::from_rng(&mut rand::rng()),
        }
    }

    fn enter_startup_mode(&mut self) {
        self.mode = Mode::Startup;
        self.pacing_gain = self.high_gain;
        self.cwnd_gain = self.high_cwnd_gain;
    }

    fn enter_probe_bandwidth_mode(&mut self, now: Instant) {
        self.mode = Mode::ProbeBw;
        self.cwnd_gain = self.config.tuning.probe_cwnd_gain;
        self.last_cycle_start = Some(now);
        // Pick a random offset for the gain cycle out of {0, 2..7} range. 1 is
        // excluded because in that case increased gain and decreased gain would not
        // follow each other.
        let mut rand_index = self
            .random_number_generator
            .random_range(0..K_PACING_GAIN.len() as u8 - 1);
        if rand_index >= 1 {
            rand_index += 1;
        }
        self.current_cycle_offset = rand_index;
        self.pacing_gain = K_PACING_GAIN[rand_index as usize];
    }

    fn update_recovery_state(&mut self, is_round_start: bool, delivered_through: u64) {
        // Exit recovery when there are no losses for a round.
        if self.loss_state.has_losses() {
            self.end_recovery_after = self.sampler.total_sent();
        }
        match self.recovery_state {
            // Enter conservation on the first loss.
            RecoveryState::NotInRecovery if self.loss_state.has_losses() => {
                self.recovery_state = RecoveryState::Conservation;
                // This will cause the |recovery_window| to be set to the
                // correct value in CalculateRecoveryWindow().
                self.recovery_window = 0;
                // Since the conservation phase is meant to be lasting for a whole
                // round, extend the current round as if it were started right now.
                self.round_end = self.sampler.total_sent();
            }
            RecoveryState::Growth | RecoveryState::Conservation => {
                if self.recovery_state == RecoveryState::Conservation && is_round_start {
                    self.recovery_state = RecoveryState::Growth;
                }
                // Exit recovery if appropriate.
                if !self.loss_state.has_losses() && delivered_through > self.end_recovery_after {
                    self.recovery_state = RecoveryState::NotInRecovery;
                }
            }
            _ => {}
        }
    }

    fn update_gain_cycle_phase(&mut self, now: Instant, in_flight: u64, prior_in_flight: u64) {
        // In most cases, the cycle is advanced after an RTT passes.
        let mut should_advance_gain_cycling = self
            .last_cycle_start
            .map(|last_cycle_start| now.duration_since(last_cycle_start) > self.rtt.duration())
            .unwrap_or(false);
        // If the pacing gain is above 1.0, the connection is trying to probe the
        // bandwidth by increasing the number of bytes in flight to at least
        // pacing_gain * BDP.  Make sure that it actually reaches the target, as
        // long as there are no losses suggesting that the buffers are not able to
        // hold that much.
        if self.pacing_gain > 1.0
            && !self.loss_state.has_losses()
            && prior_in_flight < self.get_target_cwnd(self.pacing_gain)
        {
            should_advance_gain_cycling = false;
        }

        // If pacing gain is below 1.0, the connection is trying to drain the extra
        // queue which could have been incurred by probing prior to it.  If the
        // number of bytes in flight falls down to the estimated BDP value earlier,
        // conclude that the queue has been successfully drained and exit this cycle
        // early.
        if self.pacing_gain < 1.0 && in_flight <= self.get_target_cwnd(1.0) {
            should_advance_gain_cycling = true;
        }

        if should_advance_gain_cycling {
            self.current_cycle_offset = (self.current_cycle_offset + 1) % K_PACING_GAIN.len() as u8;
            self.last_cycle_start = Some(now);
            // Stay in low gain mode until the target BDP is hit.  Low gain mode
            // will be exited immediately when the target BDP is achieved.
            if self.config.tuning.drain_to_target
                && self.pacing_gain < 1.0
                && (K_PACING_GAIN[self.current_cycle_offset as usize] - 1.0).abs() < f32::EPSILON
                && in_flight > self.get_target_cwnd(1.0)
            {
                return;
            }
            self.pacing_gain = K_PACING_GAIN[self.current_cycle_offset as usize];
        }
    }

    fn maybe_exit_startup_or_drain(&mut self, now: Instant, in_flight: u64) {
        if self.mode == Mode::Startup && self.is_at_full_bandwidth {
            self.mode = Mode::Drain;
            self.pacing_gain = self.drain_gain;
            self.cwnd_gain = self.high_cwnd_gain;
        }
        if self.mode == Mode::Drain && in_flight <= self.get_target_cwnd(1.0) {
            self.enter_probe_bandwidth_mode(now);
        }
    }

    fn get_target_cwnd(&self, gain: f32) -> u64 {
        let bw = self.max_bandwidth.get();
        let bdp = (self.rtt.duration().as_micros() as u64).saturating_mul(bw);
        let bdpf = bdp as f64;
        let mut cwnd = ((gain as f64 * bdpf) / 1_000_000f64) as u64;
        // BDP estimate will be zero if no bandwidth samples are available yet.
        if cwnd == 0 {
            cwnd = (gain as f64 * self.init_cwnd as f64) as u64;
        }
        cwnd.max(self.min_cwnd)
    }

    fn get_probe_rtt_cwnd(&self) -> u64 {
        const K_MODERATE_PROBE_RTT_MULTIPLIER: f32 = 0.75;
        if PROBE_RTT_BASED_ON_BDP {
            return self.get_target_cwnd(K_MODERATE_PROBE_RTT_MULTIPLIER);
        }
        self.min_cwnd
    }

    fn calculate_pacing_rate(&mut self, path_min_rtt: Option<Duration>) {
        let bw = self.max_bandwidth.get();
        if bw == 0 {
            return;
        }
        let target_rate = (bw as f64 * self.pacing_gain as f64) as u64;
        if self.is_at_full_bandwidth {
            self.pacing_rate = target_rate;
            return;
        }

        // Pace at the rate of initial_window / RTT as soon as RTT measurements are
        // available. Concord: the path's minimum, as the references' RTT stats supply, not the
        // model's.
        let initial_rate = path_min_rtt.and_then(|rtt| bytes_per_second(self.init_cwnd, rtt));
        if let (0, Some(rate)) = (self.pacing_rate, initial_rate) {
            self.pacing_rate = rate;
            return;
        }

        // Do not decrease the pacing rate during startup.
        if self.pacing_rate < target_rate {
            self.pacing_rate = target_rate;
        }
    }

    fn calculate_cwnd(&mut self, bytes_acked: u64, excess_acked: u64) {
        if self.mode == Mode::ProbeRtt {
            return;
        }
        let mut target_window = self.get_target_cwnd(self.cwnd_gain);
        if self.is_at_full_bandwidth {
            // Add the max recently measured ack aggregation to CWND.
            target_window += self.ack_aggregation.max_ack_height.get();
        } else if self.config.tuning.startup_ack_aggregation {
            // CWND never decreases in STARTUP, so this is a very localized max filter. The
            // target without a bandwidth sample can already be at the integer limit.
            target_window = target_window.saturating_add(excess_acked);
        }
        // Instead of immediately setting the target CWND as the new one, BBR grows
        // the CWND towards |target_window| by only increasing it |bytes_acked| at a
        // time.
        // Until the first ACK only window() caps a configured initial window, so this sum can overflow.
        let grown = self.cwnd.saturating_add(bytes_acked);
        if self.is_at_full_bandwidth {
            self.cwnd = target_window.min(grown);
        } else if self.cwnd < target_window || self.sampler.total_acked() < self.init_cwnd {
            // If the connection is not yet out of startup phase, do not decrease
            // the window.
            self.cwnd = grown;
        }

        // Enforce the limits on the congestion window. The excess is dropped here, not only hidden
        // by window(), so that a later larger MTU does not release it.
        self.cwnd = self.cwnd.max(self.min_cwnd).min(self.max_cwnd());
    }

    fn max_cwnd(&self) -> u64 {
        K_MAX_CONGESTION_WINDOW_PACKETS * self.current_mtu
    }

    fn calculate_recovery_window(&mut self, bytes_acked: u64, bytes_lost: u64, in_flight: u64) {
        if !self.recovery_state.in_recovery() {
            return;
        }
        // Set up the initial recovery window.
        if self.recovery_window == 0 {
            self.recovery_window = self.min_cwnd.max(in_flight + bytes_acked);
            return;
        }

        // Remove losses from the recovery window, while accounting for a potential
        // integer underflow.
        if self.recovery_window >= bytes_lost {
            self.recovery_window -= bytes_lost;
        } else {
            // k_max_segment_size = current_mtu
            self.recovery_window = self.current_mtu;
        }
        // In CONSERVATION mode, just subtracting losses is sufficient.  In GROWTH,
        // release additional |bytes_acked| to achieve a slow-start-like behavior.
        if self.recovery_state == RecoveryState::Growth {
            self.recovery_window += bytes_acked;
        }

        // Sanity checks.  Ensure that we always allow to send at least an MSS or
        // |bytes_acked| in response, whichever is larger.
        self.recovery_window = self
            .recovery_window
            .max(in_flight + bytes_acked)
            .max(self.min_cwnd);
    }

    /// <https://datatracker.ietf.org/doc/html/draft-cardwell-iccrg-bbr-congestion-control#section-4.3.2.2>
    fn check_if_full_bw_reached(&mut self, app_limited: bool) {
        if app_limited {
            return;
        }
        let target = (self.bw_at_last_round as f64 * K_STARTUP_GROWTH_TARGET as f64) as u64;
        let bw = self.max_bandwidth.get();
        if bw >= target {
            self.bw_at_last_round = bw;
            self.round_wo_bw_gain = 0;
            self.ack_aggregation.max_ack_height.reset();
            return;
        }

        self.round_wo_bw_gain += 1;
        if self.round_wo_bw_gain >= self.config.tuning.startup_rounds
            || (self.recovery_state.in_recovery())
        {
            self.is_at_full_bandwidth = true;
        }
    }
}

impl ProbeRttModel for Bbr {
    fn bbr_rtt(&mut self) -> &mut BbrRtt {
        &mut self.rtt
    }

    fn in_probe_rtt(&self) -> bool {
        self.mode == Mode::ProbeRtt
    }

    fn probe_rtt_exit_threshold(&self) -> u64 {
        // Allow one packet because QUIC checks the window before sending it.
        self.window() + self.current_mtu
    }

    fn enter_probe_rtt(&mut self) {
        self.mode = Mode::ProbeRtt;
        self.pacing_gain = 1.0;
    }

    fn exit_probe_rtt(&mut self, now: Instant) {
        if self.is_at_full_bandwidth {
            self.enter_probe_bandwidth_mode(now);
        } else {
            self.enter_startup_mode();
        }
    }
}

impl Controller for Bbr {
    fn on_packet_sent(&mut self, now: Instant, packet: PacketSent) -> Option<DeliveryRecord> {
        self.rtt
            .on_sent(packet.ack_eliciting, packet.flight_was_empty);
        packet.ack_eliciting.then(|| {
            self.sampler.on_sent(
                now,
                packet.space,
                packet.number,
                packet.bytes,
                packet.flight_was_empty,
                self.rtt.is_app_limited(),
            )
        })
    }

    fn mark_app_limited(&mut self, boundary: [u64; 3]) {
        // Concord: the connection marks an idle sender, which only sing-quic's rules follow.
        if self.rtt.reference() == BbrReference::SingQuic {
            self.rtt.mark_app_limited(boundary);
        }
    }

    fn on_packet_lost(
        &mut self,
        lost_bytes: u16,
        _pn: u64,
        _now: Instant,
        record: Option<&DeliveryRecord>,
    ) {
        if record.is_some_and(|record| self.sampler.admits(record)) {
            self.loss_state.lost_bytes += u64::from(lost_bytes);
        }
    }

    fn on_ack(
        &mut self,
        now: Instant,
        sent: AckedSendTime,
        bytes: u64,
        _app_limited: bool,
        _rtt: &RttEstimator,
    ) {
        // Concord: only a packet this controller sent changes the model; Retry's inferred
        // delivery carries no record.
        let AckedSendTime::Acked(sent, Some(record)) = sent else {
            return;
        };
        if !self.sampler.admits(&record) {
            return;
        }
        self.rtt.on_delivered(record.space, record.number);
        self.sampler.on_ack(now, sent, bytes, &record);
    }

    fn on_end_acks(
        &mut self,
        now: Instant,
        in_flight: u64,
        prior_in_flight: u64,
        path_min_rtt: Option<Duration>,
        next_packet_numbers: [u64; 3],
    ) {
        let event = self.sampler.take_event();
        // Concord: an event that delivered and lost nothing of this controller's changes nothing.
        if event.bytes == 0 && !self.loss_state.has_losses() {
            return;
        }
        // Against the model as the previous event left it (mihomo `bbr_sender.go:517,782-786`).
        if self.rtt.reference() == BbrReference::Mihomo
            && prior_in_flight < self.get_target_cwnd(1.0)
        {
            self.rtt.mark_app_limited(next_packet_numbers);
        }

        let is_round_start = event.sent_through > self.round_end;
        if is_round_start {
            self.round_end = self.sampler.total_sent();
            self.round_count += 1;
        }

        let mut excess_acked = 0;
        if event.bytes > 0 {
            let previous = self.max_bandwidth.get();
            if !event.bandwidth_app_limited || event.bandwidth > previous {
                self.max_bandwidth
                    .update_max(self.round_count, event.bandwidth);
            }
            excess_acked = self.ack_aggregation.update_ack_aggregation_bytes(
                event.bytes,
                now,
                self.round_count,
                previous.max(event.bandwidth),
            );
        }

        self.update_recovery_state(is_round_start, event.sent_through);

        // Concord: settle the event's min_rtt before gain cycling and ProbeRTT mode transitions.
        let probe_rtt_due = self.rtt.finish_event(now, event.min_rtt);

        if self.mode == Mode::ProbeBw {
            self.update_gain_cycle_phase(now, in_flight, prior_in_flight);
        }

        if is_round_start && !self.is_at_full_bandwidth {
            self.check_if_full_bw_reached(self.sampler.app_limited_at_last_sample());
        }

        self.maybe_exit_startup_or_drain(now, in_flight);

        self.settle_probe_rtt(
            now,
            is_round_start,
            in_flight,
            probe_rtt_due,
            next_packet_numbers,
        );

        // After the model is updated, recalculate the pacing rate and congestion window.
        self.calculate_pacing_rate(path_min_rtt);
        self.calculate_cwnd(event.bytes, excess_acked);
        self.calculate_recovery_window(event.bytes, self.loss_state.lost_bytes, in_flight);

        self.loss_state.reset();
    }

    fn on_congestion_event(
        &mut self,
        _now: Instant,
        _sent: Instant,
        _is_persistent_congestion: bool,
        _lost_bytes: u64,
    ) {
        // Concord: losses are counted per packet in on_packet_lost, which knows their owner.
    }

    fn on_mtu_update(&mut self, new_mtu: u16) {
        self.current_mtu = new_mtu as u64;
        self.min_cwnd = calculate_min_window(self.current_mtu);
        self.init_cwnd = self.config.initial_window.max(self.min_cwnd);
        self.cwnd = self.cwnd.max(self.min_cwnd);
    }

    fn window(&self) -> u64 {
        let window = if self.mode == Mode::ProbeRtt {
            self.get_probe_rtt_cwnd()
        } else if self.recovery_state.in_recovery() && self.mode != Mode::Startup {
            self.cwnd.min(self.recovery_window)
        } else {
            self.cwnd
        };
        window.min(self.max_cwnd())
    }

    #[allow(
        clippy::field_reassign_with_default,
        reason = "crates/quic/tests/quinn_bbr.rs compiles this file outside quinn-proto, where ControllerMetrics is non_exhaustive"
    )]
    fn metrics(&self, path_min_rtt: Option<Duration>) -> ControllerMetrics {
        // Concord: BBR paces explicitly from its first packet, with the references' rate floor
        // and mihomo's 4 ms burst (mihomo `bbr_sender.go:606-653`, `pacer.go:12,53-58`; sing-quic
        // `bbr_sender.go:610-657`).
        let rate = match self.pacing_rate {
            0 => {
                let model = Some(self.rtt.duration()).filter(|rtt| !rtt.is_zero());
                let rtt = model.or(path_min_rtt).unwrap_or(K_UNMEASURED_RTT);
                let window_rate = bytes_per_second(self.init_cwnd, rtt).unwrap_or(u64::MAX);
                (f64::from(self.high_gain) * window_rate as f64) as u64
            }
            rate => rate,
        }
        .max(K_MIN_PACING_RATE);
        let pacing_rate = rate.saturating_mul(8);
        let burst = (u128::from(pacing_rate) * K_PACING_BURST_MS / 8_000) as u64;
        let mut metrics = ControllerMetrics::default();
        metrics.congestion_window = self.window();
        metrics.pacing_rate = Some(pacing_rate);
        metrics.send_quantum = Some(burst.max(K_MIN_BURST_PACKETS * self.current_mtu));
        metrics.min_pacing_delay = Some(K_MIN_PACING_DELAY);
        metrics
    }

    fn clone_box(&self) -> Box<dyn Controller> {
        Box::new(self.clone())
    }

    fn initial_window(&self) -> u64 {
        self.config.initial_window
    }

    fn into_any(self: Box<Self>) -> Box<dyn Any> {
        self
    }
}

/// Concord: the gains and Startup rules that distinguish one BBR profile from another.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct BbrTuning {
    /// Pacing gain in Startup, and the inverse of the Drain pacing gain.
    pub high_gain: f32,
    /// Window gain in Startup and Drain.
    pub high_cwnd_gain: f32,
    /// Window gain in ProbeBW.
    pub probe_cwnd_gain: f32,
    /// Round trips without bandwidth growth that end Startup.
    pub startup_rounds: u64,
    /// Whether the draining phase of ProbeBW lasts until the flight reaches the target.
    pub drain_to_target: bool,
    /// Whether the Startup window target includes the latest ACK aggregation excess.
    pub startup_ack_aggregation: bool,
}

impl Default for BbrTuning {
    fn default() -> Self {
        Self {
            high_gain: K_DEFAULT_HIGH_GAIN,
            high_cwnd_gain: K_DERIVED_HIGH_CWNDGAIN,
            probe_cwnd_gain: K_DERIVED_HIGH_CWNDGAIN,
            startup_rounds: K_ROUND_TRIPS_WITHOUT_GROWTH_BEFORE_EXITING_STARTUP,
            drain_to_target: false,
            startup_ack_aggregation: false,
        }
    }
}

/// Configuration for the [`Bbr`] congestion controller
#[derive(Debug, Clone)]
pub struct BbrConfig {
    initial_window: u64,
    reference: BbrReference,
    tuning: BbrTuning,
}

impl BbrConfig {
    /// Concord: select a profile's gains and Startup rules.
    pub fn tuning(&mut self, tuning: BbrTuning) -> &mut Self {
        self.tuning = tuning;
        self
    }

    /// Concord: select the reference whose protocol rules to follow.
    pub fn reference(&mut self, reference: BbrReference) -> &mut Self {
        self.reference = reference;
        self
    }

    /// Default limit on the amount of outstanding data in bytes.
    ///
    /// Recommended value: `min(10 * max_datagram_size, max(2 * max_datagram_size, 14720))`
    pub fn initial_window(&mut self, value: u64) -> &mut Self {
        self.initial_window = value;
        self
    }
}

impl Default for BbrConfig {
    fn default() -> Self {
        Self {
            initial_window: K_MAX_INITIAL_CONGESTION_WINDOW * BASE_DATAGRAM_SIZE,
            reference: BbrReference::default(),
            tuning: BbrTuning::default(),
        }
    }
}

impl ControllerFactory for BbrConfig {
    fn build(self: Arc<Self>, _now: Instant, current_mtu: u16) -> Box<dyn Controller> {
        Box::new(Bbr::new(self, current_mtu))
    }
}

#[derive(Debug, Default, Copy, Clone)]
struct AckAggregationState {
    max_ack_height: MinMax,
    aggregation_epoch_start_time: Option<Instant>,
    aggregation_epoch_bytes: u64,
}

impl AckAggregationState {
    fn update_ack_aggregation_bytes(
        &mut self,
        newly_acked_bytes: u64,
        now: Instant,
        round: u64,
        max_bandwidth: u64,
    ) -> u64 {
        // Compute how many bytes are expected to be delivered, assuming max
        // bandwidth is correct.
        let expected_bytes_acked = max_bandwidth.saturating_mul(
            now.saturating_duration_since(self.aggregation_epoch_start_time.unwrap_or(now))
                .as_micros() as u64,
        ) / 1_000_000;

        // Reset the current aggregation epoch as soon as the ack arrival rate is
        // less than or equal to the max bandwidth.
        if self.aggregation_epoch_bytes <= expected_bytes_acked {
            // Reset to start measuring a new aggregation epoch.
            self.aggregation_epoch_bytes = newly_acked_bytes;
            self.aggregation_epoch_start_time = Some(now);
            return 0;
        }

        // Compute how many extra bytes were delivered vs max bandwidth.
        // Include the bytes most recently acknowledged to account for stretch acks.
        self.aggregation_epoch_bytes += newly_acked_bytes;
        let diff = self.aggregation_epoch_bytes - expected_bytes_acked;
        self.max_ack_height.update_max(round, diff);
        diff
    }
}

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
enum Mode {
    // Startup phase of the connection.
    Startup,
    // After achieving the highest possible bandwidth during the startup, lower
    // the pacing rate in order to drain the queue.
    Drain,
    // Cruising mode.
    ProbeBw,
    // Temporarily slow down sending in order to empty the buffer and measure
    // the real minimum RTT.
    ProbeRtt,
}

// Indicates how the congestion control limits the amount of bytes in flight.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
enum RecoveryState {
    // Do not limit.
    NotInRecovery,
    // Allow an extra outstanding byte for each byte acknowledged.
    Conservation,
    // Allow two extra outstanding bytes for each byte acknowledged (slow
    // start).
    Growth,
}

impl RecoveryState {
    pub(super) fn in_recovery(&self) -> bool {
        !matches!(self, Self::NotInRecovery)
    }
}

#[derive(Debug, Clone, Default)]
struct LossState {
    lost_bytes: u64,
}

impl LossState {
    pub(super) fn reset(&mut self) {
        self.lost_bytes = 0;
    }

    pub(super) fn has_losses(&self) -> bool {
        self.lost_bytes != 0
    }
}

fn calculate_min_window(current_mtu: u64) -> u64 {
    4 * current_mtu
}

// The gain used for the STARTUP, equal to 2/ln(2).
const K_DEFAULT_HIGH_GAIN: f32 = 2.885;
// The newly derived CWND gain for STARTUP, 2.
const K_DERIVED_HIGH_CWNDGAIN: f32 = 2.0;
// The cycle of gains used during the ProbeBw stage.
const K_PACING_GAIN: [f32; 8] = [1.25, 0.75, 1.0, 1.0, 1.0, 1.0, 1.0, 1.0];

const K_STARTUP_GROWTH_TARGET: f32 = 1.25;
const K_ROUND_TRIPS_WITHOUT_GROWTH_BEFORE_EXITING_STARTUP: u64 = 3;

// The references' pacer (basis B): their rate floor, minimum interval, 4 ms / ten-packet burst
// (mihomo `pacer.go:12,53-58`) and the RTT assumed before any measurement.
const K_MIN_PACING_RATE: u64 = 65_536;
const K_MIN_PACING_DELAY: Duration = Duration::from_millis(1);
const K_PACING_BURST_MS: u128 = 4;
const K_MIN_BURST_PACKETS: u64 = 10;
const K_UNMEASURED_RTT: Duration = Duration::from_millis(100);

// Do not allow initial congestion window to be greater than 200 packets.
const K_MAX_INITIAL_CONGESTION_WINDOW: u64 = 200;

// quic-go's MaxCongestionWindowPackets, where mihomo and sing-quic cap BBR.
const K_MAX_CONGESTION_WINDOW_PACKETS: u64 = 20_000;

const PROBE_RTT_BASED_ON_BDP: bool = true;

// Concord: direct mode/min_rtt/quiescence unit tests for stock BBR via real Controller callbacks.
#[cfg(test)]
mod tests {
    use super::*;
    use crate::congestion::SpaceId;
    #[allow(
        unused_imports,
        reason = "brings TestRttEstimator into scope when compiled from workspace test harness"
    )]
    use crate::connection::*;
    use AckedSendTime::{Acked, Inferred};

    const PACKET: u64 = 1200;

    fn stock_bbr() -> Bbr {
        let mut cfg = BbrConfig::default();
        cfg.initial_window(32 * PACKET);
        Bbr::new(Arc::new(cfg), 1252)
    }

    fn packet(number: u64, flight_was_empty: bool) -> PacketSent {
        PacketSent {
            space: SpaceId::Data,
            number,
            bytes: PACKET,
            ack_eliciting: true,
            flight_was_empty,
        }
    }

    fn send(bbr: &mut Bbr, now: Instant, number: u64, flight_was_empty: bool) -> DeliveryRecord {
        bbr.on_packet_sent(now, packet(number, flight_was_empty))
            .unwrap()
    }

    /// A packet that elicits no ACK, sent while nothing ack-eliciting is in flight.
    fn send_ack_only(bbr: &mut Bbr, now: Instant, number: u64) {
        let ack_only = PacketSent {
            bytes: 0,
            ack_eliciting: false,
            ..packet(number, true)
        };
        assert!(bbr.on_packet_sent(now, ack_only).is_none());
    }

    fn deliver(bbr: &mut Bbr, now: Instant, sent: Instant, record: DeliveryRecord) {
        let rtt = RttEstimator::new(Duration::from_millis(333));
        bbr.on_ack(now, Acked(sent, Some(record)), PACKET, false, &rtt);
    }

    /// End an event that left `in_flight`, with a flight too large to count as application-limited.
    fn settle(bbr: &mut Bbr, now: Instant, in_flight: u64) {
        bbr.on_end_acks(now, in_flight, u64::MAX, None, [u64::MAX; 3]);
    }

    /// An event that delivers one packet.
    fn acked(bbr: &mut Bbr, now: Instant, sent: Instant, record: DeliveryRecord, in_flight: u64) {
        deliver(bbr, now, sent, record);
        settle(bbr, now, in_flight);
    }

    fn exiting_quiescence(rtt: &BbrRtt) -> bool {
        format!("{rtt:?}").contains("exiting_quiescence: true")
    }

    /// One packet per millisecond on a 40 ms path, each delivered in its own event.
    fn ack_steadily(bbr: &mut Bbr, packets: u64, edit: impl Fn(u64, &mut DeliveryRecord)) {
        let t0 = Instant::now();
        let delay = Duration::from_millis(40);
        let mut flight = std::collections::VecDeque::new();
        let mut number = 0;
        while number < packets || !flight.is_empty() {
            let next_send = (number < packets).then(|| t0 + Duration::from_millis(number + 1));
            match flight.front() {
                Some(&(sent, _)) if next_send.is_none_or(|next| sent + delay <= next) => {
                    let (sent, record) = flight.pop_front().unwrap();
                    let in_flight = flight.len() as u64 * PACKET;
                    acked(bbr, sent + delay, sent, record, in_flight);
                }
                _ => {
                    number += 1;
                    let now = next_send.unwrap();
                    let mut record = send(bbr, now, number, flight.is_empty());
                    edit(number, &mut record);
                    flight.push_back((now, record));
                }
            }
        }
    }

    /// Deliveries that carry no rate sample.
    fn unsampled(_: u64, record: &mut DeliveryRecord) {
        record.last_ack_time = None;
    }

    fn tuned_bbr(tune: impl FnOnce(&mut BbrTuning)) -> Bbr {
        let mut tuning = BbrTuning::default();
        tune(&mut tuning);
        let mut config = BbrConfig::default();
        config.initial_window(32 * PACKET).tuning(tuning);
        Bbr::new(Arc::new(config), 1252)
    }

    #[test]
    fn a_tuning_sets_the_startup_gains_and_the_probe_bw_window_gain() {
        let mut bbr = tuned_bbr(|tuning| {
            tuning.high_gain = 3.0;
            tuning.high_cwnd_gain = 2.25;
            tuning.probe_cwnd_gain = 2.5;
        });
        assert_eq!(
            [bbr.pacing_gain, bbr.cwnd_gain, bbr.drain_gain],
            [3.0, 2.25, 1.0 / 3.0]
        );
        bbr.enter_probe_bandwidth_mode(Instant::now());
        assert_eq!(bbr.cwnd_gain, 2.5);
        bbr.enter_startup_mode();
        assert_eq!([bbr.pacing_gain, bbr.cwnd_gain], [3.0, 2.25]);
    }

    #[test]
    fn startup_ends_after_the_tuned_number_of_flat_rounds() {
        for rounds in [2, 4] {
            let mut bbr = tuned_bbr(|tuning| tuning.startup_rounds = rounds);
            ack_steadily(&mut bbr, 4, |_, _| {});
            (bbr.bw_at_last_round, bbr.round_wo_bw_gain) = (0, 0);
            bbr.is_at_full_bandwidth = false;
            bbr.check_if_full_bw_reached(false);
            for round in 1..=rounds {
                assert!(!bbr.is_at_full_bandwidth, "round {round} of {rounds}");
                bbr.check_if_full_bw_reached(false);
            }
            assert!(bbr.is_at_full_bandwidth, "{rounds} rounds");
        }
    }

    #[test]
    fn drain_to_target_holds_the_draining_gain_until_the_flight_reaches_the_target() {
        for (drain_to_target, expected) in [(true, 0.75), (false, 1.0)] {
            let mut bbr = tuned_bbr(|tuning| tuning.drain_to_target = drain_to_target);
            let now = Instant::now();
            bbr.mode = Mode::ProbeBw;
            (bbr.current_cycle_offset, bbr.pacing_gain) = (1, 0.75);
            bbr.last_cycle_start = Some(now);
            bbr.update_gain_cycle_phase(now + Duration::from_secs(1), u64::MAX, u64::MAX);
            assert_eq!(
                bbr.pacing_gain, expected,
                "drain_to_target {drain_to_target}"
            );
        }
    }

    #[test]
    fn startup_ack_aggregation_raises_the_startup_target_only_when_tuned() {
        for aggregation in [false, true] {
            let mut bbr = tuned_bbr(|tuning| tuning.startup_ack_aggregation = aggregation);
            bbr.cwnd = bbr.get_target_cwnd(bbr.cwnd_gain);
            let now = Instant::now();
            let whole_window = PacketSent {
                bytes: bbr.init_cwnd,
                ..packet(0, true)
            };
            let record = bbr.on_packet_sent(now, whole_window).unwrap();
            bbr.sampler.on_ack(now, now, bbr.init_cwnd, &record);
            let before = bbr.cwnd;
            bbr.calculate_cwnd(PACKET, 10 * PACKET);
            let grown = if aggregation { PACKET } else { 0 };
            assert_eq!(bbr.cwnd - before, grown, "aggregation {aggregation}");
        }
    }

    #[test]
    fn zero_and_negative_rtt_samples_are_skipped_without_estimator_fallback() {
        let t0 = Instant::now();
        let mut bbr = stock_bbr();

        // Same-timestamp ACK (now == sent) must NOT initialize min_rtt from the estimator.
        let first = send(&mut bbr, t0, 1, true);
        acked(&mut bbr, t0, t0, first, 0);
        assert_eq!(bbr.rtt.duration(), Duration::ZERO);
        assert_eq!(bbr.mode, Mode::Startup);

        // Reversed clock (now < sent) must also be skipped.
        let t1 = t0 + Duration::from_millis(10);
        let reversed = t0 + Duration::from_millis(5);
        let second = send(&mut bbr, t1, 2, true);
        acked(&mut bbr, reversed, t1, second, 0);
        assert_eq!(bbr.rtt.duration(), Duration::ZERO);

        // After initializing min_rtt, a zero-delta ACK past 10s must neither refresh nor expire it.
        let third = send(&mut bbr, t1, 3, true);
        let t_valid = t1 + Duration::from_millis(45);
        acked(&mut bbr, t_valid, t1, third, PACKET);
        assert_eq!(bbr.rtt.duration(), Duration::from_millis(45));

        let t_late = t_valid + Duration::from_secs(11);
        let fourth = send(&mut bbr, t_late, 4, false);
        acked(&mut bbr, t_late, t_late, fourth, PACKET);
        assert_eq!(bbr.rtt.duration(), Duration::from_millis(45));
        assert_eq!(bbr.mode, Mode::Startup);
    }

    #[test]
    fn startup_without_a_bandwidth_sample_stops_at_gain_times_initial_window() {
        let mut bbr = stock_bbr();
        let target = (f64::from(K_DERIVED_HIGH_CWNDGAIN) * bbr.init_cwnd as f64) as u64;
        ack_steadily(&mut bbr, 2_000, unsampled);
        assert_eq!(bbr.mode, Mode::Startup);
        assert_eq!(bbr.max_bandwidth.get(), 0);
        assert!(
            bbr.window() >= target && bbr.window() < target + PACKET,
            "window {} target {target}",
            bbr.window()
        );
    }

    #[test]
    fn startup_window_stops_at_its_bandwidth_target() {
        let mut bbr = stock_bbr();
        ack_steadily(&mut bbr, 2_000, |number, record| {
            record.app_limited = number > 4;
        });
        assert_eq!(bbr.mode, Mode::Startup);
        // 1200 B/ms over the 40 ms minimum RTT, times the startup window gain (2.0).
        let target = (f64::from(K_DERIVED_HIGH_CWNDGAIN) * 48_000.0) as u64;
        assert!(
            bbr.window() >= target && bbr.window() < target + PACKET,
            "window {} target {target}",
            bbr.window()
        );
    }

    #[test]
    fn the_window_never_exceeds_twenty_thousand_packets() {
        let mut config = BbrConfig::default();
        config.initial_window(40_000 * 1252);
        let mut bbr = Bbr::new(Arc::new(config), 1252);
        for mode in [Mode::Startup, Mode::ProbeRtt] {
            bbr.mode = mode;
            assert_eq!(bbr.window(), 20_000 * 1252, "{mode:?}");
        }
        assert_eq!(bbr.probe_rtt_exit_threshold(), 20_001 * 1252);
        bbr.on_mtu_update(1200);
        assert_eq!(bbr.window(), 20_000 * 1200);

        let mut config = BbrConfig::default();
        config.initial_window(32_000_000).tuning(BbrTuning {
            high_gain: 2.25,
            high_cwnd_gain: 1.75,
            startup_ack_aggregation: true,
            ..BbrTuning::default()
        });
        let mut bbr = Bbr::new(Arc::new(config), 1200);
        ack_steadily(&mut bbr, 1, unsampled);
        assert_eq!(bbr.mode, Mode::Startup);
        bbr.on_mtu_update(1452);
        assert_eq!(bbr.window(), 20_000 * 1200);
    }

    #[test]
    fn rates_from_huge_byte_counts_saturate_after_dividing() {
        let rate = bytes_per_second;
        assert_eq!(rate(1 << 40, Duration::from_secs(2)), Some(1 << 39));
        assert_eq!(
            rate(u64::MAX - 1800, Duration::from_millis(100)),
            Some(u64::MAX)
        );
        let mut bbr = Bbr::new(Arc::new(BbrConfig::default()), 1200);
        bbr.pacing_rate = u64::MAX / 4;
        assert_eq!(bbr.metrics(None).pacing_rate, Some(u64::MAX));
    }

    #[test]
    fn an_initial_window_near_the_integer_limit_stays_capped() {
        let mtu = 1252u64;
        let max_quantum = (u128::from(u64::MAX) * 4 / 8_000) as u64;
        // With a bandwidth sample, Startup also derives the pacing rate from the initial window.
        for reference in [BbrReference::Mihomo, BbrReference::SingQuic] {
            for (sampled, startup_ack_aggregation) in
                [(false, false), (true, false), (false, true), (true, true)]
            {
                let mut config = BbrConfig::default();
                config
                    .initial_window(u64::MAX - 1800)
                    .reference(reference)
                    .tuning(BbrTuning {
                        startup_ack_aggregation,
                        ..BbrTuning::default()
                    });
                let mut bbr = Bbr::new(Arc::new(config), mtu as u16);
                ack_steadily(&mut bbr, 4, |number, record| {
                    if !sampled {
                        unsampled(number, record);
                    }
                });
                assert_eq!(bbr.max_bandwidth.get() > 0, sampled);
                assert_eq!(bbr.window(), 20_000 * mtu, "sampled {sampled}");
                for path_rtt in [None, Some(Duration::from_millis(100))] {
                    let metrics = bbr.metrics(path_rtt);
                    let rate_bps = metrics.pacing_rate.expect("pacing_rate");
                    if !sampled {
                        assert_eq!(rate_bps, u64::MAX, "{reference:?} sampled {sampled}");
                        assert_eq!(
                            metrics.send_quantum,
                            Some(max_quantum),
                            "{reference:?} sampled {sampled}"
                        );
                    } else {
                        let expected_q = ((u128::from(rate_bps) * 4 / 8_000) as u64).max(10 * mtu);
                        assert_eq!(
                            metrics.send_quantum,
                            Some(expected_q),
                            "{reference:?} sampled {sampled}"
                        );
                    }
                }
            }
            // First sample with path_min_rtt = 100 ms also saturates pacing_rate and derives
            // send_quantum from that published bit/s rate (not the pre-saturation byte rate).
            let mut config = BbrConfig::default();
            config.initial_window(u64::MAX - 1800).reference(reference);
            let mut bbr = Bbr::new(Arc::new(config), mtu as u16);
            let t0 = Instant::now();
            let p0 = send(&mut bbr, t0, 0, true);
            deliver(&mut bbr, t0 + Duration::from_millis(40), t0, p0);
            bbr.on_end_acks(
                t0 + Duration::from_millis(40),
                0,
                u64::MAX,
                Some(Duration::from_millis(100)),
                [u64::MAX; 3],
            );
            for path_rtt in [None, Some(Duration::from_millis(100))] {
                let metrics = bbr.metrics(path_rtt);
                assert_eq!(metrics.pacing_rate, Some(u64::MAX), "{reference:?}");
                assert_eq!(metrics.send_quantum, Some(max_quantum), "{reference:?}");
            }
        }
    }

    #[test]
    fn application_limited_phase_checks_the_acknowledged_packet_space() {
        let mut rtt = BbrRtt::new(BbrReference::SingQuic);
        rtt.mark_app_limited([0, 20, 5]);
        rtt.on_delivered(SpaceId::Handshake, 19);
        rtt.on_delivered(SpaceId::Data, 4);
        assert!(rtt.is_app_limited());
        rtt.on_delivered(SpaceId::Data, 5);
        assert!(!rtt.is_app_limited());
    }

    #[test]
    fn first_positive_sample_after_consumed_quiescence_stays_in_startup() {
        let t0 = Instant::now();
        let mut bbr = stock_bbr();

        let first = send(&mut bbr, t0, 1, true);
        let t1 = t0 + Duration::from_millis(1);
        let second = send(&mut bbr, t1, 2, false);
        send_ack_only(&mut bbr, t1, 3);
        assert!(exiting_quiescence(&bbr.rtt));

        // Consume exiting_quiescence with a zero-delta ACK batch while keeping in_flight > 0,
        // isolating the initial min_rtt == None check from send-side quiescence suppression.
        acked(&mut bbr, t0, t0, first, PACKET);
        assert_eq!(bbr.mode, Mode::Startup);
        assert_eq!(bbr.rtt.duration(), Duration::ZERO);
        assert!(!exiting_quiescence(&bbr.rtt));

        // First positive RTT sample must initialize min_rtt and stay in Mode::Startup.
        let t_init = t0 + Duration::from_millis(40);
        acked(&mut bbr, t_init, t1, second, PACKET);
        assert_eq!(bbr.mode, Mode::Startup);
        assert_eq!(bbr.rtt.duration(), Duration::from_millis(39));
    }

    #[test]
    fn continuous_non_idle_app_limited_transfer_enters_and_exits_probe_rtt() {
        let t0 = Instant::now();
        let mut bbr = stock_bbr();

        let first = send(&mut bbr, t0, 1, true);
        send(&mut bbr, t0 + Duration::from_millis(1), 2, false);
        let t_init = t0 + Duration::from_millis(40);
        acked(&mut bbr, t_init, t0, first, PACKET);
        assert_eq!(bbr.mode, Mode::Startup);
        assert!(!exiting_quiescence(&bbr.rtt));

        // Continuous in_flight > 0 past 10 s must enter Mode::ProbeRtt.
        let t_send_exp = t_init + Duration::from_secs(11);
        let third = send(&mut bbr, t_send_exp, 3, false);
        assert!(!exiting_quiescence(&bbr.rtt));
        let t_exp = t_send_exp + Duration::from_millis(60);
        acked(&mut bbr, t_exp, t_send_exp, third, PACKET);
        assert_eq!(bbr.mode, Mode::ProbeRtt);
        assert_eq!(bbr.rtt.duration(), Duration::from_millis(60));

        // Past 200 ms + round_start with a larger RTT sample (70 ms > 60 ms) exits ProbeRtt
        // and refreshes min_rtt timestamp to t_exit.
        let t_send_exit = t_exp + Duration::from_millis(210);
        let fourth = send(&mut bbr, t_send_exit, 4, false);
        let t_exit = t_send_exit + Duration::from_millis(70);
        acked(&mut bbr, t_exit, t_send_exit, fourth, PACKET);
        assert_eq!(bbr.mode, Mode::Startup);
        assert_eq!(bbr.rtt.duration(), Duration::from_millis(60));
    }

    #[test]
    fn mihomo_quiescence_is_a_packet_that_leaves_the_flight_empty() {
        let now = Instant::now();
        let mut bbr = stock_bbr();
        bbr.mark_app_limited([u64::MAX; 3]);

        let first = send(&mut bbr, now, 1, true);
        assert!(!first.app_limited, "the connection's idle mark was taken");
        let beside_data = PacketSent {
            bytes: 0,
            ack_eliciting: false,
            ..packet(2, false)
        };
        bbr.on_packet_sent(now, beside_data);
        assert!(!exiting_quiescence(&bbr.rtt));

        send_ack_only(&mut bbr, now, 3);
        assert!(exiting_quiescence(&bbr.rtt));
    }

    #[test]
    fn hysteria2_requires_application_limited_state_at_zero_in_flight() {
        let mut config = BbrConfig::default();
        config.reference(BbrReference::SingQuic);
        let mut bbr = Bbr::new(Arc::new(config), 1252);
        let now = Instant::now();

        send(&mut bbr, now, 0, true);
        send_ack_only(&mut bbr, now, 1);
        assert!(!exiting_quiescence(&bbr.rtt));
        bbr.mark_app_limited([u64::MAX; 3]);
        send(&mut bbr, now, 2, false);
        assert!(!exiting_quiescence(&bbr.rtt));
        assert!(send(&mut bbr, now, 3, true).app_limited);
        assert!(exiting_quiescence(&bbr.rtt));
    }

    #[test]
    fn retry_ack_does_not_supply_bbr_delivery_or_rtt_samples() {
        let now = Instant::now();
        let rtt = RttEstimator::new(Duration::from_millis(333));
        let mut bbr = stock_bbr();
        send(&mut bbr, now, 0, true);
        bbr.on_ack(
            now + Duration::from_millis(10),
            Inferred(now),
            PACKET,
            false,
            &rtt,
        );
        assert_eq!(bbr.sampler.total_acked(), 0);
        let retry_send = now + Duration::from_millis(15);
        let record = send(&mut bbr, retry_send, 1, true);
        let real_ack = retry_send + Duration::from_millis(50);
        acked(&mut bbr, real_ack, retry_send, record, 0);
        assert_eq!(bbr.rtt.duration(), Duration::from_millis(50));
    }

    #[test]
    fn exiting_quiescence_and_retry_inferred_ack_behave_consistently() {
        let rtt = RttEstimator::new(Duration::from_millis(333));
        let t0 = Instant::now();
        let mut bbr = stock_bbr();

        // Retry inferred delivery cannot initialize the RTT sample.
        send(&mut bbr, t0, 0, true);
        bbr.on_ack(
            t0 + Duration::from_millis(10),
            Inferred(t0),
            PACKET,
            false,
            &rtt,
        );
        let t_retry = t0 + Duration::from_millis(12);
        let first = send(&mut bbr, t_retry, 1, true);
        let t_init = t_retry + Duration::from_millis(50);
        acked(&mut bbr, t_init, t_retry, first, 0);
        assert_eq!(bbr.mode, Mode::Startup);
        assert_eq!(bbr.rtt.duration(), Duration::from_millis(50));
        assert!(!exiting_quiescence(&bbr.rtt));

        // Idle > 10 s -> send sets exiting_quiescence; the ACK refreshes min_rtt without
        // entering Mode::ProbeRtt.
        let t_resume = t_init + Duration::from_secs(11);
        send_ack_only(&mut bbr, t_resume, 2);
        assert!(exiting_quiescence(&bbr.rtt));
        let second = send(&mut bbr, t_resume, 3, true);
        let t_ack = t_resume + Duration::from_millis(55);
        acked(&mut bbr, t_ack, t_resume, second, PACKET);
        assert_eq!(bbr.mode, Mode::Startup);
        assert_eq!(bbr.rtt.duration(), Duration::from_millis(55));
        assert!(!exiting_quiescence(&bbr.rtt));
    }

    #[test]
    fn standard_tuning_does_not_hold_probe_bw_drain_past_one_rtt() {
        let mut bbr = stock_bbr();
        let now = Instant::now();
        bbr.mode = Mode::ProbeBw;
        (bbr.current_cycle_offset, bbr.pacing_gain) = (1, 0.75);
        bbr.last_cycle_start = Some(now);
        bbr.update_gain_cycle_phase(now + Duration::from_secs(1), u64::MAX, u64::MAX);
        assert_eq!(bbr.pacing_gain, 1.0);
    }

    #[test]
    fn metrics_publishes_explicit_rate_floor_four_ms_burst_and_min_delay() {
        let mtu = 1252u64;
        for reference in [BbrReference::Mihomo, BbrReference::SingQuic] {
            let mut cfg = BbrConfig::default();
            cfg.initial_window(32 * PACKET).reference(reference);
            let mut bbr = Bbr::new(Arc::new(cfg), mtu as u16);

            // Unmeasured: high_gain * init_cwnd / 100 ms.
            let unmeasured = bbr.metrics(None);
            let expected_unmeasured =
                (f64::from(K_DEFAULT_HIGH_GAIN) * (32 * PACKET * 10) as f64) as u64;
            assert_eq!(unmeasured.pacing_rate, Some(expected_unmeasured * 8));
            assert_eq!(
                unmeasured.send_quantum,
                Some((expected_unmeasured * 4 / 1_000).max(10 * mtu))
            );
            assert_eq!(unmeasured.min_pacing_delay, Some(Duration::from_millis(1)));

            // Path min RTT overrides the 100 ms fallback while model RTT is zero.
            let from_path = bbr.metrics(Some(Duration::from_millis(20)));
            let expected_path = (f64::from(K_DEFAULT_HIGH_GAIN) * (32 * PACKET * 50) as f64) as u64;
            assert_eq!(from_path.pacing_rate, Some(expected_path * 8));
            assert_eq!(from_path.send_quantum, Some(expected_path * 4 / 1_000));

            // Model RTT takes precedence over path_min_rtt when pacing_rate is still unset.
            let t0 = Instant::now();
            bbr.rtt.finish_event(t0, Some(Duration::from_millis(30)));
            let from_model = bbr.metrics(Some(Duration::from_millis(20)));
            let expected_model = (f64::from(K_DEFAULT_HIGH_GAIN)
                * bytes_per_second(32 * PACKET, Duration::from_millis(30)).unwrap() as f64)
                as u64;
            assert_eq!(from_model.pacing_rate, Some(expected_model * 8));

            // Rate floor (65,536 B/s = mihomo bbr_sender.go:26, sing-quic :25) and ten-packet floor.
            bbr.pacing_rate = 1_000;
            let floored = bbr.metrics(None);
            assert_eq!(floored.pacing_rate, Some(65_536 * 8));
            assert_eq!(floored.send_quantum, Some(10 * mtu));

            // Unified 4 ms burst for both Mihomo and SingQuic references.
            bbr.pacing_rate = 50_000_000;
            let high = bbr.metrics(None);
            assert_eq!(high.pacing_rate, Some(50_000_000 * 8));
            assert_eq!(high.send_quantum, Some(200_000), "{reference:?}");
            assert_eq!(high.min_pacing_delay, Some(Duration::from_millis(1)));
        }
    }

    #[test]
    fn event_takes_strict_max_sample_and_full_bw_uses_last_valid_sample_phase() {
        let ms = Duration::from_millis;

        // Case 1: pkt 2 (80 KB/s, app_limited=false) followed by pkt 3 (48 KB/s, app_limited=true).
        // Strict max picks pkt 2 (not app_limited), while full-bw sees pkt 3 (app_limited=true)
        // so round_wo_bw_gain does not increment.
        let t0 = Instant::now();
        let mut bbr = stock_bbr();
        let p0 = send(&mut bbr, t0, 0, true);
        acked(&mut bbr, t0 + ms(10), t0, p0, PACKET);
        let p1 = send(&mut bbr, t0 + ms(10), 1, false);
        let mut p2 = send(&mut bbr, t0 + ms(11), 2, false);
        acked(&mut bbr, t0 + ms(20), t0 + ms(10), p1, PACKET);
        let mut p3 = send(&mut bbr, t0 + ms(35), 3, false);
        p2.app_limited = false;
        p3.app_limited = true;
        bbr.bw_at_last_round = bbr.max_bandwidth.get();
        bbr.round_wo_bw_gain = 0;
        let rtt = RttEstimator::new(ms(40));
        bbr.on_ack(
            t0 + ms(40),
            Acked(t0 + ms(11), Some(p2)),
            PACKET,
            false,
            &rtt,
        );
        bbr.on_ack(
            t0 + ms(40),
            Acked(t0 + ms(35), Some(p3)),
            PACKET,
            false,
            &rtt,
        );
        settle(&mut bbr, t0 + ms(40), PACKET);
        assert!(bbr.sampler.app_limited_at_last_sample());
        assert_eq!(bbr.round_wo_bw_gain, 0);

        // Case 2: equal-rate tie (60 KB/s vs 60 KB/s): pkt 2 is app_limited=true, pkt 3 is
        // app_limited=false. Strict `>` keeps pkt 2's app_limited=true for the filter (so the
        // tied lower-than-best sample does not enter the filter), while last valid sample is
        // app_limited=false so round_wo_bw_gain increments.
        let mut bbr2 = stock_bbr();
        let p0 = send(&mut bbr2, t0, 0, true);
        acked(&mut bbr2, t0 + ms(10), t0, p0, PACKET);
        let p1 = send(&mut bbr2, t0 + ms(10), 1, false);
        let mut p2 = send(&mut bbr2, t0 + ms(11), 2, false);
        acked(&mut bbr2, t0 + ms(20), t0 + ms(10), p1, PACKET);
        // Set round_count far ahead so a non-app-limited sample would expire the 120 KB/s max.
        bbr2.round_count = 15;
        // At t0+50ms: p2 has ack_rate = 2400/40ms = 60,000 B/s; p3 sent at t0+50ms has
        // send_rate = 2400/40ms = 60,000 B/s (< ack_rate 2400/30ms = 80,000 B/s) -> exact tie.
        let mut p3 = send(&mut bbr2, t0 + ms(50), 3, false);
        p2.app_limited = true;
        p3.app_limited = false;
        bbr2.bw_at_last_round = bbr2.max_bandwidth.get();
        bbr2.round_wo_bw_gain = 0;
        bbr2.on_ack(
            t0 + ms(50),
            Acked(t0 + ms(11), Some(p2)),
            PACKET,
            false,
            &rtt,
        );
        bbr2.on_ack(
            t0 + ms(50),
            Acked(t0 + ms(50), Some(p3)),
            PACKET,
            false,
            &rtt,
        );
        settle(&mut bbr2, t0 + ms(50), PACKET);
        assert_eq!(bbr2.max_bandwidth.get(), 120_000);
        assert!(!bbr2.sampler.app_limited_at_last_sample());
        assert_eq!(bbr2.round_wo_bw_gain, 1);
    }

    #[test]
    fn bandwidth_filter_expires_after_ten_rounds_for_unlimited_samples_only() {
        let ms = Duration::from_millis;
        // High sample at round 1: 1200 B / 1 ms = 1,200,000 B/s.
        // Subsequent rounds deliver 1200 B / 5 ms = 240,000 B/s.
        for app_limited in [true, false] {
            let t0 = Instant::now();
            let mut bbr = stock_bbr();
            let first = send(&mut bbr, t0, 0, true);
            acked(&mut bbr, t0 + ms(1), t0, first, 0);
            assert_eq!(bbr.round_count, 1);
            assert_eq!(bbr.max_bandwidth.get(), 1_200_000);

            let mut now = t0 + ms(1);
            for round in 2..=12u64 {
                let mut rec = send(&mut bbr, now, round, true);
                rec.app_limited = app_limited;
                now += ms(5);
                acked(&mut bbr, now, now - ms(5), rec, 0);
                assert_eq!(bbr.round_count, round);
                if round <= 11 || app_limited {
                    assert_eq!(
                        bbr.max_bandwidth.get(),
                        1_200_000,
                        "round {round} app_limited {app_limited}"
                    );
                } else {
                    assert_eq!(
                        bbr.max_bandwidth.get(),
                        240_000,
                        "round {round} must expire"
                    );
                }
            }
        }
    }

    #[test]
    fn unadmitted_and_recordless_acks_leave_model_and_phase_unchanged() {
        let ms = Duration::from_millis;
        let t0 = Instant::now();
        let mut foreign = stock_bbr();
        let foreign_rec = send(&mut foreign, t0, 15, true);

        let mut cfg = BbrConfig::default();
        cfg.reference(BbrReference::SingQuic);
        let mut bbr = Bbr::new(Arc::new(cfg), 1252);
        bbr.mark_app_limited([0, 0, 10]);

        let rtt = RttEstimator::new(ms(40));
        // Before sending any own packet, foreign pn=15 (past boundary 10) is rejected.
        bbr.on_ack(t0 + ms(20), Acked(t0, None), PACKET, false, &rtt);
        bbr.on_ack(
            t0 + ms(20),
            Acked(t0, Some(foreign_rec)),
            PACKET,
            false,
            &rtt,
        );
        settle(&mut bbr, t0 + ms(20), PACKET);
        assert_eq!(bbr.sampler.total_acked(), 0);
        assert_eq!(bbr.rtt.duration(), Duration::ZERO);
        assert!(bbr.rtt.is_app_limited());
        assert_eq!(bbr.round_count, 0);

        // After sending own pn=20, foreign pn=15 (< first_sent 20, yet >= boundary 10) is still rejected.
        let _own = send(&mut bbr, t0 + ms(21), 20, true);
        bbr.on_ack(
            t0 + ms(30),
            Acked(t0, Some(foreign_rec)),
            PACKET,
            false,
            &rtt,
        );
        settle(&mut bbr, t0 + ms(30), PACKET);
        assert_eq!(bbr.sampler.total_acked(), 0);
        assert_eq!(bbr.rtt.duration(), Duration::ZERO);
        assert!(bbr.rtt.is_app_limited());
        assert_eq!(bbr.round_count, 0);
    }

    #[test]
    fn empty_ack_event_changes_neither_phase_nor_quiescence() {
        let ms = Duration::from_millis;
        let t0 = Instant::now();
        let mut bbr = stock_bbr();

        let p0 = send(&mut bbr, t0, 0, true);
        acked(&mut bbr, t0 + ms(40), t0, p0, PACKET);
        assert_eq!(bbr.rtt.duration(), ms(40));
        assert!(!bbr.rtt.is_app_limited());

        let t_idle = t0 + ms(40) + Duration::from_secs(11);
        send_ack_only(&mut bbr, t_idle, 1);
        assert!(exiting_quiescence(&bbr.rtt));

        // Empty settlement (0 bytes delivered, 0 lost) with prior_in_flight = 0 < target(1.0)
        // must neither mark app_limited nor consume exiting_quiescence.
        bbr.on_end_acks(t_idle, 0, 0, None, [u64::MAX; 3]);
        assert!(exiting_quiescence(&bbr.rtt));
        assert!(!bbr.rtt.is_app_limited());

        let p1 = send(&mut bbr, t_idle, 2, true);
        assert!(!p1.app_limited);
        acked(&mut bbr, t_idle + ms(50), t_idle, p1, PACKET);
        assert_eq!(bbr.mode, Mode::Startup);
        assert_eq!(bbr.rtt.duration(), ms(50));
    }

    #[test]
    fn losses_admit_only_own_packets_and_settle_once_even_without_delivery() {
        let now = Instant::now();
        let mut old = stock_bbr();
        let old_rec = send(&mut old, now, 10, true);

        let mut bbr = stock_bbr();
        let own_rec = send(&mut bbr, now, 20, true);

        bbr.on_packet_lost(PACKET as u16, 10, now, Some(&old_rec));
        bbr.on_packet_lost(PACKET as u16, 10, now, None);
        settle(&mut bbr, now, PACKET);
        assert_eq!(bbr.recovery_state, RecoveryState::NotInRecovery);
        assert_eq!(bbr.recovery_window, 0);

        bbr.on_packet_lost(PACKET as u16, 20, now, Some(&own_rec));
        settle(&mut bbr, now, 10 * PACKET);
        assert_eq!(bbr.recovery_state, RecoveryState::Conservation);
        let win_after_first = bbr.recovery_window;
        assert_eq!(win_after_first, 10 * PACKET);
        assert!(!bbr.loss_state.has_losses());

        // Subsequent empty settlement must not re-apply the loss.
        settle(&mut bbr, now + Duration::from_millis(10), 10 * PACKET);
        assert_eq!(bbr.recovery_window, win_after_first);
    }

    #[test]
    fn mihomo_low_flight_checks_target_before_model_update_and_probe_bw_uses_prior_in_flight() {
        let ms = Duration::from_millis;
        let t0 = Instant::now();
        let mut bbr = stock_bbr();

        // Establish min_rtt = 40 ms and bw = 1,200,000 B/s => target(1.0) = 48,000 B.
        let p0 = send(&mut bbr, t0, 0, true);
        acked(&mut bbr, t0 + ms(40), t0, p0, PACKET);
        bbr.max_bandwidth.update_max(bbr.round_count, 1_200_000);
        assert_eq!(bbr.get_target_cwnd(1.0), 48_000);

        // Deliver a faster sample (80 * 1200 B = 96,000 B over 40 ms => 2,400,000 B/s, keeping
        // min_rtt = 40 ms and raising target(1.0) to 96,000 B) while prior_in_flight = 50,000 >=
        // old target 48,000. Must NOT mark app_limited.
        let t1 = t0 + ms(41);
        let fast_recs: Vec<_> = (1..=80u64).map(|i| send(&mut bbr, t1, i, i == 1)).collect();
        for rec in fast_recs {
            deliver(&mut bbr, t1 + ms(40), t1, rec);
        }
        bbr.on_end_acks(t1 + ms(40), 0, 50_000, None, [u64::MAX; 3]);
        assert_eq!(bbr.get_target_cwnd(1.0), 96_000);
        assert!(!bbr.rtt.is_app_limited());

        // Now prior_in_flight = 50,000 < current target 96,000 => MUST mark app_limited.
        let t2 = t1 + ms(41);
        let p2 = send(&mut bbr, t2, 81, true);
        deliver(&mut bbr, t2 + ms(40), t2, p2);
        bbr.on_end_acks(t2 + ms(40), 100_000, 50_000, None, [u64::MAX; 3]);
        assert!(bbr.rtt.is_app_limited());

        // ProbeBw high gain (1.25) checks prior_in_flight, not post-ack in_flight.
        bbr.mode = Mode::ProbeBw;
        (bbr.current_cycle_offset, bbr.pacing_gain) = (0, 1.25);
        bbr.last_cycle_start = Some(t2);
        let target_high = bbr.get_target_cwnd(1.25);
        bbr.update_gain_cycle_phase(t2 + ms(100), 0, target_high);
        assert_eq!(bbr.pacing_gain, 0.75);

        (bbr.current_cycle_offset, bbr.pacing_gain) = (0, 1.25);
        bbr.last_cycle_start = Some(t2);
        bbr.update_gain_cycle_phase(t2 + ms(100), target_high * 2, target_high - 1);
        assert_eq!(bbr.pacing_gain, 1.25);
    }

    #[test]
    fn unsampled_delivery_advances_round_and_preserves_last_valid_phase_and_min_rtt() {
        let ms = Duration::from_millis;
        let t0 = Instant::now();
        let mut bbr = stock_bbr();

        // Unsampled delivery: total_acked and round advance, min_rtt stays zero,
        // app_limited_at_last_sample is untouched.
        let mut p0 = send(&mut bbr, t0, 0, true);
        p0.last_ack_time = None;
        p0.app_limited = true;
        acked(&mut bbr, t0 + ms(10), t0, p0, PACKET);
        assert_eq!(bbr.sampler.total_acked(), PACKET);
        assert_eq!(bbr.round_count, 1);
        assert_eq!(bbr.rtt.duration(), Duration::ZERO);
        assert!(!bbr.sampler.app_limited_at_last_sample());

        // Establish a real sample, then expire it via unsampled deliveries (which feed 0).
        let p1 = send(&mut bbr, t0 + ms(20), 1, true);
        acked(&mut bbr, t0 + ms(30), t0 + ms(20), p1, PACKET);
        assert_eq!(bbr.max_bandwidth.get(), 120_000);
        let mut now = t0 + ms(30);
        for i in 2..=13u64 {
            let mut rec = send(&mut bbr, now, i, true);
            rec.last_ack_time = None;
            now += ms(10);
            acked(&mut bbr, now, now - ms(10), rec, PACKET);
        }
        assert_eq!(bbr.max_bandwidth.get(), 0);

        // Mixed batch: valid pkt (app_limited=false) followed by invalid pkt (app_limited=true)
        // preserves the valid packet's phase.
        let p_valid = send(&mut bbr, now, 20, true);
        let mut p_invalid = send(&mut bbr, now + ms(1), 21, false);
        p_invalid.last_ack_time = None;
        p_invalid.app_limited = true;
        deliver(&mut bbr, now + ms(10), now, p_valid);
        deliver(&mut bbr, now + ms(10), now + ms(1), p_invalid);
        settle(&mut bbr, now + ms(10), PACKET);
        assert!(!bbr.sampler.app_limited_at_last_sample());
    }

    #[test]
    fn first_pacing_rate_uses_path_min_rtt_not_model_rtt() {
        let ms = Duration::from_millis;
        let t0 = Instant::now();
        let mut bbr = stock_bbr();
        let p0 = send(&mut bbr, t0, 0, true);
        deliver(&mut bbr, t0 + ms(40), t0, p0);
        bbr.on_end_acks(t0 + ms(40), 0, u64::MAX, Some(ms(10)), [u64::MAX; 3]);

        assert_eq!(bbr.rtt.duration(), ms(40));
        assert_eq!(
            bbr.pacing_rate,
            bytes_per_second(bbr.init_cwnd, ms(10)).unwrap()
        );
    }

    #[test]
    fn ack_aggregation_uses_admitted_delivery_current_round_and_updated_bandwidth() {
        let ms = Duration::from_millis;
        let t0 = Instant::now();
        let mut bbr = stock_bbr();
        bbr.is_at_full_bandwidth = true;

        // Round 1: deliver 10 packets over 120 ms => bw = 100,000 B/s, epoch_bytes = 12,000.
        let recs: Vec<_> = (0..10).map(|i| send(&mut bbr, t0, i, i == 0)).collect();
        let t1 = t0 + ms(120);
        for rec in recs {
            deliver(&mut bbr, t1, t0, rec);
        }
        settle(&mut bbr, t1, 10 * PACKET);
        assert_eq!(bbr.round_count, 1);
        assert_eq!(bbr.max_bandwidth.get(), 100_000);
        assert_eq!(bbr.ack_aggregation.aggregation_epoch_bytes, 12_000);
        assert_eq!(bbr.ack_aggregation.max_ack_height.get(), 0);

        // Loss-only event must leave aggregation state untouched.
        let lost = send(&mut bbr, t1 + ms(1), 10, false);
        bbr.on_packet_lost(PACKET as u16, 10, t1 + ms(5), Some(&lost));
        settle(&mut bbr, t1 + ms(5), 10 * PACKET);
        assert_eq!(bbr.ack_aggregation.aggregation_epoch_bytes, 12_000);
        assert_eq!(bbr.ack_aggregation.max_ack_height.get(), 0);

        // Round 2 at t1 + 20 ms: deliver 10 packets (12,000 B) with 400,000 B/s sample
        // (12,000 B over 30 ms ack_interval; construct via 12,000 B over 30 ms).
        let t2 = t1 + ms(20);
        let mut fast: Vec<_> = (11..21)
            .map(|i| send(&mut bbr, t1 + ms(10), i, false))
            .collect();
        // Set anchor to t2 - 30 ms so ack_rate = 12,000 / 30 ms = 400,000 B/s while
        // send_rate = 12,000 / 10 ms = 1,200,000 B/s => sample = 400,000 B/s.
        for rec in &mut fast {
            rec.last_ack_time = Some(t2 - ms(30));
            rec.last_acked_sent_time = Some(t1);
            rec.total_sent_at_last_ack = bbr.sampler.total_sent() - 10 * PACKET;
        }
        for rec in fast {
            deliver(&mut bbr, t2, t1 + ms(10), rec);
        }
        settle(&mut bbr, t2, 10 * PACKET);
        assert_eq!(bbr.round_count, 2);
        assert_eq!(bbr.max_bandwidth.get(), 400_000);
        // Expected over 20 ms at updated 400,000 B/s is 8,000 B (not 2,000 B at old 100,000 B/s).
        // epoch_bytes = 12,000 + 12,000 = 24,000; diff = 24,000 - 8,000 = 16,000.
        assert_eq!(bbr.ack_aggregation.max_ack_height.get(), 16_000);

        // Verify the height was stamped at round 2 (survives through round 12, expires at 13).
        let mut t = t2;
        for step in 0..10u64 {
            t += ms(100);
            let rec = send(&mut bbr, t, 30 + step, true);
            acked(&mut bbr, t + ms(10), t, rec, PACKET);
        }
        assert_eq!(bbr.round_count, 12);
        assert_eq!(bbr.ack_aggregation.max_ack_height.get(), 16_000);
        t += ms(100);
        let rec = send(&mut bbr, t, 40, true);
        acked(&mut bbr, t + ms(10), t, rec, PACKET);
        assert_eq!(bbr.round_count, 13);
        // After round 13, 16,000 stamped at round 2 has aged out (13 - 2 = 11 > 10).
        // Trigger one non-resetting ack aggregation update at round 13 to evict it.
        let rec2 = send(&mut bbr, t + ms(10), 41, false);
        acked(&mut bbr, t + ms(11), t + ms(10), rec2, PACKET);
        assert!(bbr.ack_aggregation.max_ack_height.get() < 16_000);
    }

    #[test]
    fn rounds_advance_by_delivery_order_across_spaces_and_ack_only_packets() {
        let ms = Duration::from_millis;
        let t0 = Instant::now();
        let mut bbr = stock_bbr();

        let hs = bbr
            .on_packet_sent(
                t0,
                PacketSent {
                    space: SpaceId::Handshake,
                    number: 0,
                    bytes: PACKET,
                    ack_eliciting: true,
                    flight_was_empty: true,
                },
            )
            .unwrap();
        let d0 = send(&mut bbr, t0 + ms(1), 0, false);
        send_ack_only(&mut bbr, t0 + ms(2), 100);

        // Acking an ACK-only packet (no record) does not advance rounds.
        let rtt = RttEstimator::new(ms(40));
        bbr.on_ack(t0 + ms(5), Acked(t0 + ms(2), None), 0, false, &rtt);
        settle(&mut bbr, t0 + ms(5), 2 * PACKET);
        assert_eq!(bbr.round_count, 0);

        // Acking Handshake pkt 0 advances round 0 -> 1 and marks round_end = total_sent (2*PACKET).
        acked(&mut bbr, t0 + ms(10), t0, hs, PACKET);
        assert_eq!(bbr.round_count, 1);

        // Data pkt 0 was sent before round_end, so acking it stays in round 1.
        let d1 = send(&mut bbr, t0 + ms(11), 1, false);
        acked(&mut bbr, t0 + ms(12), t0 + ms(1), d0, PACKET);
        assert_eq!(bbr.round_count, 1);

        // Data pkt 1 was sent after round_end, so acking it advances round 1 -> 2.
        acked(&mut bbr, t0 + ms(20), t0 + ms(11), d1, 0);
        assert_eq!(bbr.round_count, 2);
    }
}
