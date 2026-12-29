use std::any::Any;
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, Instant};

use concord_common::sync::lock;
use quinn::congestion::{AckedSendTime, Controller, ControllerFactory, DeliveryRecord, PacketSent};
use quinn_proto::RttEstimator;
use quinn_proto::congestion::ControllerMetrics;

const SLOT_COUNT: u64 = 5;
const MIN_SAMPLES: u64 = 50;
const MIN_ACK_RATE: f64 = 0.8;
const UNKNOWN_RTT_WINDOW: u64 = 10_240;
const MIN_PACING_DELAY: Duration = Duration::from_millis(1);
const HYSTERIA_INITIAL_MTU: u64 = 1252;
const MAX_BURST_PACKETS: u64 = 10;
const HYSTERIA_BURST_INTERVAL: Duration = Duration::from_millis(4);
const BRUTAL_BURST_MULTIPLIER: u64 = 4;
const HYSTERIA_WINDOW_FACTOR: f64 = 1.5;
const BRUTAL_WINDOW_FACTOR: f64 = 2.0;

struct BrutalProfile {
    burst_nanos: u128,
    window_factor: f64,
    min_window_bytes: u64,
    min_window_packets: u64,
    admission_slack: u64,
    estimate_rtt: fn(&RttEstimator) -> Duration,
}

const HYSTERIA_PROFILE: BrutalProfile = BrutalProfile {
    burst_nanos: HYSTERIA_BURST_INTERVAL.as_nanos(),
    window_factor: HYSTERIA_WINDOW_FACTOR,
    min_window_bytes: 1,
    min_window_packets: 0,
    admission_slack: 0,
    estimate_rtt: RttEstimator::conservative,
};
const DOUBLED_PROFILE: BrutalProfile = BrutalProfile {
    burst_nanos: MIN_PACING_DELAY.as_nanos() * BRUTAL_BURST_MULTIPLIER as u128,
    window_factor: BRUTAL_WINDOW_FACTOR,
    min_window_bytes: 0,
    min_window_packets: 1,
    admission_slack: 1,
    estimate_rtt: RttEstimator::get,
};

#[derive(Clone, Copy)]
struct Slot {
    second: u64,
    acks: u64,
    losses: u64,
}

/// Hysteria's fixed-rate sender: the rate is the one the server granted, scaled
/// up by the recent loss so that the goodput stays at it.
#[derive(Clone)]
pub struct Brutal {
    bytes_per_sec: u64,
    profile: &'static BrutalProfile,
    mtu: u64,
    epoch: Instant,
    slots: [Slot; SLOT_COUNT as usize],
    ack_rate: f64,
    rtt: Duration,
}

impl Brutal {
    pub fn hysteria(bytes_per_sec: u64, rtt: Duration, now: Instant) -> Self {
        Self::with_profile(
            bytes_per_sec,
            &HYSTERIA_PROFILE,
            HYSTERIA_INITIAL_MTU,
            rtt,
            now,
        )
    }

    pub fn hysteria2(bytes_per_sec: u64, rtt: Duration, now: Instant) -> Self {
        Self::with_profile(
            bytes_per_sec,
            &DOUBLED_PROFILE,
            HYSTERIA_INITIAL_MTU,
            rtt,
            now,
        )
    }

    pub fn shadowquic(bytes_per_sec: u64, rtt: Duration, now: Instant) -> Self {
        Self::with_profile(
            bytes_per_sec,
            &DOUBLED_PROFILE,
            crate::INITIAL_PACKET_SIZE,
            rtt,
            now,
        )
    }

    fn with_profile(
        bytes_per_sec: u64,
        profile: &'static BrutalProfile,
        mtu: u64,
        rtt: Duration,
        now: Instant,
    ) -> Self {
        Brutal {
            bytes_per_sec,
            profile,
            mtu,
            epoch: now,
            slots: [Slot {
                second: u64::MAX,
                acks: 0,
                losses: 0,
            }; SLOT_COUNT as usize],
            ack_rate: 1.0,
            rtt,
        }
    }

    fn pacing_rate(&self) -> u64 {
        (self.bytes_per_sec as f64 / self.ack_rate) as u64
    }

    fn burst(&self) -> u64 {
        let by_rate = (u128::from(self.pacing_rate()).saturating_mul(self.profile.burst_nanos)
            / 1_000_000_000) as u64;
        by_rate.max(MAX_BURST_PACKETS * self.mtu)
    }

    fn reference_window(&self) -> u64 {
        if self.rtt.is_zero() {
            return UNKNOWN_RTT_WINDOW;
        }
        let window =
            (self.bytes_per_sec as f64 * self.rtt.as_secs_f64() * self.profile.window_factor
                / self.ack_rate) as u64;
        window.max(self.profile.min_window_bytes + self.profile.min_window_packets * self.mtu)
    }

    fn admission_window(&self, reference_window: u64) -> u64 {
        // Quinn reserves the next packet before admission; the references compare bytes already in flight.
        reference_window
            .saturating_add(self.mtu)
            .saturating_add(self.profile.admission_slack)
    }

    fn second(&self, now: Instant) -> u64 {
        now.saturating_duration_since(self.epoch).as_secs()
    }

    fn slot_mut(&mut self, second: u64) -> Option<&mut Slot> {
        let slot = self.slots.get_mut((second % SLOT_COUNT) as usize)?;
        if slot.second != second {
            *slot = Slot {
                second,
                acks: 0,
                losses: 0,
            };
        }
        Some(slot)
    }

    fn refresh_ack_rate(&mut self, second: u64) {
        let oldest = second.saturating_sub(SLOT_COUNT);
        let (mut acks, mut losses) = (0u64, 0u64);
        for slot in &self.slots {
            if slot.second != u64::MAX && slot.second >= oldest {
                acks += slot.acks;
                losses += slot.losses;
            }
        }
        self.ack_rate = if acks + losses < MIN_SAMPLES {
            1.0
        } else {
            (acks as f64 / (acks + losses) as f64).max(MIN_ACK_RATE)
        };
    }
}

impl Controller for Brutal {
    fn on_ack(
        &mut self,
        now: Instant,
        _sent: AckedSendTime,
        _bytes: u64,
        _app_limited: bool,
        rtt: &RttEstimator,
    ) {
        self.rtt = (self.profile.estimate_rtt)(rtt);
        let second = self.second(now);
        if let Some(slot) = self.slot_mut(second) {
            slot.acks += 1;
        }
    }

    fn on_end_acks(
        &mut self,
        now: Instant,
        _in_flight: u64,
        _prior_in_flight: u64,
        _path_min_rtt: Option<Duration>,
        _next_packet_numbers: [u64; 3],
    ) {
        let second = self.second(now);
        self.refresh_ack_rate(second);
    }

    fn on_packet_lost(
        &mut self,
        _bytes: u16,
        _pn: u64,
        now: Instant,
        _record: Option<&DeliveryRecord>,
    ) {
        let second = self.second(now);
        if let Some(slot) = self.slot_mut(second) {
            slot.losses += 1;
        }
        self.refresh_ack_rate(second);
    }

    fn on_congestion_event(
        &mut self,
        _now: Instant,
        _sent: Instant,
        _persistent: bool,
        _lost_bytes: u64,
    ) {
    }

    fn on_mtu_update(&mut self, new_mtu: u16) {
        self.mtu = u64::from(new_mtu);
    }

    fn window(&self) -> u64 {
        self.admission_window(self.reference_window())
    }

    fn metrics(&self, _path_min_rtt: Option<Duration>) -> ControllerMetrics {
        let mut metrics = ControllerMetrics::default();
        metrics.congestion_window = self.window();
        metrics.pacing_rate = Some(self.pacing_rate().saturating_mul(8));
        metrics.send_quantum = Some(self.burst());
        metrics.min_pacing_delay = Some(MIN_PACING_DELAY);
        metrics
    }

    fn clone_box(&self) -> Box<dyn Controller> {
        Box::new(self.clone())
    }

    fn initial_window(&self) -> u64 {
        self.admission_window(UNKNOWN_RTT_WINDOW)
    }

    fn into_any(self: Box<Self>) -> Box<dyn Any> {
        self
    }
}

/// A controller that can be replaced while the connection runs: Hysteria2
/// learns which one to use only from the server's reply to the auth request.
struct Switch {
    state: Arc<Mutex<SwitchState>>,
    factory: Arc<SwitchFactory>,
}

enum Inner {
    Brutal(Brutal),
    Other(Box<dyn Controller>),
}

impl Inner {
    fn as_controller(&self) -> &dyn Controller {
        match self {
            Inner::Brutal(brutal) => brutal,
            Inner::Other(controller) => controller.as_ref(),
        }
    }

    fn as_controller_mut(&mut self) -> &mut dyn Controller {
        match self {
            Inner::Brutal(brutal) => brutal,
            Inner::Other(controller) => controller.as_mut(),
        }
    }

    fn clone_inner(&self) -> Self {
        match self {
            Inner::Brutal(brutal) => Inner::Brutal(brutal.clone()),
            Inner::Other(controller) => Inner::Other(controller.clone_box()),
        }
    }

    fn clone_for_migration(&self, current_mtu: u16) -> Self {
        match self {
            Inner::Brutal(brutal) => {
                let mut next = brutal.clone();
                next.rtt = crate::INITIAL_RTT;
                next.on_mtu_update(current_mtu);
                Inner::Brutal(next)
            }
            Inner::Other(controller) => {
                let mut next = controller.clone_box();
                next.on_mtu_update(current_mtu);
                Inner::Other(next)
            }
        }
    }
}

struct SwitchState {
    inner: Inner,
    mtu: u16,
}

impl Controller for Switch {
    fn on_packet_sent(&mut self, now: Instant, packet: PacketSent) -> Option<DeliveryRecord> {
        let mut state = lock(&self.state);
        state.inner.as_controller_mut().on_packet_sent(now, packet)
    }

    fn mark_app_limited(&mut self, boundary: [u64; 3]) {
        let mut state = lock(&self.state);
        state.inner.as_controller_mut().mark_app_limited(boundary);
    }

    fn on_packet_lost(
        &mut self,
        bytes: u16,
        pn: u64,
        now: Instant,
        record: Option<&DeliveryRecord>,
    ) {
        lock(&self.state)
            .inner
            .as_controller_mut()
            .on_packet_lost(bytes, pn, now, record);
    }

    fn metrics(&self, path_min_rtt: Option<Duration>) -> ControllerMetrics {
        lock(&self.state)
            .inner
            .as_controller()
            .metrics(path_min_rtt)
    }

    fn on_ack(
        &mut self,
        now: Instant,
        sent: AckedSendTime,
        bytes: u64,
        app_limited: bool,
        rtt: &RttEstimator,
    ) {
        lock(&self.state)
            .inner
            .as_controller_mut()
            .on_ack(now, sent, bytes, app_limited, rtt);
    }

    fn on_end_acks(
        &mut self,
        now: Instant,
        in_flight: u64,
        prior_in_flight: u64,
        path_min_rtt: Option<Duration>,
        next_packet_numbers: [u64; 3],
    ) {
        lock(&self.state).inner.as_controller_mut().on_end_acks(
            now,
            in_flight,
            prior_in_flight,
            path_min_rtt,
            next_packet_numbers,
        )
    }

    fn on_congestion_event(
        &mut self,
        now: Instant,
        sent: Instant,
        persistent: bool,
        lost_bytes: u64,
    ) {
        lock(&self.state)
            .inner
            .as_controller_mut()
            .on_congestion_event(now, sent, persistent, lost_bytes);
    }

    fn on_mtu_update(&mut self, new_mtu: u16) {
        let mut state = lock(&self.state);
        state.mtu = new_mtu;
        state.inner.as_controller_mut().on_mtu_update(new_mtu);
    }

    fn window(&self) -> u64 {
        lock(&self.state).inner.as_controller().window()
    }

    fn clone_box(&self) -> Box<dyn Controller> {
        let mut active = lock(&self.factory.active);
        let (inner, mtu) = {
            let current = lock(&self.state);
            (current.inner.clone_inner(), current.mtu)
        };
        self.factory.register(&mut active, inner, mtu)
    }

    fn initial_window(&self) -> u64 {
        lock(&self.state).inner.as_controller().initial_window()
    }

    fn into_any(self: Box<Self>) -> Box<dyn Any> {
        self
    }
}

/// Per-connection controller factory that replaces every live path's controller
/// and carries the latest live controller state across `build_migrated`.
pub struct SwitchFactory {
    initial: Arc<dyn ControllerFactory + Send + Sync>,
    active: Mutex<Vec<Weak<Mutex<SwitchState>>>>,
}

impl SwitchFactory {
    pub fn new(initial: Arc<dyn ControllerFactory + Send + Sync>) -> Arc<Self> {
        Arc::new(SwitchFactory {
            initial,
            active: Mutex::new(Vec::new()),
        })
    }

    fn apply_all(&self, mut build: impl FnMut(u16) -> Inner) {
        lock(&self.active).retain(|weak| {
            let Some(switch) = weak.upgrade() else {
                return false;
            };
            let mut slot = lock(&switch);
            slot.inner = build(slot.mtu);
            true
        });
    }

    fn register(
        self: &Arc<Self>,
        active: &mut Vec<Weak<Mutex<SwitchState>>>,
        inner: Inner,
        mtu: u16,
    ) -> Box<dyn Controller> {
        active.retain(|weak| weak.strong_count() > 0);
        let switch = Arc::new(Mutex::new(SwitchState { inner, mtu }));
        active.push(Arc::downgrade(&switch));
        Box::new(Switch {
            state: switch,
            factory: self.clone(),
        })
    }

    /// Replaces the controller on every live path using `factory`.
    /// Subsequent migrations inherit the replacement.
    pub fn rebuild(&self, factory: Arc<dyn ControllerFactory + Send + Sync>) {
        let now = Instant::now();
        self.apply_all(|mtu| Inner::Other(factory.clone().build(now, mtu)));
    }

    /// Replaces the controller on every live path using `controller`.
    /// Subsequent migrations inherit the replacement.
    pub fn replace_brutal(&self, controller: Brutal) {
        self.apply_all(|mtu| {
            let mut next = controller.clone();
            next.on_mtu_update(mtu);
            Inner::Brutal(next)
        });
    }
}

impl ControllerFactory for SwitchFactory {
    fn build(self: Arc<Self>, now: Instant, current_mtu: u16) -> Box<dyn Controller> {
        let mut active = lock(&self.active);
        let inner = Inner::Other(self.initial.clone().build(now, current_mtu));
        self.register(&mut active, inner, current_mtu)
    }

    fn build_migrated(self: Arc<Self>, now: Instant, current_mtu: u16) -> Box<dyn Controller> {
        let mut active = lock(&self.active);
        let inner = match active.iter().rev().find_map(Weak::upgrade) {
            Some(prev) => lock(&prev).inner.clone_for_migration(current_mtu),
            None => Inner::Other(self.initial.clone().build(now, current_mtu)),
        };
        self.register(&mut active, inner, current_mtu)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reference_window_and_pacing_are_independent() {
        let start = Instant::now();
        let mut h2 = Brutal::hysteria2(1_000_000, Duration::ZERO, start);
        assert_eq!(h2.reference_window(), UNKNOWN_RTT_WINDOW);
        h2.rtt = Duration::from_millis(100);
        assert_eq!(h2.reference_window(), 200_000);
        assert_eq!(h2.metrics(None).pacing_rate, Some(8_000_000));
        assert_eq!(h2.metrics(None).send_quantum, Some(12_520));
    }

    #[test]
    fn negotiated_controller_uses_the_established_rtt_immediately() {
        let now = Instant::now();
        let h2 = Brutal::hysteria2(12_500_000, Duration::from_millis(40), now);
        assert_eq!(h2.reference_window(), 1_000_000);
    }

    #[test]
    fn hysteria_reference_window_uses_quinn_batching_without_changing_h2() {
        let now = Instant::now();
        let mut h1 = Brutal::hysteria(12_500_000, Duration::from_millis(40), now);
        let h2 = Brutal::hysteria2(12_500_000, Duration::from_millis(40), now);
        assert_eq!(h1.reference_window(), 750_000);
        assert_eq!(h1.metrics(None).pacing_rate, h2.metrics(None).pacing_rate);
        assert_eq!(h1.metrics(None).send_quantum, Some(50_000));
        assert_eq!(h1.metrics(None).min_pacing_delay, Some(MIN_PACING_DELAY));
        h1.on_mtu_update(9000);
        assert_eq!(h1.burst(), 90_000);
        for reference_window in [UNKNOWN_RTT_WINDOW, 750_000] {
            let admission = h1.admission_window(reference_window);
            for in_flight in [reference_window - 1, reference_window, reference_window + 1] {
                assert_eq!(in_flight + h1.mtu < admission, in_flight < reference_window);
            }
        }
    }

    #[test]
    fn actual_packet_losses_ignore_size_and_ecn() {
        let start = Instant::now();
        let mut brutal = Brutal::hysteria2(1_000_000, Duration::ZERO, start);
        brutal.slot_mut(0).unwrap().acks = 90;
        for pn in 0..10 {
            brutal.on_packet_lost(100, pn, start, None);
        }
        assert!((brutal.ack_rate - 0.9).abs() < f64::EPSILON);
        brutal.on_congestion_event(start, start, false, 0);
        assert!((brutal.ack_rate - 0.9).abs() < f64::EPSILON);
        assert_eq!(brutal.slot_mut(0).unwrap().losses, 10);
        assert_eq!(brutal.pacing_rate(), 1_111_111);
    }

    #[test]
    fn sample_threshold_floor_and_expiry_follow_reference() {
        let start = Instant::now();
        let mut brutal = Brutal::hysteria2(1_000_000, Duration::ZERO, start);
        for pn in 0..49 {
            brutal.on_packet_lost(100, pn, start, None);
        }
        assert_eq!(brutal.ack_rate, 1.0);
        brutal.on_packet_lost(100, 49, start, None);
        assert_eq!(brutal.ack_rate, MIN_ACK_RATE);
        brutal.refresh_ack_rate(10);
        assert_eq!(brutal.ack_rate, 1.0);
    }

    #[test]
    fn burst_uses_reference_interval_and_current_mtu() {
        let start = Instant::now();
        let mut h2 = Brutal::hysteria2(12_500_000, Duration::ZERO, start);
        assert_eq!(h2.burst(), 50_000);
        h2.on_mtu_update(9000);
        assert_eq!(h2.burst(), 90_000);
    }

    #[test]
    fn small_windows_allow_a_whole_packet() {
        let start = Instant::now();
        let brutal = Brutal::hysteria2(1_000, Duration::from_millis(1), start);
        assert!(brutal.window() > brutal.mtu);
    }

    #[test]
    fn unknown_rtt_admission_matches_reference_with_buffered_packets() {
        let now = Instant::now();
        let mut brutal = Brutal::hysteria2(1_000, Duration::ZERO, now);
        brutal.on_mtu_update(9000);
        assert_eq!(brutal.reference_window(), UNKNOWN_RTT_WINDOW);
        assert_eq!(brutal.initial_window(), brutal.window());
        for pending in [0, 9000] {
            for total_in_flight in [9000, 10_239, 10_240, 10_241] {
                let tracked = total_in_flight - pending;
                let quinn_admits = tracked + pending + brutal.mtu < brutal.window();
                assert_eq!(quinn_admits, total_in_flight <= UNKNOWN_RTT_WINDOW);
            }
        }
    }

    #[test]
    fn switching_forwards_pacing_and_loss_notifications() {
        let start = Instant::now();
        let cubic_factory = Arc::new(quinn::congestion::CubicConfig::default());
        let factory = SwitchFactory::new(cubic_factory.clone());
        let mut switch = factory.clone().build(start, 1200);
        assert!(switch.metrics(None).send_quantum.is_none());
        factory.replace_brutal(Brutal::hysteria2(1_000_000, Duration::ZERO, start));
        for pn in 0..50 {
            switch.on_packet_lost(100, pn, start, None);
        }
        assert_eq!(switch.metrics(None).pacing_rate, Some(10_000_000));
        assert_eq!(switch.metrics(None).send_quantum, Some(12_000));
        factory.rebuild(cubic_factory);
        assert!(switch.metrics(None).send_quantum.is_none());
    }

    #[test]
    fn brutal_replacement_keeps_the_detected_path_mtu() {
        let now = Instant::now();
        let factory = SwitchFactory::new(Arc::new(quinn::congestion::CubicConfig::default()));
        let mut controller = factory.clone().build(now, 1200);
        controller.on_mtu_update(9000);
        factory.replace_brutal(Brutal::hysteria2(1_000, Duration::from_millis(1), now));
        assert!(controller.window() > 9000);
        assert_eq!(controller.metrics(None).send_quantum, Some(90_000));
        controller.on_mtu_update(1400);
        assert!(controller.window() > 1400);
        assert_eq!(controller.metrics(None).send_quantum, Some(14_000));
    }

    #[test]
    fn shadowquic_matches_reference_brutal_contract() {
        let start = Instant::now();
        let mut brutal = Brutal::shadowquic(1_000_000, Duration::ZERO, start);
        assert_eq!(brutal.mtu, crate::INITIAL_PACKET_SIZE);
        assert_eq!(brutal.reference_window(), UNKNOWN_RTT_WINDOW);
        assert_eq!(brutal.initial_window(), UNKNOWN_RTT_WINDOW + 1280 + 1);
        assert_eq!(brutal.metrics(None).pacing_rate, Some(8_000_000));
        assert_eq!(brutal.metrics(None).send_quantum, Some(12_800));
        assert_eq!(
            brutal.metrics(None).min_pacing_delay,
            Some(MIN_PACING_DELAY)
        );

        brutal.rtt = Duration::from_millis(100);
        assert_eq!(brutal.reference_window(), 200_000);
        for in_flight in [199_999, 200_000, 200_001] {
            assert_eq!(
                in_flight + brutal.mtu < brutal.window(),
                in_flight <= 200_000
            );
        }

        brutal.rtt = Duration::from_micros(1);
        assert_eq!(brutal.reference_window(), 1280);
        brutal.bytes_per_sec = 12_500_000;
        assert_eq!(brutal.burst(), 50_000);

        brutal.slot_mut(0).unwrap().acks = 80;
        for pn in 0..20 {
            brutal.on_packet_lost(100, pn, start, None);
        }
        assert!((brutal.ack_rate - 0.8).abs() < f64::EPSILON);
        brutal.on_congestion_event(start, start, false, 1280 * 50);
        assert_eq!(brutal.slot_mut(0).unwrap().losses, 20);
    }

    #[test]
    fn migrated_path_inherits_negotiated_brutal_and_bbr() {
        let now = Instant::now();
        let factory = SwitchFactory::new(Arc::new(quinn::congestion::CubicConfig::default()));
        let _first = factory.clone().build(now, 1200);
        factory.replace_brutal(Brutal::hysteria2(10_000, Duration::from_millis(10), now));

        let migrated_brutal = factory.clone().build_migrated(now, 1280);
        let metrics = migrated_brutal.metrics(None);
        assert_eq!(metrics.pacing_rate, Some(10_000 * 8));
        assert_eq!(metrics.send_quantum, Some(12_800));

        let bbr = crate::bbr_factory(crate::BbrProfile::Standard, crate::bbr_window(0));
        factory.rebuild(bbr);

        let migrated_bbr = factory.clone().build_migrated(now, 1280);
        let bbr_metrics = migrated_bbr.metrics(None);
        let rate = bbr_metrics.pacing_rate.unwrap() / 8;
        assert_ne!(rate, 10_000);
        assert!(bbr_metrics.congestion_window >= 20_000);
        assert_eq!(
            bbr_metrics.send_quantum,
            Some((rate * 4 / 1_000).max(10 * 1280))
        );
    }

    #[test]
    fn replacement_updates_all_live_paths_and_prunes_dropped_paths() {
        let now = Instant::now();
        let factory = SwitchFactory::new(Arc::new(quinn::congestion::CubicConfig::default()));
        let mut prev_path = factory.clone().build(now, 1200);
        prev_path.on_mtu_update(1400);
        let current_path = factory.clone().build_migrated(now, 1200);

        factory.replace_brutal(Brutal::hysteria2(10_000, Duration::from_millis(10), now));
        assert_eq!(prev_path.metrics(None).pacing_rate, Some(10_000 * 8));
        assert_eq!(prev_path.metrics(None).send_quantum, Some(14_000));
        assert_eq!(current_path.metrics(None).pacing_rate, Some(10_000 * 8));
        assert_eq!(current_path.metrics(None).send_quantum, Some(12_000));
        assert_eq!(lock(&factory.active).len(), 2);

        drop(prev_path);
        let third_path = factory.clone().build_migrated(now, 1280);
        assert_eq!(third_path.metrics(None).pacing_rate, Some(10_000 * 8));
        assert_eq!(lock(&factory.active).len(), 2);
        drop(current_path);
        factory.rebuild(crate::bbr_factory(
            crate::BbrProfile::Standard,
            crate::bbr_window(0),
        ));
        assert_eq!(lock(&factory.active).len(), 1);
    }

    #[test]
    fn concurrent_replacement_and_migration_keep_the_negotiated_controller() {
        use std::sync::Barrier;

        let now = Instant::now();
        for _ in 0..32 {
            let factory = SwitchFactory::new(Arc::new(quinn::congestion::CubicConfig::default()));
            let _previous_path = factory.clone().build(now, 1200);
            let start = Arc::new(Barrier::new(2));
            let t_build = {
                let (factory, start) = (factory.clone(), start.clone());
                std::thread::spawn(move || {
                    start.wait();
                    factory.build_migrated(now, 1200)
                })
            };
            let t_replace = {
                let (factory, start) = (factory.clone(), start.clone());
                std::thread::spawn(move || {
                    start.wait();
                    factory.replace_brutal(Brutal::hysteria2(
                        10_000,
                        Duration::from_millis(10),
                        now,
                    ));
                })
            };
            let path = t_build.join().unwrap();
            t_replace.join().unwrap();
            assert_eq!(path.metrics(None).pacing_rate, Some(10_000 * 8));
            assert_eq!(path.metrics(None).send_quantum, Some(12_000));
        }
    }

    #[test]
    fn migration_preserves_brutal_loss_state_and_bbr_state_without_sharing_prev_path() {
        let now = Instant::now();
        let factory = SwitchFactory::new(Arc::new(quinn::congestion::CubicConfig::default()));
        let mut p1 = factory.clone().build(now, 1200);
        factory.replace_brutal(Brutal::hysteria2(1_000_000, Duration::from_millis(20), now));
        for pn in 0..50 {
            p1.on_packet_lost(100, pn, now, None);
        }
        assert_eq!(p1.metrics(None).pacing_rate, Some(10_000_000));

        // PathData::migrated (Connection::migrate) must inherit Brutal's 5s loss state,
        // reset cached RTT to INITIAL_RTT (100 ms), and update MTU.
        let mut p2 = factory.clone().build_migrated(now, 1280);
        assert_eq!(
            p2.metrics(None).pacing_rate,
            Some(10_000_000),
            "PathData::migrated lost Brutal ack_rate loss history"
        );
        assert_eq!(p2.metrics(None).send_quantum, Some(12_800));
        // 1_000_000 B/s * 0.100 s * 2.0 / 0.8 + 1280 + 1 = 251_281 (not 20 ms -> 51_281).
        assert_eq!(
            p2.window(),
            251_281,
            "migration did not reset Brutal cached RTT to initial 100 ms"
        );

        // Mutating p2 must not affect p1 (prev_path).
        p2.on_mtu_update(1400);
        assert_eq!(p1.metrics(None).send_quantum, Some(12_000));
        assert_eq!(p2.metrics(None).send_quantum, Some(14_000));

        // PathData::from_previous migration (clone_box) keeps cached RTT and isolates SwitchState.
        let mut p3 = p2.clone_box();
        assert_eq!(p3.metrics(None).pacing_rate, Some(10_000_000));
        assert_eq!(p3.metrics(None).send_quantum, Some(14_000));
        assert_eq!(p3.window(), p2.window());
        p3.on_mtu_update(1500);
        assert_eq!(
            p2.metrics(None).send_quantum,
            Some(14_000),
            "clone_box shared SwitchState with previous path"
        );
        assert_eq!(p3.metrics(None).send_quantum, Some(15_000));

        // A later policy switch must still reach cloned paths.
        factory.replace_brutal(Brutal::hysteria2(500_000, Duration::from_millis(10), now));
        assert_eq!(p3.metrics(None).pacing_rate, Some(4_000_000));
        assert_eq!(p3.metrics(None).send_quantum, Some(15_000));

        // BBR state continuity across PathData::migrated (must not restart fresh).
        for profile in [crate::BbrProfile::Standard, crate::BbrProfile::Aggressive] {
            let bbr_factory =
                SwitchFactory::new(Arc::new(quinn::congestion::CubicConfig::default()));
            let mut b1 = bbr_factory.clone().build(now, 1200);
            let bbr_cfg = crate::bbr_factory(profile, crate::bbr_window(0));
            let fresh_window = bbr_cfg.clone().build(now, 1200).window();
            bbr_factory.rebuild(bbr_cfg);

            // Advance BBR's cwnd above initial_window; on_mtu_update(1200) on the migrated
            // path must preserve the grown cwnd rather than rebuilding a fresh initial_window.
            b1.on_mtu_update(12_000);
            let grown_window = b1.window();
            assert!(
                grown_window > fresh_window,
                "expected BBR cwnd to grow above initial window ({grown_window} vs {fresh_window})"
            );

            let mut b2 = bbr_factory.clone().build_migrated(now, 1200);
            assert_eq!(
                b2.window(),
                grown_window,
                "PathData::migrated reset BBR cwnd back to fresh initial state"
            );

            // Mutating b2 must not mutate b1 (prev_path isolation).
            b2.on_mtu_update(16_000);
            assert_eq!(b1.window(), grown_window);
            assert!(b2.window() > grown_window);
        }
    }
}
