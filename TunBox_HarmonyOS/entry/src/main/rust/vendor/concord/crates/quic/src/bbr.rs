use std::sync::Arc;

use quinn::congestion::{BbrConfig, ControllerFactory};
use quinn_proto::congestion::{BbrReference, BbrTuning};

/// The knobs mihomo's `bbr-profile` turns, with the values it gives each name.
const CONSERVATIVE: BbrTuning = BbrTuning {
    high_gain: 2.25,
    high_cwnd_gain: 1.75,
    probe_cwnd_gain: 1.75,
    startup_rounds: 2,
    drain_to_target: true,
    startup_ack_aggregation: true,
};

const AGGRESSIVE: BbrTuning = BbrTuning {
    high_gain: 3.0,
    high_cwnd_gain: 2.25,
    probe_cwnd_gain: 2.5,
    startup_rounds: 4,
    drain_to_target: false,
    startup_ack_aggregation: true,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BbrProfile {
    Standard,
    Conservative,
    Aggressive,
}

impl BbrProfile {
    /// Build a Hysteria2 BBR controller following sing-quic.
    pub fn hysteria2_factory(
        self,
        initial_window: u64,
    ) -> Arc<dyn ControllerFactory + Send + Sync> {
        factory_with(self, initial_window, BbrReference::SingQuic)
    }

    /// Any name mihomo does not know is `standard`.
    pub fn parse(name: &str) -> Self {
        match name {
            "conservative" => BbrProfile::Conservative,
            "aggressive" => BbrProfile::Aggressive,
            _ => BbrProfile::Standard,
        }
    }

    fn tuning(self) -> BbrTuning {
        match self {
            BbrProfile::Standard => BbrTuning::default(),
            BbrProfile::Conservative => CONSERVATIVE,
            BbrProfile::Aggressive => AGGRESSIVE,
        }
    }
}

/// The controller for a profile. `conservative` and `aggressive` keep quinn's loss handling:
/// overshoot detection and overestimate avoidance are not modelled.
pub fn factory(
    profile: BbrProfile,
    initial_window: u64,
) -> Arc<dyn ControllerFactory + Send + Sync> {
    factory_with(profile, initial_window, BbrReference::Mihomo)
}

fn factory_with(
    profile: BbrProfile,
    initial_window: u64,
    reference: BbrReference,
) -> Arc<dyn ControllerFactory + Send + Sync> {
    let mut config = BbrConfig::default();
    config
        .initial_window(initial_window)
        .reference(reference)
        .tuning(profile.tuning());
    Arc::new(config)
}

#[cfg(test)]
mod tests {
    use std::time::Instant;

    use super::*;

    #[test]
    fn every_profile_name_builds_bbr_with_its_tuning() {
        let standard = "high_gain: 2.885, high_cwnd_gain: 2.0, probe_cwnd_gain: 2.0, \
                        startup_rounds: 3, drain_to_target: false, startup_ack_aggregation: false";
        let conservative = "high_gain: 2.25, high_cwnd_gain: 1.75, probe_cwnd_gain: 1.75, \
                            startup_rounds: 2, drain_to_target: true, startup_ack_aggregation: true";
        let aggressive = "high_gain: 3.0, high_cwnd_gain: 2.25, probe_cwnd_gain: 2.5, \
                          startup_rounds: 4, drain_to_target: false, startup_ack_aggregation: true";
        for (name, tuning) in [
            ("", standard),
            ("standard", standard),
            ("turbo", standard),
            ("conservative", conservative),
            ("aggressive", aggressive),
        ] {
            let controller = factory(BbrProfile::parse(name), 12_000)
                .build(Instant::now(), 1252)
                .into_any()
                .downcast::<quinn_proto::congestion::Bbr>()
                .unwrap();
            let state = format!("{controller:?}");
            assert!(state.contains(tuning), "{name}: {state}");
            assert!(state.contains("initial_window: 12000"), "{name}: {state}");
        }
    }
}
