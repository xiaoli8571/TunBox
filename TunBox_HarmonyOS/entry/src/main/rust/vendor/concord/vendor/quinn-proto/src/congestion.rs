//! Logic for controlling the rate at which data is sent

use crate::{Duration, Instant, connection::RttEstimator};
use std::{any::Any, sync::Arc};

mod bbr;
mod cubic;
mod new_reno;

pub use crate::packet::SpaceId;
pub use bbr::{Bbr, BbrConfig, BbrReference, BbrTuning};
pub use cubic::{Cubic, CubicConfig};
pub use new_reno::{NewReno, NewRenoConfig};

/// Concord: a tracked packet leaving on the controller's path.
#[derive(Clone, Copy, Debug)]
pub struct PacketSent {
    /// Packet number space of the packet.
    pub space: SpaceId,
    /// Packet number within that space.
    pub number: u64,
    /// Bytes counted towards congestion control, zero for an unpadded packet that elicits no ACK.
    pub bytes: u64,
    /// Whether the packet elicits an acknowledgement.
    pub ack_eliciting: bool,
    /// Whether no ack-eliciting packet was in flight before it.
    pub flight_was_empty: bool,
}

/// Concord: what a packet's delivery-rate sample is computed from, fixed when it was sent. The
/// connection keeps it with the packet and hands it back on delivery or loss.
#[derive(Clone, Copy, Debug)]
pub struct DeliveryRecord {
    /// Packet number space of the packet.
    pub space: SpaceId,
    /// Packet number within that space.
    pub number: u64,
    /// Ack-eliciting bytes the sender had sent, this packet included.
    pub total_sent: u64,
    /// `total_sent` of the packet acknowledged last before this one was sent.
    pub total_sent_at_last_ack: u64,
    /// Send time of that packet.
    pub last_acked_sent_time: Option<Instant>,
    /// Bytes the sender had seen delivered.
    pub total_acked: u64,
    /// When the last of those was acknowledged.
    pub last_ack_time: Option<Instant>,
    /// Whether the sender was application-limited.
    pub app_limited: bool,
}

/// Concord: the send time of a delivered packet, with its source.
#[derive(Clone, Copy, Debug)]
pub enum AckedSendTime {
    /// Confirmed by a peer ACK frame, with the record of a packet sent on the current path.
    Acked(Instant, Option<DeliveryRecord>),
    /// Delivery inferred from Retry, which does not supply an ACK timing sample.
    Inferred(Instant),
}

impl AckedSendTime {
    /// The send instant used for delivery accounting.
    pub fn instant(self) -> Instant {
        match self {
            Self::Acked(sent, _) | Self::Inferred(sent) => sent,
        }
    }
}

/// Common interface for different congestion controllers
pub trait Controller: Send + Sync {
    /// Concord: an ack-eliciting packet was declared lost, excluding MTU probes and ECN-only
    /// events. `record` is present for a packet sent on the current path.
    fn on_packet_lost(
        &mut self,
        _lost_bytes: u16,
        _pn: u64,
        _now: Instant,
        _record: Option<&DeliveryRecord>,
    ) {
    }

    /// Concord: a tracked packet was sent. A returned record stays with the packet and comes
    /// back on its delivery or loss.
    fn on_packet_sent(&mut self, _now: Instant, _packet: PacketSent) -> Option<DeliveryRecord> {
        None
    }

    /// Concord: the sender is idle; the first packet of each space whose delivery ends that
    /// application-limited phase.
    fn mark_app_limited(&mut self, _boundary: [u64; 3]) {}

    /// Packet deliveries were confirmed
    ///
    /// `app_limited` indicates whether the connection was blocked on outgoing
    /// application data prior to receiving these acknowledgements.
    #[allow(unused_variables)]
    fn on_ack(
        &mut self,
        now: Instant,
        sent: AckedSendTime,
        bytes: u64,
        app_limited: bool,
        rtt: &RttEstimator,
    ) {
    }

    /// Packets are acked in batches, all with the same `now` argument. This indicates one of those batches has completed.
    ///
    /// Concord: `prior_in_flight` is the flight before the batch was removed from `in_flight`,
    /// and `path_min_rtt` the current path's measured minimum, after this batch's sample.
    #[allow(unused_variables)]
    fn on_end_acks(
        &mut self,
        now: Instant,
        in_flight: u64,
        prior_in_flight: u64,
        path_min_rtt: Option<Duration>,
        next_packet_numbers: [u64; 3],
    ) {
    }

    /// Packets were deemed lost or marked congested
    ///
    /// `in_persistent_congestion` indicates whether all packets sent within the persistent
    /// congestion threshold period ending when the most recent packet in this batch was sent were
    /// lost.
    /// `lost_bytes` indicates how many bytes were lost. This value will be 0 for ECN triggers.
    fn on_congestion_event(
        &mut self,
        now: Instant,
        sent: Instant,
        is_persistent_congestion: bool,
        lost_bytes: u64,
    );

    /// The known MTU for the current network path has been updated
    fn on_mtu_update(&mut self, new_mtu: u16);

    /// Number of ack-eliciting bytes that may be in flight
    fn window(&self) -> u64;

    /// Retrieve the congestion window and optional pacing inputs, also used for `qlog` traces.
    /// Pacing inputs may be sampled once per outgoing GSO batch.
    /// Concord: `path_min_rtt` is the current path's measured minimum.
    fn metrics(&self, _path_min_rtt: Option<Duration>) -> ControllerMetrics {
        ControllerMetrics {
            congestion_window: self.window(),
            ssthresh: None,
            pacing_rate: None,
            ..ControllerMetrics::default()
        }
    }

    /// Duplicate the controller's state
    fn clone_box(&self) -> Box<dyn Controller>;

    /// Initial congestion window
    fn initial_window(&self) -> u64;

    /// Returns Self for use in down-casting to extract implementation details
    fn into_any(self: Box<Self>) -> Box<dyn Any>;
}

/// Common congestion controller metrics
#[derive(Default)]
#[non_exhaustive]
pub struct ControllerMetrics {
    /// Congestion window (bytes)
    pub congestion_window: u64,
    /// Slow start threshold (bytes)
    pub ssthresh: Option<u64>,
    /// Pacing rate (bits/s)
    pub pacing_rate: Option<u64>,
    // Concord: noq#611's send quantum opts in to rate pacing; pacing_rate alone stays diagnostic.
    /// Maximum pacing burst in bytes. Requires `pacing_rate`, in this API's existing bits/s units.
    pub send_quantum: Option<u64>,
    /// Minimum scheduled pacing interval measured from the last transmission.
    pub min_pacing_delay: Option<Duration>,
}

/// Constructs controllers on demand
pub trait ControllerFactory {
    /// Construct a fresh `Controller`
    fn build(self: Arc<Self>, now: Instant, current_mtu: u16) -> Box<dyn Controller>;

    /// Concord: construct a `Controller` for a migrated path (`Connection::migrate`),
    /// defaulting to a fresh [`Self::build`] for stock controllers.
    fn build_migrated(self: Arc<Self>, now: Instant, current_mtu: u16) -> Box<dyn Controller> {
        self.build(now, current_mtu)
    }
}

const BASE_DATAGRAM_SIZE: u64 = 1200;
