// Concord: delivery-rate sampling follows mihomo `3c0d10a5`
// `transport/tuic/congestion_v2/bandwidth_sampler.go` and sing-quic `7e0a5869a5f4`
// `congestion_meta2/bandwidth_sampler.go`.

use super::super::{DeliveryRecord, SpaceId};
use crate::{Duration, Instant};

/// What one ACK or loss event delivered, as far as this sampler's own packets go.
#[derive(Clone, Copy, Debug, Default)]
pub(super) struct DeliveryEvent {
    pub(super) bytes: u64,
    /// The latest of the delivered packets, as `total_sent` just after sending it.
    pub(super) sent_through: u64,
    /// The largest rate sample in bytes per second, zero when the event had none.
    pub(super) bandwidth: u64,
    pub(super) bandwidth_app_limited: bool,
    pub(super) min_rtt: Option<Duration>,
}

#[derive(Clone, Debug, Default)]
pub(super) struct DeliverySampler {
    total_sent: u64,
    total_acked: u64,
    total_sent_at_last_ack: u64,
    last_acked_sent_time: Option<Instant>,
    last_ack_time: Option<Instant>,
    /// The first packet this sampler saw in each space. Earlier ones belong to the
    /// controller it replaced.
    first_sent: [Option<u64>; 3],
    /// Whether the last valid sample's packet was sent application-limited.
    app_limited_at_last_sample: bool,
    event: DeliveryEvent,
}

impl DeliverySampler {
    pub(super) fn on_sent(
        &mut self,
        now: Instant,
        space: SpaceId,
        number: u64,
        bytes: u64,
        flight_was_empty: bool,
        app_limited: bool,
    ) -> DeliveryRecord {
        self.first_sent[space as usize].get_or_insert(number);
        self.total_sent += bytes;
        // An empty flight starts a new sampling interval, so that idle time does not
        // dilute the next samples.
        if flight_was_empty {
            self.total_sent_at_last_ack = self.total_sent;
            self.last_acked_sent_time = Some(now);
            self.last_ack_time = Some(now);
        }
        DeliveryRecord {
            space,
            number,
            total_sent: self.total_sent,
            total_sent_at_last_ack: self.total_sent_at_last_ack,
            last_acked_sent_time: self.last_acked_sent_time,
            total_acked: self.total_acked,
            last_ack_time: self.last_ack_time,
            app_limited,
        }
    }

    pub(super) fn admits(&self, record: &DeliveryRecord) -> bool {
        self.first_sent[record.space as usize].is_some_and(|first| record.number >= first)
    }

    /// Account the delivery of an admitted packet and take its rate sample.
    pub(super) fn on_ack(
        &mut self,
        now: Instant,
        sent: Instant,
        bytes: u64,
        record: &DeliveryRecord,
    ) {
        self.total_acked += bytes;
        self.total_sent_at_last_ack = record.total_sent;
        self.last_acked_sent_time = Some(sent);
        self.last_ack_time = Some(now);
        self.event.bytes += bytes;
        self.event.sent_through = self.event.sent_through.max(record.total_sent);

        let (Some(last_sent), Some(last_ack)) = (record.last_acked_sent_time, record.last_ack_time)
        else {
            return;
        };
        let Some(ack_rate) = now.checked_duration_since(last_ack).and_then(|interval| {
            bytes_per_second(
                self.total_acked.saturating_sub(record.total_acked),
                interval,
            )
        }) else {
            return;
        };
        let send_rate = sent
            .checked_duration_since(last_sent)
            .and_then(|interval| {
                bytes_per_second(
                    record
                        .total_sent
                        .saturating_sub(record.total_sent_at_last_ack),
                    interval,
                )
            })
            .unwrap_or(u64::MAX);
        let bandwidth = send_rate.min(ack_rate);
        if bandwidth > self.event.bandwidth {
            self.event.bandwidth = bandwidth;
            self.event.bandwidth_app_limited = record.app_limited;
        }
        self.app_limited_at_last_sample = record.app_limited;
        if let Some(rtt) = now
            .checked_duration_since(sent)
            .filter(|rtt| !rtt.is_zero())
        {
            self.event.min_rtt = Some(self.event.min_rtt.map_or(rtt, |min| min.min(rtt)));
        }
    }

    pub(super) fn take_event(&mut self) -> DeliveryEvent {
        std::mem::take(&mut self.event)
    }

    pub(super) fn total_sent(&self) -> u64 {
        self.total_sent
    }

    pub(super) fn total_acked(&self) -> u64 {
        self.total_acked
    }

    pub(super) fn app_limited_at_last_sample(&self) -> bool {
        self.app_limited_at_last_sample
    }
}

/// `None` over an empty interval. The product is wide, so only the quotient saturates.
pub(super) fn bytes_per_second(bytes: u64, interval: Duration) -> Option<u64> {
    let rate = (u128::from(bytes) * 1_000_000_000).checked_div(interval.as_nanos())?;
    Some(u64::try_from(rate).unwrap_or(u64::MAX))
}

#[cfg(test)]
mod tests {
    use super::*;

    const PACKET: u64 = 1000;

    /// A bulk sender over a link that serializes one packet per `gap` after `delay`, ACKed
    /// in groups of `group`, keeping `window` packets in flight.
    fn steady(group: u64, packets: u64) -> Vec<u64> {
        let gap = Duration::from_millis(1);
        let delay = Duration::from_millis(20);
        let window = 40;
        let start = Instant::now();
        let mut sampler = DeliverySampler::default();
        let mut in_flight = std::collections::VecDeque::new();
        let mut link_free = start;
        let mut next = 0;
        let mut now = start;
        let mut estimates = Vec::new();
        loop {
            while next < packets && in_flight.len() < window {
                let record = sampler.on_sent(
                    now,
                    SpaceId::Data,
                    next,
                    PACKET,
                    in_flight.is_empty(),
                    false,
                );
                link_free = link_free.max(now) + gap;
                in_flight.push_back((now, link_free + delay, record));
                next += 1;
            }
            let take = (group as usize).min(in_flight.len());
            if take == 0 {
                return estimates;
            }
            now = in_flight[take - 1].1;
            for (sent, _, record) in in_flight.drain(..take) {
                sampler.on_ack(now, sent, PACKET, &record);
            }
            estimates.push(sampler.take_event().bandwidth);
        }
    }

    #[test]
    fn overlapping_flights_sample_the_link_rate_however_the_acks_are_grouped() {
        for group in [1, 10] {
            let estimates = steady(group, 400);
            let tail = &estimates[estimates.len() / 2..];
            assert!(
                tail.iter().all(|&rate| rate == 1_000_000),
                "group {group}: {tail:?}"
            );
            assert!(
                estimates.iter().all(|&rate| rate <= 1_000_000),
                "{estimates:?}"
            );
        }
    }

    #[test]
    fn back_to_back_ack_events_do_not_raise_the_estimate() {
        let start = Instant::now();
        let ms = Duration::from_millis;
        let mut sampler = DeliverySampler::default();
        let records: Vec<_> = (0..4)
            .map(|number| sampler.on_sent(start, SpaceId::Data, number, PACKET, number == 0, false))
            .collect();
        let first = start + ms(40);
        sampler.on_ack(first, start, PACKET, &records[0]);
        sampler.on_ack(first, start, PACKET, &records[1]);
        assert_eq!(sampler.take_event().bandwidth, 2 * PACKET * 1000 / 40);
        sampler.on_ack(first + Duration::from_micros(1), start, PACKET, &records[2]);
        assert!(sampler.take_event().bandwidth <= 3 * PACKET * 1000 / 40);
    }

    #[test]
    fn a_sample_is_the_slower_of_the_send_and_ack_rates() {
        let ms = Duration::from_millis;
        for (send_gap, ack_gap, expected) in [(10, 5, 50_000), (5, 40, 40_000)] {
            let start = Instant::now();
            let mut sampler = DeliverySampler::default();
            let first = sampler.on_sent(start, SpaceId::Data, 0, PACKET, true, false);
            sampler.on_ack(start + ms(20), start, PACKET, &first);
            let sent = start + ms(20 + send_gap);
            let second = sampler.on_sent(sent, SpaceId::Data, 1, PACKET, false, false);
            let third_sent = sent + ms(send_gap);
            let third = sampler.on_sent(third_sent, SpaceId::Data, 2, PACKET, false, false);
            let acked = third_sent + ms(ack_gap);
            sampler.take_event();
            sampler.on_ack(acked, sent, PACKET, &second);
            sampler.on_ack(acked, third_sent, PACKET, &third);
            let event = sampler.take_event();
            assert_eq!(event.bytes, 2 * PACKET);
            assert_eq!(event.sent_through, third.total_sent);
            assert_eq!(event.bandwidth, expected);
        }
    }

    #[test]
    fn without_a_usable_interval_delivery_still_counts() {
        let start = Instant::now();
        let ms = Duration::from_millis;
        let mut sampler = DeliverySampler::default();
        let first = sampler.on_sent(start, SpaceId::Data, 0, PACKET, true, true);
        sampler.on_ack(start, start, PACKET, &first);
        let event = sampler.take_event();
        assert_eq!(
            (event.bytes, event.bandwidth, event.min_rtt),
            (PACKET, 0, None)
        );
        assert!(!sampler.app_limited_at_last_sample());

        // Sent at the same instant as the last acknowledged packet: only the ACK rate applies.
        let second = sampler.on_sent(start, SpaceId::Data, 1, PACKET, false, false);
        sampler.on_ack(start + ms(10), start, PACKET, &second);
        assert_eq!(sampler.take_event().bandwidth, PACKET * 100);
        assert_eq!(sampler.total_acked(), 2 * PACKET);
    }

    #[test]
    fn a_restart_from_an_empty_flight_ignores_the_idle_time() {
        let start = Instant::now();
        let ms = Duration::from_millis;
        let mut sampler = DeliverySampler::default();
        let first = sampler.on_sent(start, SpaceId::Data, 0, PACKET, true, false);
        sampler.on_ack(start + ms(10), start, PACKET, &first);
        sampler.take_event();
        let resumed = start + Duration::from_secs(30);
        let second = sampler.on_sent(resumed, SpaceId::Data, 1, PACKET, true, false);
        sampler.on_ack(resumed + ms(10), resumed, PACKET, &second);
        assert_eq!(sampler.take_event().bandwidth, PACKET * 100);
    }

    #[test]
    fn only_packets_this_sampler_sent_are_admitted() {
        let start = Instant::now();
        let mut old = DeliverySampler::default();
        let replaced = old.on_sent(start, SpaceId::Data, 6, PACKET, true, false);
        let mut sampler = DeliverySampler::default();
        assert!(!sampler.admits(&replaced));
        let own = sampler.on_sent(start, SpaceId::Data, 7, PACKET, true, false);
        assert!(sampler.admits(&own));
        assert!(!sampler.admits(&replaced));
        let other_space = old.on_sent(start, SpaceId::Handshake, 9, PACKET, false, false);
        assert!(!sampler.admits(&other_space));
    }
}
