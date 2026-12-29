use std::io;

use crate::attach::Gather;
use crate::buffer::ChunkPool;
use crate::seq::Seq;
use crate::stream::SharedState;
use crate::wire::{FLAG_FIN, TcpSegment};

use super::{RecvPayload, State, TIME_WAIT, Tcb, Wakes};

const ACK_RAMP: u64 = 256 * 1024;
const DELAYED_ACK: u64 = 25_000;

impl Tcb {
    /// Accounts one in-order received span of `accepted` bytes, of which `pre_delivered` bytes
    /// were already written straight to the passthrough socket.
    pub(crate) fn commit_received(
        &mut self,
        accepted: usize,
        pre_delivered: usize,
        state: &mut SharedState,
    ) {
        debug_assert!(pre_delivered <= accepted);
        if accepted == 0 {
            return;
        }
        self.rcv_nxt = self.rcv_nxt + accepted as u32;
        self.delivered_total += accepted as u64;
        if pre_delivered > 0 {
            state.record_passed(pre_delivered);
        }
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "input's arguments plus receive payload fact"
    )]
    pub(super) fn process_data<'a>(
        &mut self,
        seg: &TcpSegment<'a>,
        payload: RecvPayload<'a>,
        now: u64,
        state: &mut SharedState,
        pool: &ChunkPool,
        wakes: &mut Wakes,
        gather: &mut Gather<'a>,
    ) {
        let receiving = matches!(
            self.state,
            State::Established | State::FinWait1 | State::FinWait2
        );
        let mut seq = Seq(seg.seq);
        let mut data = payload.tail;
        let edge = self.right_edge();
        let fin = (seg.has(FLAG_FIN) && receiving).then(|| seq + payload.total_len() as u32);
        let mut took_payload = false;
        if !payload.is_empty() && receiving {
            if state.dropped && !data.is_empty() {
                self.commit_received(payload.pre_delivered, payload.pre_delivered, state);
                self.abort(state, wakes, io::ErrorKind::ConnectionAborted);
                return;
            }
            if payload.pre_delivered == 0 && seq.lt(self.rcv_nxt) {
                let skip = self.rcv_nxt.since(seq) as usize;
                data = data.get(skip..).unwrap_or_default();
                seq = self.rcv_nxt;
                self.ack_now = true;
            }
            let room = self.receive_window_room(seq);
            let tail_room = room.saturating_sub(payload.pre_delivered);
            if data.len() > tail_room {
                data = data.get(..tail_room).unwrap_or_default();
            }
            let accepted = payload.pre_delivered + data.len();
            if accepted > 0 {
                took_payload = true;
                if seq == self.rcv_nxt {
                    self.commit_received(accepted, payload.pre_delivered, state);
                    if !data.is_empty() {
                        self.queue_or_gather(data, state, pool, wakes, gather);
                    }
                    if fin == Some(self.rcv_nxt) {
                        self.peer_fin = fin;
                    } else if !self.ooo.is_empty() {
                        self.ack_now = true;
                        gather.write(state, pool);
                        while let Some(ready) = self.ooo.take_ready(self.rcv_nxt) {
                            self.commit_received(ready.len(), 0, state);
                            let mut owned = Gather::default();
                            self.queue_or_gather(&ready, state, pool, wakes, &mut owned);
                            owned.write(state, pool);
                        }
                    }
                    let threshold = (2 * self.mss).min(self.rcv_cap / 2);
                    if self.rcv_nxt.since(self.ack_sent) >= threshold
                        || self.delivered_total < ACK_RAMP
                    {
                        self.ack_now = true;
                    } else {
                        self.ack_pending = true;
                        self.ack_at.get_or_insert(now + DELAYED_ACK);
                    }
                    debug_assert_eq!(
                        self.delivered_total,
                        state.recv_consumed + state.recv.len() as u64 + gather.bytes() as u64
                    );
                    self.measure_receive(now, state);
                    self.update_receive_window(state);
                } else {
                    let end = seq + data.len() as u32;
                    let stored = self.ooo.insert(seq, data);
                    if fin == Some(end) && (stored || self.ooo.covers(seq, end)) {
                        self.peer_fin = fin;
                    }
                    self.ack_now = true;
                }
            }
        }
        // sing-tun `stack_go_tcp_input.go:604-645`: a FIN with no payload taken is kept in order or
        // strictly inside the window; one behind taken payload only when none of it was clipped,
        // and in order before anything queued out of order is joined.
        if !took_payload
            && let Some(fin) = fin
            && (fin == self.rcv_nxt || (fin.gt(self.rcv_nxt) && fin.lt(edge)))
        {
            self.peer_fin = Some(fin);
        }
        if let Some(fin) = self.peer_fin
            && fin == self.rcv_nxt
        {
            self.peer_fin = None;
            self.rcv_nxt = self.rcv_nxt + 1;
            self.ack_now = true;
            state.recv_eof = true;
            self.update_receive_window(state);
            wakes.add(state.wake_reader());
            match self.state {
                State::Established => self.state = State::CloseWait,
                State::FinWait1 => self.state = State::Closing,
                State::FinWait2 => {
                    self.state = State::TimeWait;
                    self.close_at = Some(now + TIME_WAIT);
                }
                _ => {}
            }
        }
    }

    /// Hands in-order `data` to the attached socket through `gather`, or queues it for the
    /// application. Caller has already advanced `rcv_nxt` and `delivered_total`.
    fn queue_or_gather<'a>(
        &mut self,
        data: &'a [u8],
        state: &mut SharedState,
        pool: &ChunkPool,
        wakes: &mut Wakes,
        gather: &mut Gather<'a>,
    ) {
        let gathered = state.recv.is_empty()
            && state
                .passthrough
                .as_deref()
                .is_some_and(|socket| gather.push(data, socket));
        if !gathered {
            gather.write(state, pool);
            let socket = if state.recv.is_empty() {
                state.passthrough.clone()
            } else {
                None
            };
            match socket {
                Some(socket) => {
                    let mut alone = Gather::default();
                    alone.push(data, &socket);
                    alone.write(state, pool);
                }
                None => state.recv.push(pool, data),
            }
        }
        wakes.add(state.wake_reader());
    }

    /// Dynamic right-sizing: once per receive round trip, lets the buffer grow to twice what
    /// the application read in that round trip.
    fn measure_receive(&mut self, now: u64, state: &SharedState) {
        match self.rcv_rtt_mark {
            Some((mark, since)) if self.rcv_nxt.ge(mark) => {
                let sample = now.saturating_sub(since).max(1);
                self.rcv_rtt = if self.rcv_rtt == 0 {
                    sample
                } else {
                    (7 * self.rcv_rtt + sample) / 8
                };
                self.rcv_rtt_mark = None;
            }
            None => {
                self.rcv_rtt_mark = Some((self.rcv_nxt + self.rcv_cap, now));
            }
            _ => {}
        }
        let base = if self.rcv_rtt > 0 {
            self.rcv_rtt
        } else {
            self.rtt.smoothed()
        };
        if now.saturating_sub(self.drs_time) < base {
            return;
        }
        let copied_total = state.recv_consumed;
        let copied = copied_total - self.drs_copied;
        self.drs_copied = copied_total;
        self.drs_time = now;
        if copied > self.drs_space {
            self.drs_space = copied;
            let want = copied.saturating_mul(2).min(u64::from(self.rcv_cap_max())) as u32;
            if want > self.rcv_cap {
                self.rcv_cap = want;
            }
        }
    }

    /// Notes the part of `[seq, seq + len)` received before for the next ACK to report
    /// (sing-tun `recordDuplicate`, `stack_go_tcp_input.go:361-381`).
    pub(super) fn record_duplicate(&mut self, seq: Seq, len: u32) {
        if len == 0 {
            return;
        }
        let end = seq + len;
        let held = if seq.lt(self.rcv_nxt) {
            Some((seq, end.min(self.rcv_nxt)))
        } else {
            self.ooo.overlap(seq, end)
        };
        self.dsack = held.or(self.dsack);
    }

    pub(super) fn initialize_receive_window(&mut self, next: Seq) {
        self.rcv_nxt = next;
        // TS.Recent is taken up to this edge before the first ACK has left.
        self.ack_sent = next;
        self.rcv_published = next + self.rcv_cap;
        self.rcv_adv = self.rcv_published;
    }

    fn received_data_end(&self, state: &SharedState) -> Seq {
        self.rcv_nxt - u32::from(state.recv_eof)
    }

    pub(super) fn update_receive_window(&mut self, state: &mut SharedState) {
        let unread = (self.delivered_total - state.recv_consumed) as u32;
        let base = self.received_data_end(state) - unread;
        let edge = base + self.rcv_cap;
        if edge.gt(self.rcv_published)
            && (base.ge(self.rcv_nxt) || edge.since(self.rcv_adv) >= self.window_update_threshold())
        {
            self.rcv_published = edge;
        }
        self.refresh_window_update_at(state);
    }

    fn window_update_threshold(&self) -> u32 {
        self.mss.min(self.rcv_cap / 2)
    }

    // Convert the next update's sequence threshold to the application's consumed byte count.
    pub(super) fn refresh_window_update_at(&self, state: &mut SharedState) {
        let available = self.received_data_end(state);
        let window = self.rcv_adv.since(available);
        let threshold = self.rcv_adv + self.window_update_threshold();
        let mut advance = i64::from(threshold.0.wrapping_sub(available.0) as i32);
        if 2 * window > self.rcv_cap {
            state.window_update_at = u64::MAX;
            return;
        }
        if window > 0 {
            advance = advance.max(i64::from(2 * window));
        }
        state.window_update_at = self
            .delivered_total
            .saturating_add_signed(advance - i64::from(self.rcv_cap));
    }

    pub(crate) fn on_window_update(&mut self, state: &mut SharedState) {
        if state.established
            && !matches!(self.state, State::Closed | State::TimeWait)
            && state.window_update_due()
        {
            self.update_receive_window(state);
            self.ack_now |= self.rcv_published.gt(self.rcv_adv) || self.ack_pending;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tcp::TcpConfig;
    use crate::wire::TcpOptions;

    fn receiver() -> Tcb {
        Tcb::blank(
            ([10, 0, 0, 1], 80).into(),
            ([10, 0, 0, 2], 5000).into(),
            State::Established,
            TcpConfig::default(),
            Seq(1),
            0,
        )
    }

    #[test]
    fn the_receive_buffer_grows_no_further_than_the_scaled_window_can_name() {
        let config = TcpConfig {
            recv_buffer: 200_000,
            recv_buffer_max: 131_071,
            ..TcpConfig::default()
        };
        let mut tcb = Tcb::active(
            ([10, 0, 0, 1], 80).into(),
            ([10, 0, 0, 2], 5000).into(),
            config,
            Seq(1),
            0,
        );
        tcb.negotiate(&TcpOptions {
            window_scale: Some(0),
            ..TcpOptions::default()
        });
        assert_eq!((tcb.rcv_cap, tcb.rcv_cap_max()), (131_070, 131_070));
    }

    #[test]
    fn receive_rtt_mark_uses_capacity_independently_of_the_encoded_edge() {
        let state = SharedState::default();
        let next = Seq(u32::MAX - 100);
        let mut tcb = receiver();
        tcb.initialize_receive_window(next);
        let mark = next + tcb.rcv_cap;
        for advertised in [mark, next + tcb.mss] {
            tcb.rcv_adv = advertised;
            tcb.rcv_rtt_mark = None;
            tcb.measure_receive(10, &state);
            assert_eq!(tcb.rcv_rtt_mark, Some((mark, 10)));
        }
    }

    #[test]
    fn fin_does_not_count_toward_window_publication_or_the_consume_threshold() {
        let mut tcb = receiver();
        tcb.initialize_receive_window(Seq(1000));
        let full_edge = tcb.rcv_adv;
        tcb.state = State::CloseWait;
        tcb.rcv_nxt = full_edge + 1;
        tcb.delivered_total = u64::from(tcb.rcv_cap);
        let mut state = SharedState::default();
        state.recv_eof = true;
        tcb.update_receive_window(&mut state);
        assert_eq!(state.window_update_at, u64::from(tcb.mss));
        state.recv_consumed = u64::from(tcb.mss);
        tcb.update_receive_window(&mut state);
        assert_eq!(tcb.rcv_published, full_edge + tcb.mss);
    }
}
