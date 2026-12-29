use super::{Phase, State, Tcb, Wakes};
use crate::icmp::{IcmpError, MIN_PATH_MTU_V4, MIN_PATH_MTU_V6};
use crate::seq::Seq;
use crate::stream::SharedState;

impl Tcb {
    pub(crate) fn on_icmp_error(
        &mut self,
        error: IcmpError,
        seq: u32,
        state: &mut SharedState,
        wakes: &mut Wakes,
    ) {
        match error {
            IcmpError::Unreachable(kind) => {
                if self.state == State::SynSent && Seq(seq) == self.iss {
                    self.close(state, wakes, Some(kind));
                }
            }
            IcmpError::TooBig(mtu) => self.on_packet_too_big(Seq(seq), mtu),
        }
    }

    fn on_packet_too_big(&mut self, seq: Seq, mtu: usize) {
        if mtu == 0
            || matches!(
                self.state,
                State::Closed | State::SynSent | State::SynReceived
            )
            || seq.lt(self.snd_una)
            || !seq.lt(self.snd_nxt)
        {
            return;
        }
        let floor = if self.remote.is_ipv4() {
            MIN_PATH_MTU_V4
        } else {
            MIN_PATH_MTU_V6
        };
        let mtu = mtu.max(floor);
        if mtu >= self.config.mtu {
            return;
        }
        let prior_inflight = self.inflight();
        self.config.mtu = mtu;
        self.mss = self.payload_room(0);
        self.cc.set_mss(self.mss);
        let mut lost = false;
        for index in 0..self.sent.len() {
            let Some(&seg) = self.sent.get(index) else {
                break;
            };
            if !seg.sacked && !seg.lost && seg.payload() > self.mss as usize {
                self.mark_lost_at(index);
                lost = true;
            }
        }
        if lost && self.phase == Phase::Open {
            self.enter_recovery(prior_inflight);
        }
    }
}
