use std::sync::atomic::Ordering;

use concord_common::{FlowMeta, RouteState};
use smallvec::SmallVec;

use crate::eval::{Ev, Node, Yield};
use crate::observed::Observed;
use crate::prog::{Op, Prog, host_holds};
use crate::program::{MatchCtx, RouteProgram, RuleRef, Step};
use crate::runs::{DomainRun, IpRun, UrlCache, UrlRun};
use crate::stats::{NoTrack, RuleStats, Track, Tracker, op_bounds};

#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct Frame {
    prog: u32,
    op: u32,
    pos: u32,
}

#[derive(Clone, Copy, Debug)]
enum Advance {
    Leaf,
    Pos(u32),
}

/// A run's rule that holds is a candidate; if it is passed, the run goes on after it.
fn run_candidate<'p>(found: Option<u32>) -> Outcome<'p> {
    match found {
        Some(idx) => Outcome::Candidate {
            idx,
            advance: Advance::Pos(idx + 1),
        },
        None => Outcome::Next,
    }
}

enum Outcome<'p> {
    Next,
    Enter { sub: u32, from: u32 },
    Candidate { idx: u32, advance: Advance },
    Yield(Step<'p>),
}

/// The execution cursor over a program. It allocates only when `SUB-RULE`
/// nesting goes deeper than four lists.
///
/// `Run` omits `Drop` so the inactive-stats path carries no drop glue; [`Run::finish`] does
/// what ending a run takes.
#[must_use = "a run counts an accepted SUB-RULE hit only when it is finished"]
pub struct Run<'p> {
    program: &'p RouteProgram,
    frames: SmallVec<[Frame; 4]>,
    root: u32,
    pending: Option<Advance>,
    replay: u32,
    observed: Observed,
    http_pending: bool,
    count: bool,
    url_hits: Option<Box<UrlCache>>,
    seg_start: u32,
    now_encoded: u32,
    /// Pending encoded-timestamp hit on top-level `SUB-RULE` `root` (0 = none).
    pending_sub_hit: u32,
}

impl<'p> Run<'p> {
    pub(crate) fn new(
        program: &'p RouteProgram,
        frames: SmallVec<[Frame; 4]>,
        count: bool,
    ) -> Self {
        Run {
            program,
            frames,
            root: 0,
            pending: None,
            replay: 0,
            observed: Observed::default(),
            http_pending: false,
            count,
            url_hits: None,
            seg_start: 0,
            now_encoded: 0,
            pending_sub_hit: 0,
        }
    }

    #[cfg(test)]
    pub(crate) fn has_url_hits(&self) -> bool {
        self.url_hits.is_some()
    }

    #[inline]
    fn settle_sub_hit(&mut self) {
        if self.pending_sub_hit != 0 {
            self.flush_sub_hit();
        }
    }

    #[cold]
    #[inline(never)]
    fn flush_sub_hit(&mut self) {
        let encoded = std::mem::replace(&mut self.pending_sub_hit, 0);
        if self.program.stats_active.load(Ordering::Relaxed)
            && let Some(stats) = self.program.stats.load().as_deref()
        {
            stats.record_hit(self.root, encoded);
        }
    }

    fn passed_over(&mut self, ev: &Ev<'_>) -> Outcome<'p> {
        self.http_pending |= ev.unknown && ev.http_gap;
        Outcome::Next
    }

    /// Restarts at a named list; unknown names use the main list, as `getRules` does.
    pub fn restart(&mut self, sub_rule: Option<&str>) {
        self.settle_sub_hit();
        let prog = sub_rule
            .and_then(|name| {
                self.program
                    .sub_rule_names
                    .iter()
                    .position(|n| &**n == name)
            })
            .map_or(0, |index| index as u32 + 1);
        self.frames.clear();
        self.frames.push(Frame {
            prog,
            op: 0,
            pos: 0,
        });
        self.pending = None;
        self.replay = 0;
        self.root = 0;
        self.url_hits = None;
        self.seg_start = 0;
    }

    /// Ends the run, accepting the candidate yielded last if there was one: what matching
    /// observed, and whether a rule passed over was left undecided for want of an HTTP
    /// request, so that with the request read matching could stop earlier.
    pub fn finish(mut self) -> (Observed, bool) {
        self.settle_sub_hit();
        (self.observed, self.http_pending)
    }

    pub fn step(&mut self, flow: &FlowMeta, state: &RouteState, ctx: &MatchCtx<'_>) -> Step<'p> {
        if self.program.stats_active.load(Ordering::Relaxed) {
            return self.step_with_stats(flow, state, ctx);
        }
        self.step_with(flow, state, ctx, &mut NoTrack)
    }

    #[inline(never)]
    fn step_with_stats(
        &mut self,
        flow: &FlowMeta,
        state: &RouteState,
        ctx: &MatchCtx<'_>,
    ) -> Step<'p> {
        let program = self.program;
        let guard = program.stats.load();
        if let Some(stats) = guard.as_deref()
            && (stats.has_disabled()
                || program.pass_target.is_some()
                || !program.sub_rule_names.is_empty()
                || self.frames.len() != 1
                || !self.frames.first().is_some_and(|f| f.prog == 0))
        {
            return self.step_with_tracked(stats, flow, state, ctx);
        }
        let main = program.progs.first();
        let start = main
            .filter(|_| self.count && guard.is_some())
            .map(|p| self.cursor_index(p));
        let step = self.step_with(flow, state, ctx, &mut NoTrack);
        if let (Some(stats), Some(start_idx), Some(main)) = (guard.as_deref(), start, main) {
            let (end, hit) = match step {
                Step::Candidate { rule, .. } => (rule.0, Some(rule.0)),
                Step::Done => (program.len() as u32, None),
                _ => (self.cursor_index(main), None),
            };
            if end > start_idx || hit.is_some() {
                let ts = stats.cached_now(&mut self.now_encoded);
                stats.record_run_miss(0, start_idx, end, ts);
                if let Some(rule) = hit {
                    stats.record_hit(rule, ts);
                }
            }
        }
        step
    }

    #[inline(never)]
    fn step_with_tracked(
        &mut self,
        stats: &RuleStats,
        flow: &FlowMeta,
        state: &RouteState,
        ctx: &MatchCtx<'_>,
    ) -> Step<'p> {
        let mut track = Track::new(
            stats,
            self.count,
            self.program.pass_target,
            self.now_encoded,
            self.seg_start,
        );
        let step = self.step_with(flow, state, ctx, &mut track);
        track.flush_misses();
        self.seg_start = track.seg_start;
        self.now_encoded = track.encoded_now;
        step
    }

    fn cursor_index(&self, main: &Prog) -> u32 {
        let Some(&frame) = self.frames.first() else {
            return self.program.len() as u32;
        };
        match main
            .ops
            .get(frame.op as usize)
            .and_then(|op| op_bounds(main, op))
        {
            Some((start, _)) => frame.pos.max(start),
            None => self.program.len() as u32,
        }
    }

    #[inline]
    fn step_with<T: Tracker>(
        &mut self,
        flow: &FlowMeta,
        state: &RouteState,
        ctx: &MatchCtx<'_>,
        track: &mut T,
    ) -> Step<'p> {
        let program = self.program;
        let mut ev = Ev::new(
            flow,
            state,
            ctx.geo,
            ctx.dscp,
            std::mem::take(&mut self.replay),
            std::mem::take(&mut self.observed),
            &program.url_set,
            std::mem::take(&mut self.url_hits),
        );
        let step = loop {
            let Some(&frame) = self.frames.last() else {
                break Step::Done;
            };
            let Some(prog) = program.progs.get(frame.prog as usize) else {
                self.pop_frame(track);
                continue;
            };
            let Some(op) = prog.ops.get(frame.op as usize) else {
                self.pop_frame(track);
                continue;
            };
            let (outcome, miss_end) = if !T::ACTIVE || (frame.prog == 0 && self.frames.len() == 1) {
                self.eval_op(prog, op, frame.pos, &mut ev, track)
            } else {
                self.eval_op_sub(prog, op, frame.pos, &mut ev)
            };
            match outcome {
                Outcome::Yield(step) => break step,
                Outcome::Next => {
                    ev.reset_op();
                    if let Some(top) = self.frames.last_mut() {
                        top.op += 1;
                        if let Some(end) = miss_end {
                            top.pos = end;
                        }
                    }
                }
                Outcome::Enter { sub, from } => {
                    ev.reset_op();
                    if self.frames.len() == 1 {
                        self.root = from;
                    }
                    if let Some(top) = self.frames.last_mut() {
                        top.op += 1;
                    }
                    self.frames.push(Frame {
                        prog: sub + 1,
                        op: 0,
                        pos: 0,
                    });
                }
                Outcome::Candidate { idx, advance } => {
                    self.pending = Some(advance);
                    if T::ACTIVE
                        && self.frames.len() > 1
                        && self.frames.first().is_some_and(|f| f.prog == 0)
                    {
                        self.pending_sub_hit = track.on_sub_candidate();
                    }
                    let target = prog
                        .table
                        .target(idx)
                        .map_or("", |id| program.target_name(id));
                    let rule = self.rule_ref(idx);
                    break Step::Candidate { target, rule };
                }
            }
        };
        self.observed = ev.observed;
        self.url_hits = ev.url_hits;
        step
    }

    #[inline(always)]
    fn pop_frame<T: Tracker>(&mut self, track: &mut T) {
        self.frames.pop();
        if T::ACTIVE && self.frames.len() == 1 && self.frames.first().is_some_and(|f| f.prog == 0) {
            track.record_miss(self.root);
        }
    }

    #[cold]
    #[inline(never)]
    fn eval_op_sub(
        &mut self,
        prog: &Prog,
        op: &Op,
        pos: u32,
        ev: &mut Ev<'_>,
    ) -> (Outcome<'p>, Option<u32>) {
        self.eval_op(prog, op, pos, ev, &mut NoTrack)
    }

    #[inline(always)]
    fn eval_op<T: Tracker>(
        &mut self,
        prog: &Prog,
        op: &Op,
        pos: u32,
        ev: &mut Ev<'_>,
        track: &mut T,
    ) -> (Outcome<'p>, Option<u32>) {
        let mut miss_end = None;
        let outcome = match *op {
            Op::Leaf { idx, node } => match prog.nodes.get(node as usize) {
                None => Outcome::Next,
                Some(node) => {
                    let barrier = T::ACTIVE
                        && (matches!(node, Node::SubRule { .. }) || track.is_pass(prog, idx));
                    if barrier {
                        track.enter_barrier(idx);
                    }
                    if track.is_disabled(idx) {
                        if barrier {
                            track.leave_barrier(idx);
                        }
                        Outcome::Next
                    } else {
                        self.leaf_op(idx, node, barrier, ev, track)
                    }
                }
            },
            Op::Host { idx, how, extended } => {
                let barrier = T::ACTIVE && track.is_pass(prog, idx);
                if barrier {
                    track.enter_barrier(idx);
                }
                if track.is_disabled(idx) {
                    if barrier {
                        track.leave_barrier(idx);
                    }
                    Outcome::Next
                } else if prog
                    .table
                    .payload(idx)
                    .is_some_and(|payload| host_holds(ev, how, extended, payload))
                {
                    track.record_hit(idx);
                    if barrier {
                        track.leave_barrier(idx);
                    }
                    Outcome::Candidate {
                        idx,
                        advance: Advance::Leaf,
                    }
                } else {
                    track.queue_miss(idx, idx + 1);
                    if barrier {
                        track.leave_barrier(idx);
                    }
                    Outcome::Next
                }
            }
            Op::Domain(run) => match prog.domain_runs.get(run as usize) {
                None => Outcome::Next,
                Some(run) => {
                    miss_end = Some(run.end);
                    self.domain_run(run, ev, pos, &prog.table, track)
                }
            },
            Op::Url(run) => match prog.url_runs.get(run as usize) {
                None => Outcome::Next,
                Some(run) => {
                    miss_end = Some(run.end);
                    self.url_run(run, ev, pos, track)
                }
            },
            Op::Ip(run) => match prog.ip_runs.get(run as usize) {
                None => Outcome::Next,
                Some(run) => {
                    miss_end = Some(run.end);
                    self.ip_run(run, ev, pos, track)
                }
            },
        };
        (outcome, miss_end)
    }

    #[inline(always)]
    fn leaf_op<T: Tracker>(
        &mut self,
        idx: u32,
        node: &Node,
        barrier: bool,
        ev: &mut Ev<'_>,
        track: &mut T,
    ) -> Outcome<'p> {
        match ev.eval(node) {
            Ok(false) => {
                track.queue_miss(idx, idx + 1);
                if barrier {
                    track.leave_barrier(idx);
                }
                self.passed_over(ev)
            }
            Ok(true) => match node {
                Node::SubRule { sub, .. } => {
                    track.leave_barrier(idx);
                    Outcome::Enter {
                        sub: *sub,
                        from: idx,
                    }
                }
                _ => {
                    track.record_hit(idx);
                    if barrier {
                        track.leave_barrier(idx);
                    }
                    Outcome::Candidate {
                        idx,
                        advance: Advance::Leaf,
                    }
                }
            },
            Err(why) => Outcome::Yield(self.yielded(why)),
        }
    }

    fn domain_run<T: Tracker>(
        &self,
        run: &DomainRun,
        ev: &Ev<'_>,
        pos: u32,
        table: &crate::table::RuleTable,
        track: &mut T,
    ) -> Outcome<'p> {
        let start = pos.max(run.start);
        if track.all_disabled(start, run.end) {
            return Outcome::Next;
        }
        let found = track.first_enabled(start, run.end, |from| run.next_in(ev, from, table));
        track.record_run(start, run.end, found);
        run_candidate(found)
    }

    /// The first rule of `run` at or after `pos` that holds; without the request every rule
    /// of it is undecided.
    fn url_run<T: Tracker>(
        &mut self,
        run: &UrlRun,
        ev: &Ev<'_>,
        pos: u32,
        track: &mut T,
    ) -> Outcome<'p> {
        let start = pos.max(run.start);
        if track.all_disabled(start, run.end) {
            return Outcome::Next;
        }
        let Some(http) = &ev.state.http else {
            self.http_pending = true;
            track.record_run(start, run.end, None);
            return Outcome::Next;
        };
        let found = track.first_enabled(start, run.end, |from| run.next_from(&http.url, from));
        track.record_run(start, run.end, found);
        run_candidate(found)
    }

    fn ip_run<T: Tracker>(
        &mut self,
        run: &IpRun,
        ev: &mut Ev<'_>,
        pos: u32,
        track: &mut T,
    ) -> Outcome<'p> {
        let start = pos.max(run.start);
        if track.all_disabled(start, run.end) {
            return Outcome::Next;
        }
        let ip = if run.src {
            Ok(ev.src_ip())
        } else {
            ev.dst_ip(run.resolves)
        };
        match ip {
            Err(why) => Outcome::Yield(self.yielded(why)),
            Ok(None) => {
                track.record_run(start, run.end, None);
                Outcome::Next
            }
            Ok(Some(ip)) => {
                let found = track.first_enabled(start, run.end, |from| run.next_from(ip, from));
                track.record_run(start, run.end, found);
                run_candidate(found)
            }
        }
    }

    fn rule_ref(&self, index: u32) -> RuleRef {
        RuleRef(
            if self.frames.len() > 1 {
                self.root
            } else {
                index
            },
            self.frames.first().map_or(0, |frame| frame.prog),
        )
    }

    fn yielded(&mut self, why: Yield) -> Step<'p> {
        match why {
            Yield::Ip(counted) => {
                self.replay = counted;
                Step::NeedIp
            }
            Yield::Process => Step::NeedProcess,
            Yield::Script(id) => Step::NeedScript {
                id,
                name: self.program.script_name(id),
            },
        }
    }

    fn advance_top(&mut self) {
        let (Some(advance), Some(top)) = (self.pending.take(), self.frames.last_mut()) else {
            return;
        };
        match advance {
            Advance::Leaf => top.op += 1,
            Advance::Pos(pos) => top.pos = pos,
        }
    }

    /// The candidate cannot carry the flow (its target is `PASS`, or UDP is not
    /// supported): the main list goes on with its next rule.
    pub fn skip(&mut self) {
        self.settle_sub_hit();
        if self.frames.len() > 1 {
            self.frames.truncate(1);
            self.pending = None;
        } else {
            self.advance_top();
        }
    }

    /// Whether the candidate just yielded came from a `SUB-RULE` list.
    pub fn in_sub_rule(&self) -> bool {
        self.frames.len() > 1
    }

    /// The candidate's target is `PASS-RULE`: a `SUB-RULE` list goes on with its
    /// own next rule.
    pub fn skip_pass_rule(&mut self) {
        self.pending_sub_hit = 0;
        self.advance_top();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testkit::{Flow, Kit};

    #[test]
    fn step_reuses_the_run_timestamp_for_plain_and_tracked_stats() {
        let kit = Kit::new();
        for target in ["PROXY", "PASS"] {
            let rule = format!("DOMAIN,x.test,{target}");
            let program = kit.compile(&[&rule, "MATCH,FINAL"], 8);
            program.set_stats_enabled(true);
            let mut run = program.start();
            assert_eq!(run.now_encoded, 0);
            let meta = Flow::domain("x.test").meta();
            let state = RouteState::seed(&meta.dst);
            let ctx = MatchCtx {
                geo: &kit.geo,
                dscp: 0,
            };
            assert!(matches!(
                run.step(&meta, &state, &ctx),
                Step::Candidate { target: matched, .. } if matched == target
            ));
            let cached = run.now_encoded;
            assert_ne!(cached, 0, "first {target} step must cache its timestamp");
            run.skip();
            assert!(matches!(
                run.step(&meta, &state, &ctx),
                Step::Candidate {
                    target: "FINAL",
                    ..
                }
            ));
            assert_eq!(run.now_encoded, cached);
            let activity = program.rules_activity();
            assert_ne!(activity[0].hit_at, 0);
            assert_eq!(activity[1].hit_at, activity[0].hit_at);
        }
    }
}
