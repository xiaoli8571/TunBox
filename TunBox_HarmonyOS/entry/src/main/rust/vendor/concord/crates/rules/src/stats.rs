//! Per-rule activity counters and temporary disable flags for the main rule list.
//! Allocated lazily only when the external controller is enabled; strictly 24 B/rule,
//! split into write-heavy counts (16 B) and read-mostly timestamps/flags (8 B) to avoid
//! false sharing between counter increments and timestamp checks.

use std::collections::HashMap;
use std::sync::Mutex;
use std::sync::atomic::{AtomicI64, AtomicU32, AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use concord_common::sync::lock;

use crate::eval::Node;
use crate::prog::{Op, Prog};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RuleActivity {
    pub disabled: bool,
    pub hit_count: u64,
    pub hit_at: i64,
    pub miss_count: u64,
    pub miss_at: i64,
}

#[derive(Clone, Copy)]
struct RunDisable {
    offset: i64,
    frozen_count: u64,
    frozen_at: u32,
}

struct RuleCount {
    hit_count: AtomicU64,
    miss_delta: AtomicI64,
}

struct RuleTime {
    /// Bit 31 is the disabled flag; bits 0..31 encode seconds since `base_secs` (0 = never).
    hit_at: AtomicU32,
    /// Encodes seconds since `base_secs` (0 = never).
    miss_at: AtomicU32,
}

const _: () = assert!(std::mem::size_of::<RuleCount>() + std::mem::size_of::<RuleTime>() == 24);

pub(crate) struct RuleStats {
    base_secs: i64,
    disabled_count: AtomicU32,
    counts: Box<[RuleCount]>,
    times: Box<[RuleTime]>,
    /// Control-plane only; never locked on the hot path.
    disable_state: Mutex<HashMap<u32, RunDisable>>,
}

#[inline]
fn disabled_bit() -> u32 {
    1u32 << 31
}

#[inline]
fn ts_mask() -> u32 {
    !disabled_bit()
}

#[inline]
fn now_unix_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64)
}

fn is_barrier_op(prog: &Prog, op: &Op, pass_target: Option<u32>) -> bool {
    match *op {
        Op::Leaf { idx, node } => {
            (pass_target.is_some() && prog.table.target(idx) == pass_target)
                || matches!(prog.nodes.get(node as usize), Some(Node::SubRule { .. }))
        }
        Op::Host { idx, .. } => pass_target.is_some() && prog.table.target(idx) == pass_target,
        Op::Domain(_) | Op::Ip(_) | Op::Url(_) => false,
    }
}

pub(crate) fn op_bounds(prog: &Prog, op: &Op) -> Option<(u32, u32)> {
    match *op {
        Op::Leaf { idx, .. } | Op::Host { idx, .. } => Some((idx, idx + 1)),
        Op::Domain(id) => prog.domain_runs.get(id as usize).map(|r| (r.start, r.end)),
        Op::Ip(id) => prog.ip_runs.get(id as usize).map(|r| (r.start, r.end)),
        Op::Url(id) => prog.url_runs.get(id as usize).map(|r| (r.start, r.end)),
    }
}

fn for_each_segment(prog: &Prog, pass_target: Option<u32>, mut visit: impl FnMut(u32, u32)) {
    let mut seg_start = 0u32;
    let mut seg_end = 0u32;
    for op in prog.ops.iter() {
        let Some((start, end)) = op_bounds(prog, op) else {
            continue;
        };
        if is_barrier_op(prog, op, pass_target) {
            if seg_end > seg_start {
                visit(seg_start, seg_end);
            }
            visit(start, end);
            seg_start = end;
            seg_end = end;
        } else {
            if seg_end == seg_start {
                seg_start = start;
            }
            seg_end = end;
        }
    }
    if seg_end > seg_start {
        visit(seg_start, seg_end);
    }
}

fn find_segment_bounds(prog: &Prog, pass_target: Option<u32>, idx: u32) -> Option<(u32, u32)> {
    let mut found = None;
    for_each_segment(prog, pass_target, |start, end| {
        if found.is_none() && idx >= start && idx < end {
            found = Some((start, end));
        }
    });
    found
}

impl RuleStats {
    pub(crate) fn new(len: usize) -> Self {
        Self::with_base(len, now_unix_secs().saturating_sub(3600))
    }

    pub(crate) fn with_base(len: usize, base_secs: i64) -> Self {
        let counts = (0..len)
            .map(|_| RuleCount {
                hit_count: AtomicU64::new(0),
                miss_delta: AtomicI64::new(0),
            })
            .collect();
        let times = (0..len)
            .map(|_| RuleTime {
                hit_at: AtomicU32::new(0),
                miss_at: AtomicU32::new(0),
            })
            .collect();
        RuleStats {
            base_secs,
            disabled_count: AtomicU32::new(0),
            counts,
            times,
            disable_state: Mutex::new(HashMap::new()),
        }
    }

    pub(crate) fn heap_bytes(&self) -> usize {
        self.counts.len() * (std::mem::size_of::<RuleCount>() + std::mem::size_of::<RuleTime>())
    }

    #[inline]
    pub(crate) fn has_disabled(&self) -> bool {
        self.disabled_count.load(Ordering::Relaxed) != 0
    }

    #[inline]
    pub(crate) fn is_disabled(&self, idx: u32) -> bool {
        self.times
            .get(idx as usize)
            .is_some_and(|slot| (slot.hit_at.load(Ordering::Relaxed) & disabled_bit()) != 0)
    }

    #[inline]
    pub(crate) fn any_enabled(&self, start: u32, end: u32) -> bool {
        (start..end).any(|idx| !self.is_disabled(idx))
    }

    #[inline]
    pub(crate) fn cached_now(&self, cached: &mut u32) -> u32 {
        if *cached == 0 {
            *cached = self.encode_ts(now_unix_secs());
        }
        *cached
    }

    #[inline]
    fn encode_ts(&self, secs: i64) -> u32 {
        let delta = secs.saturating_sub(self.base_secs);
        if delta <= 0 {
            1
        } else {
            let max = i64::from(ts_mask() - 1);
            (delta.min(max) as u32) + 1
        }
    }

    #[inline]
    fn decode_ts(&self, raw: u32) -> i64 {
        let ts = raw & ts_mask();
        if ts == 0 {
            0
        } else {
            self.base_secs.saturating_add(i64::from(ts - 1))
        }
    }

    #[inline]
    fn bump_miss_at(&self, at: usize, encoded: u32) {
        if let Some(slot) = self.times.get(at)
            && slot.miss_at.load(Ordering::Relaxed) < encoded
        {
            slot.miss_at.fetch_max(encoded, Ordering::Relaxed);
        }
    }

    #[inline]
    pub(crate) fn record_hit(&self, idx: u32, encoded_now: u32) {
        let at = idx as usize;
        if let Some(count) = self.counts.get(at) {
            count.hit_count.fetch_add(1, Ordering::Relaxed);
        }
        if let Some(slot) = self.times.get(at) {
            let cur = slot.hit_at.load(Ordering::Relaxed);
            if (cur & ts_mask()) < encoded_now && (cur & disabled_bit()) == 0 {
                let _ = slot.hit_at.compare_exchange(
                    cur,
                    encoded_now,
                    Ordering::Relaxed,
                    Ordering::Relaxed,
                );
            }
        }
    }

    #[inline]
    pub(crate) fn record_miss(&self, idx: u32, encoded_now: u32) {
        let at = idx as usize;
        if let Some(count) = self.counts.get(at) {
            count.miss_delta.fetch_add(1, Ordering::Relaxed);
        }
        self.bump_miss_at(at, encoded_now);
    }

    #[inline]
    pub(crate) fn record_run_miss(&self, run_start: u32, from: u32, end: u32, encoded_now: u32) {
        if end <= from {
            return;
        }
        let last = (end - 1) as usize;
        if let Some(count) = self.counts.get(last) {
            count.miss_delta.fetch_add(1, Ordering::Relaxed);
        }
        if from > run_start
            && let Some(count) = self.counts.get((from - 1) as usize)
        {
            count.miss_delta.fetch_sub(1, Ordering::Relaxed);
        }
        self.bump_miss_at(last, encoded_now);
    }

    fn raw_run_suffix(&self, idx: u32, end: u32) -> (i64, u32) {
        let mut sum = 0i64;
        let mut max_at = 0u32;
        for j in (idx..end).rev() {
            let at = j as usize;
            if let Some(count) = self.counts.get(at) {
                sum = sum.wrapping_add(count.miss_delta.load(Ordering::Relaxed));
            }
            if let Some(slot) = self.times.get(at) {
                max_at = max_at.max(slot.miss_at.load(Ordering::Relaxed));
            }
        }
        (sum, max_at)
    }

    pub(crate) fn set_disabled(
        &self,
        prog: &Prog,
        pass_target: Option<u32>,
        updates: impl IntoIterator<Item = (usize, bool)>,
    ) -> bool {
        let mut state_map = lock(&self.disable_state);
        let mut changed = false;
        let bit = disabled_bit();
        for (index, disable) in updates {
            let Some(slot) = self.times.get(index) else {
                continue;
            };
            let was_disabled = (slot.hit_at.load(Ordering::Acquire) & bit) != 0;
            if was_disabled == disable {
                continue;
            }
            let idx = index as u32;
            let bounds =
                find_segment_bounds(prog, pass_target, idx).filter(|&(start, end)| end - start > 1);
            if disable {
                slot.hit_at.fetch_or(bit, Ordering::Release);
                self.disabled_count.fetch_add(1, Ordering::Release);
                if let Some((_, end)) = bounds {
                    let (raw_sum, raw_at) = self.raw_run_suffix(idx, end);
                    let prev = state_map.get(&idx).copied();
                    let offset = prev.map_or(0, |e| e.offset);
                    let eff_count = raw_sum.saturating_sub(offset).max(0) as u64;
                    let eff_at = if eff_count == 0 {
                        0
                    } else if let Some(prev) = prev
                        && eff_count == prev.frozen_count
                    {
                        prev.frozen_at
                    } else {
                        raw_at
                    };
                    state_map.insert(
                        idx,
                        RunDisable {
                            offset,
                            frozen_count: eff_count,
                            frozen_at: eff_at,
                        },
                    );
                }
            } else {
                if let Some((_, end)) = bounds
                    && let Some(entry) = state_map.get_mut(&idx)
                {
                    let (raw_sum, _) = self.raw_run_suffix(idx, end);
                    entry.offset = raw_sum.saturating_sub(entry.frozen_count as i64);
                }
                slot.hit_at.fetch_and(!bit, Ordering::Release);
                self.disabled_count.fetch_sub(1, Ordering::Release);
            }
            changed = true;
        }
        changed
    }

    pub(crate) fn snapshot(&self, prog: &Prog, pass_target: Option<u32>) -> Vec<RuleActivity> {
        let state_map = lock(&self.disable_state);
        let mut out = vec![RuleActivity::default(); self.counts.len()];
        for_each_segment(prog, pass_target, |start, end| {
            self.snapshot_run(start, end, &state_map, &mut out);
        });
        out
    }

    fn snapshot_run(
        &self,
        start: u32,
        end: u32,
        state_map: &HashMap<u32, RunDisable>,
        out: &mut [RuleActivity],
    ) {
        let bit = disabled_bit();
        let mut suffix_sum = 0i64;
        let mut suffix_at = 0u32;
        for j in (start..end).rev() {
            let at = j as usize;
            let (Some(count), Some(slot)) = (self.counts.get(at), self.times.get(at)) else {
                continue;
            };
            suffix_sum = suffix_sum.wrapping_add(count.miss_delta.load(Ordering::Relaxed));
            suffix_at = suffix_at.max(slot.miss_at.load(Ordering::Relaxed));
            let hit_word = slot.hit_at.load(Ordering::Relaxed);
            let disabled = (hit_word & bit) != 0;
            let (miss_count, miss_ts) = match state_map.get(&j) {
                Some(state) if disabled => (state.frozen_count, state.frozen_at),
                Some(state) => {
                    let eff = suffix_sum.saturating_sub(state.offset).max(0) as u64;
                    let ts = if eff == 0 {
                        0
                    } else if eff == state.frozen_count {
                        state.frozen_at
                    } else {
                        suffix_at
                    };
                    (eff, ts)
                }
                None => {
                    let eff = suffix_sum.max(0) as u64;
                    (eff, if eff == 0 { 0 } else { suffix_at })
                }
            };
            if let Some(cell) = out.get_mut(at) {
                *cell = RuleActivity {
                    disabled,
                    hit_count: count.hit_count.load(Ordering::Relaxed),
                    hit_at: self.decode_ts(hit_word),
                    miss_count,
                    miss_at: self.decode_ts(miss_ts),
                };
            }
        }
    }
}

/// Per-step cursor that coalesces contiguous top-level misses into one difference-array
/// update per non-barrier segment.
pub(crate) struct Track<'a> {
    stats: &'a RuleStats,
    pub(crate) count: bool,
    has_disabled: bool,
    pass_target: Option<u32>,
    pub(crate) encoded_now: u32,
    pub(crate) seg_start: u32,
    miss_from: u32,
    miss_to: u32,
}

impl<'a> Track<'a> {
    pub(crate) fn new(
        stats: &'a RuleStats,
        count: bool,
        pass_target: Option<u32>,
        cached: u32,
        seg_start: u32,
    ) -> Self {
        Track {
            stats,
            count,
            has_disabled: stats.has_disabled(),
            pass_target,
            encoded_now: cached,
            seg_start,
            miss_from: 0,
            miss_to: 0,
        }
    }

    #[inline]
    pub(crate) fn now(&mut self) -> u32 {
        self.stats.cached_now(&mut self.encoded_now)
    }

    #[inline]
    pub(crate) fn is_pass(&self, prog: &Prog, idx: u32) -> bool {
        self.pass_target.is_some() && prog.table.target(idx) == self.pass_target
    }

    #[inline]
    pub(crate) fn is_disabled(&self, idx: u32) -> bool {
        self.has_disabled && self.stats.is_disabled(idx)
    }

    #[inline]
    pub(crate) fn all_disabled(&self, start: u32, end: u32) -> bool {
        self.has_disabled && !self.stats.any_enabled(start, end)
    }

    pub(crate) fn first_enabled(
        &self,
        mut from: u32,
        end: u32,
        mut next: impl FnMut(u32) -> Option<u32>,
    ) -> Option<u32> {
        loop {
            let idx = next(from)?;
            if !self.is_disabled(idx) {
                return Some(idx);
            }
            from = idx + 1;
            if from >= end {
                return None;
            }
        }
    }

    #[inline(always)]
    pub(crate) fn queue_miss(&mut self, from: u32, to: u32) {
        if !self.count || to <= from {
            return;
        }
        if self.miss_from == self.miss_to {
            self.miss_from = from;
            self.miss_to = to;
        } else if self.miss_to == from {
            self.miss_to = to;
        } else {
            self.flush_misses();
            self.miss_from = from;
            self.miss_to = to;
        }
    }

    #[inline]
    pub(crate) fn flush_misses(&mut self) {
        if self.miss_to > self.miss_from {
            let ts = self.now();
            self.stats
                .record_run_miss(self.seg_start, self.miss_from, self.miss_to, ts);
            self.miss_from = 0;
            self.miss_to = 0;
        }
    }

    #[inline]
    pub(crate) fn enter_barrier(&mut self, idx: u32) {
        self.flush_misses();
        self.seg_start = idx;
    }

    #[inline]
    pub(crate) fn leave_barrier(&mut self, idx: u32) {
        self.flush_misses();
        self.seg_start = idx + 1;
    }

    #[inline]
    pub(crate) fn record_hit(&mut self, idx: u32) {
        if self.count {
            self.flush_misses();
            let ts = self.now();
            self.stats.record_hit(idx, ts);
        }
    }

    #[inline]
    pub(crate) fn record_miss(&mut self, idx: u32) {
        if self.count {
            let ts = self.now();
            self.stats.record_miss(idx, ts);
        }
    }

    #[inline]
    pub(crate) fn record_run(&mut self, start: u32, end: u32, found: Option<u32>) {
        match found {
            Some(idx) => {
                self.queue_miss(start, idx);
                self.record_hit(idx);
            }
            None => self.queue_miss(start, end),
        }
    }
}

/// Strategy hooks for `Run::step_with`, monomorphized to `NoTrack` (zero overhead)
/// or `Track` (top-level activity counting and disable checks).
pub(crate) trait Tracker {
    const ACTIVE: bool;
    fn is_pass(&self, prog: &Prog, idx: u32) -> bool;
    fn is_disabled(&self, idx: u32) -> bool;
    fn all_disabled(&self, start: u32, end: u32) -> bool;
    fn first_enabled(
        &self,
        from: u32,
        end: u32,
        next: impl FnMut(u32) -> Option<u32>,
    ) -> Option<u32>;
    fn enter_barrier(&mut self, idx: u32);
    fn leave_barrier(&mut self, idx: u32);
    fn queue_miss(&mut self, from: u32, to: u32);
    fn record_hit(&mut self, idx: u32);
    fn record_miss(&mut self, idx: u32);
    fn record_run(&mut self, start: u32, end: u32, found: Option<u32>);
    fn on_sub_candidate(&mut self) -> u32;
}

/// Zero-sized no-op tracker used when stats are inactive or on the unbarriered fast path.
pub(crate) struct NoTrack;

impl Tracker for NoTrack {
    const ACTIVE: bool = false;

    #[inline(always)]
    fn is_pass(&self, _prog: &Prog, _idx: u32) -> bool {
        false
    }

    #[inline(always)]
    fn is_disabled(&self, _idx: u32) -> bool {
        false
    }

    #[inline(always)]
    fn all_disabled(&self, _start: u32, _end: u32) -> bool {
        false
    }

    #[inline(always)]
    fn first_enabled(
        &self,
        from: u32,
        _end: u32,
        mut next: impl FnMut(u32) -> Option<u32>,
    ) -> Option<u32> {
        next(from)
    }

    #[inline(always)]
    fn enter_barrier(&mut self, _idx: u32) {}

    #[inline(always)]
    fn leave_barrier(&mut self, _idx: u32) {}

    #[inline(always)]
    fn queue_miss(&mut self, _from: u32, _to: u32) {}

    #[inline(always)]
    fn record_hit(&mut self, _idx: u32) {}

    #[inline(always)]
    fn record_miss(&mut self, _idx: u32) {}

    #[inline(always)]
    fn record_run(&mut self, _start: u32, _end: u32, _found: Option<u32>) {}

    #[inline(always)]
    fn on_sub_candidate(&mut self) -> u32 {
        0
    }
}

impl Tracker for Track<'_> {
    const ACTIVE: bool = true;

    #[inline]
    fn is_pass(&self, prog: &Prog, idx: u32) -> bool {
        Track::is_pass(self, prog, idx)
    }

    #[inline]
    fn is_disabled(&self, idx: u32) -> bool {
        Track::is_disabled(self, idx)
    }

    #[inline]
    fn all_disabled(&self, start: u32, end: u32) -> bool {
        Track::all_disabled(self, start, end)
    }

    #[inline]
    fn first_enabled(
        &self,
        from: u32,
        end: u32,
        next: impl FnMut(u32) -> Option<u32>,
    ) -> Option<u32> {
        Track::first_enabled(self, from, end, next)
    }

    #[inline]
    fn enter_barrier(&mut self, idx: u32) {
        Track::enter_barrier(self, idx);
    }

    #[inline]
    fn leave_barrier(&mut self, idx: u32) {
        Track::leave_barrier(self, idx);
    }

    #[inline(always)]
    fn queue_miss(&mut self, from: u32, to: u32) {
        Track::queue_miss(self, from, to);
    }

    #[inline]
    fn record_hit(&mut self, idx: u32) {
        Track::record_hit(self, idx);
    }

    #[inline]
    fn record_miss(&mut self, idx: u32) {
        Track::record_miss(self, idx);
    }

    #[inline]
    fn record_run(&mut self, start: u32, end: u32, found: Option<u32>) {
        Track::record_run(self, start, end, found);
    }

    #[inline]
    fn on_sub_candidate(&mut self) -> u32 {
        if self.count { self.now() } else { 0 }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use concord_common::{HttpFacts, ProcessInfo, RouteState};

    use super::*;
    use crate::testkit::{Flow, Kit};
    use crate::{MatchCtx, RouteProgram, Step};

    fn run_flow(
        program: &RouteProgram,
        kit: &Kit,
        flow: &Flow,
        counted: bool,
        skip_targets: &[&str],
    ) -> (Option<(usize, String)>, u32, u32, bool) {
        let meta = flow.meta();
        let mut state = RouteState::seed(&meta.dst);
        state.http = flow.http.map(|(url, user_agent)| {
            Arc::new(HttpFacts {
                url: url.into(),
                host: flow.host.unwrap_or("").into(),
                user_agent: user_agent.map(Into::into),
            })
        });
        let ctx = MatchCtx {
            geo: &kit.geo,
            dscp: flow.dscp,
        };
        let mut run = if counted {
            program.start()
        } else {
            program.start_uncounted()
        };
        let mut ip_lookups = 0;
        let mut proc_lookups = 0;
        loop {
            match run.step(&meta, &state, &ctx) {
                Step::Done => return (None, ip_lookups, proc_lookups, run.finish().1),
                Step::NeedIp => {
                    ip_lookups += 1;
                    state.ip = flow.resolves_to;
                    state.ip_resolved = true;
                }
                Step::NeedProcess => {
                    proc_lookups += 1;
                    state.process = flow.process.map(|(name, path, uid)| {
                        Arc::new(ProcessInfo {
                            uid: Some(uid),
                            name: name.to_string(),
                            path: path.to_string(),
                        })
                    });
                    state.process_looked_up = true;
                }
                Step::NeedScript { id, name } => {
                    state.scripts.push((id, flow.scripts.contains(&name)));
                }
                Step::Candidate { target, rule } => match target {
                    "PASS-RULE" => run.skip_pass_rule(),
                    "PASS" => run.skip(),
                    t if skip_targets.contains(&t) => run.skip(),
                    t => {
                        let accepted = Some((rule.index(), t.to_string()));
                        return (accepted, ip_lookups, proc_lookups, run.finish().1);
                    }
                },
            }
        }
    }

    #[test]
    fn cached_timestamp_keeps_its_encoding() {
        let stats = RuleStats::with_base(0, 100);
        let mut cached = stats.encode_ts(110);
        assert_eq!(stats.decode_ts(stats.cached_now(&mut cached)), 110);
    }

    #[test]
    fn stats_allocate_lazily_at_24_bytes_per_rule() {
        let kit = Kit::new();
        let lines: Vec<String> = (0..1000)
            .map(|i| format!("DOMAIN,host{i}.example.test,DIRECT"))
            .collect();
        let refs: Vec<&str> = lines.iter().map(String::as_str).collect();
        let program = kit.compile(&refs, 8);

        let mem_without = program.memory_estimate();
        assert_eq!(program.rules_activity().len(), 1000);
        assert_eq!(program.memory_estimate(), mem_without);

        assert!(!program.set_stats_enabled(true));
        let mem_with = program.memory_estimate();
        assert_eq!(mem_with - mem_without, 1000 * 24);

        assert!(program.set_disabled([(0, true)]));
        assert!(program.set_stats_enabled(false));
        assert_eq!(program.memory_estimate(), mem_without);
    }

    #[test]
    fn lone_rules_count_hits_misses_yields_and_disable() {
        let kit = Kit::new();
        let program = kit.compile(
            &[
                "PROCESS-NAME,curl,P0",
                "IP-CIDR,10.0.0.0/8,P1",
                "DOMAIN,a.test,P2",
                "MATCH,FINAL",
            ],
            100,
        );
        program.set_stats_enabled(true);

        let mut flow = Flow::domain("a.test");
        flow.resolves_to = Some("10.1.2.3".parse().unwrap());
        let started = now_unix_secs();
        let (acc, ips, procs, _) = run_flow(&program, &kit, &flow, true, &[]);
        assert_eq!(acc, Some((1, "P1".to_string())));
        assert_eq!((ips, procs), (1, 1));
        let snap = program.rules_activity();
        let first_match_at = snap[1].hit_at;
        assert!((started..=now_unix_secs()).contains(&first_match_at));
        assert_eq!(snap[0].miss_count, 1);
        assert_eq!(snap[0].miss_at, first_match_at);
        assert_eq!(snap[1].hit_count, 1);
        assert_eq!(snap[2].hit_count, 0);
        assert_eq!(snap[2].miss_count, 0);
        assert_eq!(snap[3].hit_count, 0);

        assert!(program.set_disabled([(0, true), (1, true)]));
        let started = now_unix_secs();
        let (acc, ips, procs, _) = run_flow(&program, &kit, &flow, true, &[]);
        assert_eq!(acc, Some((2, "P2".to_string())));
        assert_eq!((ips, procs), (0, 0));
        let snap = program.rules_activity();
        let second_match_at = snap[2].hit_at;
        assert!((started..=now_unix_secs()).contains(&second_match_at));
        assert!(snap[0].disabled && snap[1].disabled);
        assert_eq!(snap[0].miss_count, 1);
        assert_eq!(snap[0].miss_at, first_match_at);
        assert_eq!(snap[1].hit_count, 1);
        assert_eq!(snap[1].miss_count, 0);
        assert_eq!(snap[2].hit_count, 1);

        let (acc, _, _, _) = run_flow(&program, &kit, &flow, false, &[]);
        assert_eq!(acc, Some((2, "P2".to_string())));
        assert_eq!(program.rules_activity()[2].hit_count, 1);
        assert_eq!(program.rules_activity()[2].hit_at, second_match_at);
    }

    #[test]
    fn merged_run_counters_disable_and_udp_skip_match_semantics() {
        let kit = Kit::new();
        let program = kit.compile(
            &[
                "DOMAIN,r0.test,T0",
                "DOMAIN,r1.test,T1",
                "DOMAIN,r2.test,T2",
                "DOMAIN,r3.test,T3",
                "DOMAIN-SUFFIX,r2.test,T4",
                "MATCH,FINAL",
            ],
            2,
        );
        program.set_stats_enabled(true);

        let started = now_unix_secs();
        let (acc, _, _, _) = run_flow(&program, &kit, &Flow::domain("r2.test"), true, &[]);
        assert_eq!(acc, Some((2, "T2".to_string())));
        let snap = program.rules_activity();
        let first_match_at = snap[2].hit_at;
        assert!((started..=now_unix_secs()).contains(&first_match_at));
        assert_eq!((snap[0].miss_count, snap[0].miss_at), (1, first_match_at));
        assert_eq!((snap[1].miss_count, snap[1].miss_at), (1, first_match_at));
        assert_eq!((snap[2].hit_count, snap[2].miss_count), (1, 0));
        assert_eq!(
            (snap[3].miss_count, snap[4].miss_count, snap[5].hit_count),
            (0, 0, 0)
        );

        assert!(program.set_disabled([(2, true)]));
        let started = now_unix_secs();
        let (acc, _, _, _) = run_flow(&program, &kit, &Flow::domain("r2.test"), true, &[]);
        assert_eq!(acc, Some((4, "T4".to_string())));
        let snap = program.rules_activity();
        let second_match_at = snap[4].hit_at;
        assert!((started..=now_unix_secs()).contains(&second_match_at));
        assert!(snap[2].disabled);
        assert_eq!((snap[0].miss_count, snap[0].miss_at), (2, second_match_at));
        assert_eq!((snap[1].miss_count, snap[1].miss_at), (2, second_match_at));
        assert_eq!(
            (snap[2].hit_count, snap[2].miss_count, snap[2].miss_at),
            (1, 0, 0)
        );
        assert_eq!((snap[3].miss_count, snap[3].miss_at), (1, second_match_at));
        assert_eq!(snap[4].hit_count, 1);

        let (acc, _, _, _) = run_flow(&program, &kit, &Flow::domain("other.test"), true, &[]);
        assert_eq!(acc, Some((5, "FINAL".to_string())));
        let snap = program.rules_activity();
        assert_eq!((snap[2].miss_count, snap[2].miss_at), (0, 0));
        assert_eq!(snap[5].hit_count, 1);

        assert!(program.set_disabled([(2, false)]));
        let snap = program.rules_activity();
        assert!(!snap[2].disabled);
        assert_eq!((snap[2].miss_count, snap[2].miss_at), (0, 0));

        let started = now_unix_secs();
        let _ = run_flow(&program, &kit, &Flow::domain("other.test"), true, &[]);
        let snap = program.rules_activity();
        let miss_before_disabling = snap[2].miss_at;
        assert!((started..=now_unix_secs()).contains(&miss_before_disabling));
        assert_eq!(snap[2].miss_count, 1);

        assert!(program.set_disabled([(2, true)]));
        let _ = run_flow(&program, &kit, &Flow::domain("other.test"), true, &[]);
        assert!(program.set_disabled([(2, false)]));
        let snap = program.rules_activity();
        assert_eq!(
            (snap[2].miss_count, snap[2].miss_at),
            (1, miss_before_disabling)
        );

        let (acc, _, _, _) = run_flow(&program, &kit, &Flow::domain("r2.test"), true, &["T2"]);
        assert_eq!(acc, Some((4, "T4".to_string())));
        let snap = program.rules_activity();
        assert_eq!(snap[2].hit_count, 2);
        assert_eq!(snap[2].miss_count, 1);
        assert_eq!(snap[4].hit_count, 2);
    }

    #[test]
    fn pass_breaks_merged_run_and_all_disabled_ip_and_url_runs_skip_side_effects() {
        let kit = Kit::new();
        let program = kit.compile(
            &[
                "DOMAIN,a.test,T0",
                "DOMAIN,b.test,PASS",
                "DOMAIN,b.test,T2",
                "IP-CIDR,10.0.0.0/8,T3",
                "IP-CIDR,20.0.0.0/8,T4",
                "URL-REGEX,^https://a\\.test/,T5",
                "URL-REGEX,^https://b\\.test/,T6",
                "MATCH,FINAL",
            ],
            2,
        );
        program.set_stats_enabled(true);

        let (acc, _, _, _) = run_flow(&program, &kit, &Flow::domain("b.test"), true, &[]);
        assert_eq!(acc, Some((2, "T2".to_string())));
        let snap = program.rules_activity();
        assert_eq!(
            (snap[1].hit_count, snap[1].miss_count, snap[1].miss_at),
            (1, 0, 0)
        );
        assert_eq!(snap[2].hit_count, 1);

        assert!(program.set_disabled([(3, true), (4, true), (5, true), (6, true)]));
        let mut flow = Flow::domain("other.test");
        flow.resolves_to = Some("10.0.0.1".parse().unwrap());
        let (acc, ips, _, http_pending) = run_flow(&program, &kit, &flow, true, &[]);
        assert_eq!(acc, Some((7, "FINAL".to_string())));
        assert_eq!(ips, 0);
        assert!(!http_pending);
        let snap = program.rules_activity();
        for entry in &snap[3..=6] {
            assert_eq!((entry.hit_count, entry.miss_count), (0, 0));
        }
    }

    #[test]
    fn sub_rule_counts_hits_misses_pass_rule_and_disable() {
        let kit = Kit::new();
        let program = kit.compile_with(
            &["SUB-RULE,(DOMAIN-SUFFIX,sub.test),s1", "MATCH,FINAL"],
            &[(
                "s1",
                &[
                    "DOMAIN,passrule.sub.test,PASS-RULE",
                    "DOMAIN,pass.sub.test,PASS",
                    "DOMAIN,hit.sub.test,SUBTARGET",
                ],
            )],
            8,
        );
        program.set_stats_enabled(true);

        let (acc, _, _, _) = run_flow(&program, &kit, &Flow::domain("other.test"), true, &[]);
        assert_eq!(acc, Some((1, "FINAL".to_string())));
        assert_eq!(program.rules_activity()[0].miss_count, 1);
        assert_eq!(program.rules_activity()[0].hit_count, 0);

        let (acc, _, _, _) = run_flow(&program, &kit, &Flow::domain("hit.sub.test"), true, &[]);
        assert_eq!(acc, Some((0, "SUBTARGET".to_string())));
        assert_eq!(program.rules_activity()[0].hit_count, 1);
        assert_eq!(program.rules_activity()[0].miss_count, 1);

        let (acc, _, _, _) = run_flow(
            &program,
            &kit,
            &Flow::domain("passrule.sub.test"),
            true,
            &[],
        );
        assert_eq!(acc, Some((1, "FINAL".to_string())));
        assert_eq!(program.rules_activity()[0].hit_count, 1);
        assert_eq!(program.rules_activity()[0].miss_count, 2);

        let (acc, _, _, _) = run_flow(&program, &kit, &Flow::domain("pass.sub.test"), true, &[]);
        assert_eq!(acc, Some((1, "FINAL".to_string())));
        assert_eq!(program.rules_activity()[0].hit_count, 2);
        assert_eq!(program.rules_activity()[0].miss_count, 2);

        assert!(program.set_disabled([(0, true)]));
        let (acc, _, _, _) = run_flow(&program, &kit, &Flow::domain("hit.sub.test"), true, &[]);
        assert_eq!(acc, Some((1, "FINAL".to_string())));
        assert_eq!(program.rules_activity()[0].hit_count, 2);
        assert_eq!(program.rules_activity()[0].miss_count, 2);
    }

    #[test]
    fn segment_coalescing_isolates_pass_miss_at_and_handles_need_ip_and_disable() {
        let kit = Kit::new();
        let program = kit.compile(
            &[
                "DOMAIN,h0.test,T0",
                "IP-CIDR,10.0.0.0/8,T1",
                "DOMAIN,h2.test,T2",
                "DOMAIN,pass.test,PASS",
                "DOMAIN,h4.test,T4",
                "MATCH,FINAL",
            ],
            8,
        );
        program.set_stats_enabled(true);

        let mut f1 = Flow::domain("other.test");
        f1.resolves_to = Some("192.0.2.1".parse().unwrap());
        let started = now_unix_secs();
        let (acc, ips, _, _) = run_flow(&program, &kit, &f1, true, &[]);
        assert_eq!(acc, Some((5, "FINAL".to_string())));
        assert_eq!(ips, 1);
        let snap = program.rules_activity();
        let first_match_at = snap[5].hit_at;
        assert!((started..=now_unix_secs()).contains(&first_match_at));
        for entry in &snap[0..5] {
            assert_eq!((entry.miss_count, entry.miss_at), (1, first_match_at));
        }
        assert_eq!(snap[5].hit_count, 1);

        let mut f2 = Flow::domain("pass.test");
        f2.resolves_to = Some("192.0.2.2".parse().unwrap());
        let started = now_unix_secs();
        let (acc, _, _, _) = run_flow(&program, &kit, &f2, true, &[]);
        assert_eq!(acc, Some((5, "FINAL".to_string())));
        let snap = program.rules_activity();
        let second_match_at = snap[3].hit_at;
        assert!((started..=now_unix_secs()).contains(&second_match_at));
        assert_eq!(snap[3].hit_count, 1);
        assert_eq!((snap[3].miss_count, snap[3].miss_at), (1, first_match_at));
        assert_eq!((snap[4].miss_count, snap[4].miss_at), (2, second_match_at));

        assert!(program.set_disabled([(2, true)]));
        let (acc, _, _, _) = run_flow(&program, &kit, &f1, true, &[]);
        assert_eq!(acc, Some((5, "FINAL".to_string())));
        let snap = program.rules_activity();
        assert_eq!((snap[0].miss_count, snap[1].miss_count), (3, 3));
        assert_eq!((snap[2].miss_count, snap[2].miss_at), (2, second_match_at));
        assert_eq!(snap[3].miss_count, 2);
        assert_eq!(snap[4].miss_count, 3);

        assert!(program.set_disabled([(2, false)]));
        let snap = program.rules_activity();
        assert_eq!((snap[2].miss_count, snap[2].miss_at), (2, second_match_at));
    }

    #[test]
    fn fast_stats_path_matches_yield_skip_done_and_uncounted() {
        let kit = Kit::new();
        let program = kit.compile(
            &[
                "DOMAIN,d0.test,T0",
                "IP-CIDR,10.0.0.0/8,T1",
                "DOMAIN,d2.test,T2",
                "DOMAIN,d3.test,T3",
            ],
            8,
        );
        program.set_stats_enabled(true);

        let mut f1 = Flow::domain("d2.test");
        f1.resolves_to = Some("192.0.2.1".parse().unwrap());
        let started = now_unix_secs();
        let (acc, ips, _, _) = run_flow(&program, &kit, &f1, true, &[]);
        assert_eq!(acc, Some((2, "T2".to_string())));
        assert_eq!(ips, 1);
        let snap = program.rules_activity();
        let first_match_at = snap[2].hit_at;
        assert!((started..=now_unix_secs()).contains(&first_match_at));
        assert_eq!((snap[0].miss_count, snap[0].miss_at), (1, first_match_at));
        assert_eq!((snap[1].miss_count, snap[1].miss_at), (1, first_match_at));
        assert_eq!((snap[2].hit_count, snap[2].miss_count), (1, 0));

        let started = now_unix_secs();
        let (acc, _, _, _) = run_flow(&program, &kit, &f1, true, &["T2"]);
        assert_eq!(acc, None);
        let snap = program.rules_activity();
        let second_match_at = snap[2].hit_at;
        assert!((started..=now_unix_secs()).contains(&second_match_at));
        assert_eq!(snap[0].miss_count, 2);
        assert_eq!(snap[1].miss_count, 2);
        assert_eq!((snap[2].hit_count, snap[2].miss_count), (2, 0));
        assert_eq!((snap[3].miss_count, snap[3].miss_at), (1, second_match_at));

        let (acc, _, _, _) = run_flow(&program, &kit, &f1, false, &[]);
        assert_eq!(acc, Some((2, "T2".to_string())));
        let snap2 = program.rules_activity();
        assert_eq!(snap2, snap);
    }
}
