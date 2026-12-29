use indexmap::IndexMap;
use std::sync::Arc;
use std::time::Duration;

use super::latency::{Tails, higher};
use super::node::NodeState;
use super::site::Site;
use super::{CandidateView, Settings, Stamp};

#[cfg(test)]
std::thread_local! {
    static ROW_ALLOCS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    pub(super) static SUMMARIES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(test)]
pub(crate) fn take_row_allocs() -> usize {
    ROW_ALLOCS.with(|allocs| allocs.replace(0))
}

pub(super) struct Row<'a> {
    pub name: &'a Arc<str>,
    /// Live score (`None` when unscored or ejected).
    pub score: Option<f64>,
    pub ejected: bool,
    pub left: Duration,
}

#[derive(Clone, Copy)]
pub(super) struct Summary {
    pub global: usize,
    pub runner_up: Option<usize>,
    pub stable: bool,
}

fn base_score(
    candidates: &CandidateView<'_>,
    index: usize,
    state: Option<&NodeState>,
    now: Stamp,
    interval: Duration,
) -> Option<(f64, Option<Duration>)> {
    let tails = state.map(|s| &s.tails);
    let members = candidates.learning_id(index);
    let base = if tails.is_some_and(|t: &Tails| t.outweighs_tests(members)) {
        candidates.median_score(index)?
    } else {
        candidates.base_score(index)?
    };
    let floor = higher(
        state
            .and_then(|s| s.slow_dials.as_deref())
            .and_then(|s| s.floor(members, now, interval)),
        tails.and_then(|t| t.floor(members, now, interval)),
    );
    if let Some((ms, left)) = floor {
        let adjusted = ms / candidates.factor(index);
        if adjusted > base {
            return Some((adjusted, Some(left)));
        }
    }
    Some((base, None))
}

fn score(
    candidates: &CandidateView<'_>,
    index: usize,
    state: Option<&NodeState>,
    now: Stamp,
    half_life: Duration,
) -> (Option<f64>, bool) {
    let Some((base, expires)) = base_score(candidates, index, state, now, half_life) else {
        return (None, true);
    };
    let penalty = state.map_or(0.0, |s| s.penalty_ms(now, half_life));
    (Some(base + penalty), expires.is_none() && penalty == 0.0)
}

/// The state of the member at `index`, read by position while the table is in member order, and whether it was.
pub(super) fn state_of<'n>(
    nodes: &'n IndexMap<Arc<str>, NodeState>,
    index: usize,
    name: &Arc<str>,
) -> (Option<&'n NodeState>, bool) {
    let at = nodes
        .get_index(index)
        .filter(|(held, _)| Arc::ptr_eq(held, name) || *held == name);
    match at {
        Some((_, state)) => (Some(state), true),
        None => (nodes.get(&**name), false),
    }
}

fn state_at<'n>(
    nodes: &'n IndexMap<Arc<str>, NodeState>,
    aligned: bool,
    index: usize,
    name: &Arc<str>,
) -> Option<&'n NodeState> {
    if aligned {
        nodes.get_index(index).map(|(_, state)| state)
    } else {
        state_of(nodes, index, name).0
    }
}

pub(super) fn is_ejected(
    nodes: &IndexMap<Arc<str>, NodeState>,
    aligned: bool,
    index: usize,
    name: Option<&Arc<str>>,
    now: Stamp,
) -> bool {
    name.and_then(|name| state_at(nodes, aligned, index, name))
        .is_some_and(|state| state.ejected(now))
}

#[expect(
    clippy::too_many_arguments,
    reason = "single-pass summary keeps all inputs explicit without allocating an intermediate Row buffer"
)]
pub(super) fn summarize(
    nodes: &IndexMap<Arc<str>, NodeState>,
    aligned: bool,
    now: Stamp,
    candidates: &CandidateView<'_>,
    half_life: Duration,
    previous: Option<&str>,
    tolerance: f64,
    need_runner_up: bool,
) -> Summary {
    #[cfg(test)]
    SUMMARIES.with(|count| count.set(count.get() + 1));
    let mut first_live: Option<usize> = None;
    let mut best_scored: Option<(usize, f64)> = None;
    let mut prev_default: Option<(usize, Option<f64>)> = None;
    let mut soonest: Option<(usize, Duration)> = None;
    let mut top1: Option<(usize, f64)> = None;
    let mut top2: Option<(usize, f64)> = None;
    let mut stable = true;

    for index in 0..candidates.len() {
        let Some(name) = candidates.name(index) else {
            continue;
        };
        let state = state_at(nodes, aligned, index, name);
        let (ejected, left) = state.map_or((false, Duration::ZERO), |s| s.ejection(now));
        if ejected {
            stable = false;
            if soonest.is_none_or(|(_, least)| left < least) {
                soonest = Some((index, left));
            }
            continue;
        }
        first_live.get_or_insert(index);
        let (score, fixed) = score(candidates, index, state, now, half_life);
        stable &= fixed;
        if let Some(score) = score
            && best_scored.is_none_or(|(_, least)| score < least)
        {
            best_scored = Some((index, score));
        }
        if prev_default.is_none() && previous == Some(&**name) {
            prev_default = Some((index, score));
        }
        if need_runner_up {
            let key = score.unwrap_or(f64::INFINITY);
            if top1.is_none_or(|(_, k1)| key.total_cmp(&k1).is_lt()) {
                top2 = top1;
                top1 = Some((index, key));
            } else if top2.is_none_or(|(_, k2)| key.total_cmp(&k2).is_lt()) {
                top2 = Some((index, key));
            }
        }
    }

    let global = match best_scored {
        Some((best, least)) => {
            let kept = prev_default.and_then(|(index, score)| {
                score
                    .is_some_and(|score| score <= least + tolerance)
                    .then_some(index)
            });
            kept.unwrap_or(best)
        }
        None => first_live
            .or_else(|| soonest.map(|(index, _)| index))
            .unwrap_or(0),
    };
    let runner_up = if need_runner_up {
        match top1 {
            Some((i1, _)) if i1 != global => Some(i1),
            Some(_) => top2.map(|(i2, _)| i2),
            None => None,
        }
    } else {
        None
    };
    Summary {
        global,
        runner_up,
        stable,
    }
}

impl Summary {
    pub fn faster(
        self,
        nodes: &IndexMap<Arc<str>, NodeState>,
        candidates: &CandidateView<'_>,
        entry: &Site,
        now: Stamp,
        current_ms: f64,
        settings: &Settings,
    ) -> Option<usize> {
        [Some(self.global), self.runner_up]
            .into_iter()
            .flatten()
            .find(|&index| {
                let Some(name) = candidates.name(index) else {
                    return false;
                };
                if name == &entry.node
                    || entry.is_demoted(name)
                    || candidates.learning_id(index).is_none()
                {
                    return false;
                }
                let state = state_of(nodes, index, name).0;
                !state.is_some_and(|s| s.ejected(now))
                    && score(candidates, index, state, now, settings.half_life)
                        .0
                        .is_some_and(|ms| ms + f64::from(settings.tolerance_ms) < current_ms)
            })
    }
}

pub(super) fn rows<'a>(
    nodes: &IndexMap<Arc<str>, NodeState>,
    now: Stamp,
    candidates: &CandidateView<'a>,
    half_life: Duration,
) -> Vec<Row<'a>> {
    #[cfg(test)]
    ROW_ALLOCS.with(|allocs| allocs.set(allocs.get() + 1));
    (0..candidates.len())
        .filter_map(|index| {
            let name = candidates.name(index)?;
            let (state, _) = state_of(nodes, index, name);
            let (ejected, left) = state.map_or((false, Duration::ZERO), |s| s.ejection(now));
            let score = (!ejected)
                .then(|| score(candidates, index, state, now, half_life).0)
                .flatten();
            Some(Row {
                name,
                score,
                ejected,
                left,
            })
        })
        .collect()
}

/// The least score among the allowed, non-ejected rows with a delay, keeping `previous` while it is within
/// `tolerance` of the best (url-test's hysteresis). With no delay anywhere, the first allowed row.
pub(super) fn default_of(
    rows: &[Row<'_>],
    previous: Option<&str>,
    tolerance: f64,
    allowed: impl Fn(&Row<'_>) -> bool,
) -> Option<usize> {
    let mut best: Option<(usize, f64)> = None;
    let mut first = None;
    for (index, row) in rows
        .iter()
        .enumerate()
        .filter(|(_, row)| !row.ejected && allowed(row))
    {
        first.get_or_insert(index);
        if let Some(score) = row.score
            && best.is_none_or(|(_, least)| score < least)
        {
            best = Some((index, score));
        }
    }
    let (best, least) = best.map_or((None, 0.0), |(index, score)| (Some(index), score));
    let Some(best) = best else {
        return first;
    };
    let kept = previous
        .and_then(|name| {
            rows.iter()
                .position(|row| &**row.name == name && !row.ejected && allowed(row))
        })
        .filter(|&index| {
            rows.get(index)
                .and_then(|row| row.score)
                .is_some_and(|score| score <= least + tolerance)
        });
    Some(kept.unwrap_or(best))
}

pub(super) fn soonest_ejected(
    rows: &[Row<'_>],
    allowed: impl Fn(&Row<'_>) -> bool,
) -> Option<usize> {
    rows.iter()
        .enumerate()
        .filter(|(_, row)| row.ejected && allowed(row))
        .min_by_key(|(_, row)| row.left)
        .map(|(index, _)| index)
}

fn least_srtt(rows: &[Row<'_>], site: &Site, allowed: impl Fn(&Row<'_>) -> bool) -> Option<usize> {
    rows.iter()
        .enumerate()
        .filter(|(_, row)| allowed(row))
        .filter_map(|(index, row)| site.srtt(row.name).map(|srtt| (index, srtt)))
        .min_by(|a, b| a.1.total_cmp(&b.1))
        .map(|(index, _)| index)
}

fn position(rows: &[Row<'_>], node: &str) -> Option<usize> {
    rows.iter().position(|row| &**row.name == node)
}

/// What a TCP flow to a site with a live entry uses. A node that failed for the site is skipped; a site that
/// has demoted every node, or that is a problem, stays where it is; with every node ejected the one whose
/// ejection ends first serves.
pub(super) fn site_choice(
    rows: &[Row<'_>],
    entry: &Site,
    previous: Option<&str>,
    tolerance: f64,
    global: usize,
) -> usize {
    let current = position(rows, &entry.node)
        .filter(|&index| rows.get(index).is_some_and(|row| !row.ejected));
    if entry.problem {
        return current
            .or_else(|| least_srtt(rows, entry, |row| !row.ejected))
            .unwrap_or(global);
    }
    if let Some(index) = current
        && !entry.is_demoted(&entry.node)
    {
        return index;
    }
    let open = |row: &Row<'_>| !entry.is_demoted(row.name);
    if let Some(index) = default_of(rows, previous, tolerance, open) {
        return index;
    }
    soonest_ejected(rows, open)
        .or_else(|| least_srtt(rows, entry, |row| !row.ejected))
        .or(current)
        .unwrap_or(global)
}

/// A live member's score from now on: `base + a / (b + u)`, with `u = 2^(dt / half_life)` (1 now). A penalty
/// `F / (S + 1) * T` whose counts both decay by `2^(-dt / half_life)` has this form.
#[derive(Clone, Copy)]
struct Curve {
    index: usize,
    base: f64,
    a: f64,
    b: f64,
}

impl Curve {
    fn now(&self) -> f64 {
        self.base + self.a / (self.b + 1.0)
    }
}

/// The least `u >= 1` at which `x - y` reaches `gap`. Multiplying out the two denominators, both positive,
/// leaves a quadratic in `u`.
fn meets(x: &Curve, y: &Curve, gap: f64) -> Option<f64> {
    let d = x.base - y.base - gap;
    let (qa, qb, qc) = (
        d,
        d * (x.b + y.b) + x.a - y.a,
        d * x.b * y.b + x.a * y.b - y.a * x.b,
    );
    let roots = if qa == 0.0 {
        [(qb != 0.0).then(|| -qc / qb), None]
    } else {
        let disc = qb * qb - 4.0 * qa * qc;
        if disc < 0.0 {
            return None;
        }
        let q = -0.5 * (qb + qb.signum() * disc.sqrt());
        [Some(q / qa), (q != 0.0).then(|| qc / q)]
    };
    roots
        .into_iter()
        .flatten()
        .filter(|u| *u >= 1.0)
        .min_by(f64::total_cmp)
}

/// The `u` at which the choice among `live` first changes: with `previous` kept, when another member gets more
/// than `tolerance` below it; otherwise when another gets below the best, or `previous` comes back within
/// `tolerance` of it. Before then the order these depend on cannot change.
fn crossing(live: &[Curve], previous: Option<&Curve>, tolerance: f64) -> Option<f64> {
    let best = live.iter().fold(None::<&Curve>, |best, curve| match best {
        Some(best) if best.now() <= curve.now() => Some(best),
        _ => Some(curve),
    })?;
    match previous {
        Some(kept) if kept.now() <= best.now() + tolerance => live
            .iter()
            .filter(|other| other.index != kept.index)
            .filter_map(|other| meets(kept, other, tolerance))
            .min_by(f64::total_cmp),
        _ => live
            .iter()
            .filter(|other| other.index != best.index)
            .filter_map(|other| meets(other, best, 0.0))
            .chain(previous.and_then(|previous| meets(previous, best, tolerance)))
            .min_by(f64::total_cmp),
    }
}

/// How long until `summarize` (with `previous` and no site) or a live pin can give another member with nothing
/// but time passing. See `SmartState::next_change`.
pub(super) fn next_change(
    nodes: &IndexMap<Arc<str>, NodeState>,
    now: Stamp,
    candidates: &CandidateView<'_>,
    half_life: Duration,
    previous: Option<&str>,
    tolerance: f64,
    pin: Option<usize>,
) -> Option<Duration> {
    let mut soonest: Option<Duration> = None;
    let mut live = Vec::new();
    let mut kept = None;
    let mut previous_seen = false;
    for index in 0..candidates.len() {
        let Some(name) = candidates.name(index) else {
            continue;
        };
        let state = state_of(nodes, index, name).0;
        let (ejected, left) = state.map_or((false, Duration::ZERO), |s| s.ejection(now));
        if ejected {
            soonest = Some(soonest.map_or(left, |least| least.min(left)));
            continue;
        }
        if pin == Some(index) {
            return None;
        }
        let first_previous = !previous_seen && previous == Some(&**name);
        previous_seen |= first_previous;
        let Some((base, expires)) = base_score(candidates, index, state, now, half_life) else {
            continue;
        };
        if let Some(left) = expires {
            soonest = Some(soonest.map_or(left, |least| least.min(left)));
        }
        let (a, b) = state.map_or((0.0, 0.0), |s| s.curve(now, half_life));
        let curve = Curve { index, base, a, b };
        if first_previous {
            kept = Some(curve);
        }
        live.push(curve);
    }
    let decayed = (!half_life.is_zero())
        .then(|| crossing(&live, kept.as_ref(), tolerance))
        .flatten()
        .and_then(|u| Duration::try_from_secs_f64(half_life.as_secs_f64() * u.log2()).ok());
    match (soonest, decayed) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (a, b) => a.or(b),
    }
}
