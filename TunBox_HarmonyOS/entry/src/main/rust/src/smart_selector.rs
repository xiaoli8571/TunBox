//! Smart node selection and failover policy engine (Phase 2).
//!
//! 1:1 port of `entry/src/main/ets/commons/services/SmartSelector.ets`.
//! Deterministic, side-effect-free, IEEE-754 compatible scoring & tie-breaking.

use serde::{Deserialize, Serialize};

pub const LATENCY_UNTESTED: f64 = -2.0;
pub const LATENCY_FAILED: f64 = -1.0;
pub const SUCCESS_RATE_UNKNOWN: f64 = -1.0;
pub const SUCCESS_RATE_NEUTRAL: f64 = 0.5;
pub const SUCCESS_RATE_ALPHA: f64 = 0.5;
pub const FAILURE_RATE_ALPHA: f64 = 0.5;
pub const MAX_SELECT_CONCURRENCY: f64 = 4.0;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct NodeCandidate {
    #[serde(default)]
    pub name: String,
    #[serde(default = "default_latency")]
    pub latency: f64,
    #[serde(default)]
    pub consecutive_failures: f64,
    #[serde(default = "default_success_rate")]
    pub recent_success_rate: f64,
    #[serde(default)]
    pub last_success_at: f64,
    #[serde(default)]
    pub cooldown_until: f64,
    #[serde(default)]
    pub protocol: String,
}

fn default_latency() -> f64 {
    LATENCY_UNTESTED
}

fn default_success_rate() -> f64 {
    SUCCESS_RATE_UNKNOWN
}

impl Default for NodeCandidate {
    fn default() -> Self {
        Self {
            name: String::new(),
            latency: LATENCY_UNTESTED,
            consecutive_failures: 0.0,
            recent_success_rate: SUCCESS_RATE_UNKNOWN,
            last_success_at: 0.0,
            cooldown_until: 0.0,
            protocol: String::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct SelectorOptions {
    #[serde(default = "default_fail_threshold")]
    pub fail_threshold: f64,
    #[serde(default = "default_cooldown_ms")]
    pub cooldown_ms: f64,
    #[serde(default = "default_auto_switch")]
    pub auto_switch: bool,
    #[serde(default = "default_fail_penalty")]
    pub fail_penalty: f64,
    #[serde(default = "default_unknown_latency")]
    pub unknown_latency: f64,
    #[serde(default = "default_failed_latency")]
    pub failed_latency: f64,
    #[serde(default = "default_success_weight")]
    pub success_weight: f64,
    #[serde(default = "default_cooldown_penalty")]
    pub cooldown_penalty: f64,
    #[serde(default = "default_stale_after_ms")]
    pub stale_after_ms: f64,
    #[serde(default = "default_stale_penalty")]
    pub stale_penalty: f64,
    #[serde(default = "default_switch_margin")]
    pub switch_margin: f64,
    #[serde(default = "default_max_concurrency")]
    pub max_concurrency: f64,
}

fn default_fail_threshold() -> f64 {
    3.0
}
fn default_cooldown_ms() -> f64 {
    60_000.0
}
fn default_auto_switch() -> bool {
    true
}
fn default_fail_penalty() -> f64 {
    400.0
}
fn default_unknown_latency() -> f64 {
    500.0
}
fn default_failed_latency() -> f64 {
    2000.0
}
fn default_success_weight() -> f64 {
    300.0
}
fn default_cooldown_penalty() -> f64 {
    5000.0
}
fn default_stale_after_ms() -> f64 {
    1_800_000.0
}
fn default_stale_penalty() -> f64 {
    200.0
}
fn default_switch_margin() -> f64 {
    30.0
}
fn default_max_concurrency() -> f64 {
    MAX_SELECT_CONCURRENCY
}

impl Default for SelectorOptions {
    fn default() -> Self {
        Self {
            fail_threshold: default_fail_threshold(),
            cooldown_ms: default_cooldown_ms(),
            auto_switch: default_auto_switch(),
            fail_penalty: default_fail_penalty(),
            unknown_latency: default_unknown_latency(),
            failed_latency: default_failed_latency(),
            success_weight: default_success_weight(),
            cooldown_penalty: default_cooldown_penalty(),
            stale_after_ms: default_stale_after_ms(),
            stale_penalty: default_stale_penalty(),
            switch_margin: default_switch_margin(),
            max_concurrency: default_max_concurrency(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct RankedNode {
    pub name: String,
    pub score: f64,
    pub index: usize,
    pub in_cooldown: bool,
    pub eligible: bool,
}

pub fn derive_success_rate(latency: f64, fail_count: f64, last_ok: bool) -> f64 {
    if latency == LATENCY_UNTESTED {
        return SUCCESS_RATE_UNKNOWN;
    }
    if !last_ok {
        return 0.0;
    }
    1.0 / (1.0 + fail_count)
}

#[inline]
fn clamp_min_nan_safe(v: f64, min: f64) -> f64 {
    if v.is_nan() || v < min {
        min
    } else {
        v
    }
}

pub fn normalize_options(opts: Option<&SelectorOptions>) -> SelectorOptions {
    let mut o = opts.cloned().unwrap_or_default();
    o.fail_threshold = clamp_min_nan_safe(o.fail_threshold, 1.0);
    if o.fail_threshold > 1000.0 {
        o.fail_threshold = 1000.0;
    }
    o.cooldown_ms = clamp_min_nan_safe(o.cooldown_ms, 0.0);
    o.fail_penalty = clamp_min_nan_safe(o.fail_penalty, 0.0);
    o.unknown_latency = clamp_min_nan_safe(o.unknown_latency, 0.0);
    o.failed_latency = clamp_min_nan_safe(o.failed_latency, 0.0);
    o.success_weight = clamp_min_nan_safe(o.success_weight, 0.0);
    o.cooldown_penalty = clamp_min_nan_safe(o.cooldown_penalty, 0.0);
    o.stale_after_ms = clamp_min_nan_safe(o.stale_after_ms, 0.0);
    o.stale_penalty = clamp_min_nan_safe(o.stale_penalty, 0.0);
    o.switch_margin = clamp_min_nan_safe(o.switch_margin, 0.0);
    o.max_concurrency = clamp_min_nan_safe(o.max_concurrency, 1.0);
    o
}

pub fn is_in_cooldown(c: &NodeCandidate, now_ms: f64) -> bool {
    c.cooldown_until > now_ms
}

pub fn is_eligible(c: &NodeCandidate, now_ms: f64, opts: Option<&SelectorOptions>) -> bool {
    let o = normalize_options(opts);
    if is_in_cooldown(c, now_ms) {
        return false;
    }
    c.consecutive_failures < o.fail_threshold
}

pub fn score_of(c: &NodeCandidate, now_ms: f64, opts: Option<&SelectorOptions>) -> f64 {
    let o = normalize_options(opts);
    let base = if c.latency == LATENCY_UNTESTED {
        o.unknown_latency
    } else if c.latency < 0.0 {
        o.failed_latency
    } else {
        c.latency
    };
    let rate = if c.recent_success_rate >= 0.0 {
        c.recent_success_rate
    } else {
        SUCCESS_RATE_NEUTRAL
    };
    let mut score = base + (1.0 - rate) * o.success_weight;
    if c.consecutive_failures > 0.0 {
        score += c.consecutive_failures * o.fail_penalty;
    }
    if c.cooldown_until > now_ms {
        score += o.cooldown_penalty + (c.cooldown_until - now_ms);
    }
    if c.last_success_at > 0.0 && now_ms - c.last_success_at > o.stale_after_ms {
        score += o.stale_penalty;
    }
    score
}

pub fn rank_nodes(
    list: &[NodeCandidate],
    now_ms: f64,
    opts: Option<&SelectorOptions>,
) -> Vec<RankedNode> {
    let o = normalize_options(opts);
    let mut out: Vec<RankedNode> = list
        .iter()
        .enumerate()
        .map(|(i, c)| RankedNode {
            name: c.name.clone(),
            index: i,
            score: score_of(c, now_ms, Some(&o)),
            in_cooldown: is_in_cooldown(c, now_ms),
            eligible: is_eligible(c, now_ms, Some(&o)),
        })
        .collect();
    out.sort_by(|a, b| {
        if a.score != b.score {
            a.score.total_cmp(&b.score)
        } else {
            a.index.cmp(&b.index)
        }
    });
    out
}

pub fn ordered_names(
    list: &[NodeCandidate],
    now_ms: f64,
    opts: Option<&SelectorOptions>,
) -> Vec<String> {
    rank_nodes(list, now_ms, opts)
        .into_iter()
        .map(|r| r.name)
        .collect()
}

pub fn next_best_node(
    cur: Option<&NodeCandidate>,
    list: &[NodeCandidate],
    now_ms: f64,
    opts: Option<&SelectorOptions>,
) -> Option<NodeCandidate> {
    let o = normalize_options(opts);
    if !o.auto_switch || list.is_empty() {
        return None;
    }
    let ranked = rank_nodes(list, now_ms, Some(&o));
    let best_ranked = ranked.into_iter().find(|r| r.eligible)?;
    let best = &list[best_ranked.index];
    let Some(cur) = cur else {
        return Some(best.clone());
    };
    if cur.name == best.name {
        return None;
    }
    if cur.consecutive_failures >= o.fail_threshold {
        return Some(best.clone());
    }
    let cur_score = score_of(cur, now_ms, Some(&o));
    if best_ranked.score + o.switch_margin <= cur_score {
        return Some(best.clone());
    }
    None
}

pub fn failover_allowed(
    cur: Option<&NodeCandidate>,
    consecutive_failures: f64,
    now_ms: f64,
    opts: Option<&SelectorOptions>,
) -> bool {
    let o = normalize_options(opts);
    if !o.auto_switch {
        return false;
    }
    if consecutive_failures < o.fail_threshold {
        return false;
    }
    if let Some(c) = cur {
        if c.cooldown_until > now_ms {
            return false;
        }
    }
    true
}

pub fn mark_success(c: &NodeCandidate, now_ms: f64) -> NodeCandidate {
    let mut n = c.clone();
    n.consecutive_failures = 0.0;
    if c.recent_success_rate < 0.0 {
        n.recent_success_rate = 1.0;
    } else {
        let next = c.recent_success_rate + (1.0 - c.recent_success_rate) * SUCCESS_RATE_ALPHA;
        n.recent_success_rate = if next > 1.0 { 1.0 } else { next };
    }
    n.last_success_at = now_ms;
    n.cooldown_until = 0.0;
    if n.latency < 0.0 {
        n.latency = LATENCY_UNTESTED;
    }
    n
}

pub fn mark_failure(
    c: &NodeCandidate,
    now_ms: f64,
    opts: Option<&SelectorOptions>,
) -> NodeCandidate {
    let o = normalize_options(opts);
    let mut n = c.clone();
    n.consecutive_failures = c.consecutive_failures + 1.0;
    n.latency = LATENCY_FAILED;
    if c.recent_success_rate < 0.0 {
        n.recent_success_rate = 0.0;
    } else {
        n.recent_success_rate = c.recent_success_rate * (1.0 - FAILURE_RATE_ALPHA);
    }
    n.last_success_at = c.last_success_at;
    n.cooldown_until = if n.consecutive_failures >= o.fail_threshold {
        now_ms + o.cooldown_ms
    } else {
        0.0
    };
    n
}

pub fn select_concurrency(opts: Option<&SelectorOptions>) -> f64 {
    let o = normalize_options(opts);
    let c = if o.max_concurrency < MAX_SELECT_CONCURRENCY {
        o.max_concurrency
    } else {
        MAX_SELECT_CONCURRENCY
    };
    if c >= 1.0 {
        c
    } else {
        1.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scoring_ranking_and_failover() {
        let a = NodeCandidate {
            name: "A".to_string(),
            latency: 100.0,
            recent_success_rate: 1.0,
            ..Default::default()
        };
        let b = NodeCandidate {
            name: "B".to_string(),
            latency: 60.0,
            recent_success_rate: 1.0,
            ..Default::default()
        };
        let ranked = rank_nodes(&[a.clone(), b.clone()], 10_000.0, None);
        assert_eq!(ranked[0].name, "B");
        assert_eq!(ranked[0].score, 60.0);
        assert_eq!(ranked[1].name, "A");
        assert_eq!(ranked[1].score, 100.0);

        let next = next_best_node(Some(&a), &[a.clone(), b.clone()], 10_000.0, None);
        assert_eq!(next.map(|n| n.name), Some("B".to_string()));

        // Hysteresis prevents switching when margin is not met
        let c = NodeCandidate {
            name: "C".to_string(),
            latency: 80.0,
            recent_success_rate: 1.0,
            ..Default::default()
        };
        assert!(next_best_node(Some(&a), &[a.clone(), c], 10_000.0, None).is_none());

        // Failure triggers cooldown at threshold=3
        let f1 = mark_failure(&a, 1000.0, None);
        let f2 = mark_failure(&f1, 2000.0, None);
        let f3 = mark_failure(&f2, 3000.0, None);
        assert_eq!(f3.cooldown_until, 63_000.0);
        assert!(!failover_allowed(Some(&f3), 3.0, 10_000.0, None));
        assert!(failover_allowed(Some(&f3), 3.0, 70_000.0, None));

        let ok = mark_success(&f3, 70_000.0);
        assert_eq!(ok.consecutive_failures, 0.0);
        assert_eq!(ok.cooldown_until, 0.0);
        assert_eq!(ok.latency, LATENCY_UNTESTED);
    }
}
