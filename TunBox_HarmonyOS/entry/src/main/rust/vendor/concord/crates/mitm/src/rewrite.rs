use std::io;
use std::sync::Arc;

use bytes::Bytes;
use http::header::{CONTENT_ENCODING, TRAILER};
use http::{HeaderMap, HeaderValue};

use crate::body::{BodyState, Coding, Content, ExchangeBody, ResumedBody};
use crate::body_pool::{BodyLease, reserve_charged};
use crate::exchange::set_length;
use crate::limits::{BODY_WAIT, JqGate};
use crate::rules::{BodyRewrite, RuleRewrite};

/// A rewrite's lease as seen by a buffer that is grown while `held` bytes of other
/// buffers stay alive.
pub(crate) struct Charge<'a> {
    pub(crate) held: usize,
    pub(crate) lease: &'a mut BodyLease,
}

impl Charge<'_> {
    pub(crate) fn ensure(&mut self, needed: usize) -> bool {
        self.lease.ensure(self.held.saturating_add(needed))
    }
}

/// Shared capacity-capped string builder used by both regex and jq rewriters so output length
/// and buffer capacity never exceed `max`, and every capacity expansion charges `lease` first.
pub(crate) struct BoundedText<'a> {
    buf: Vec<u8>,
    max: usize,
    lease: Option<Charge<'a>>,
}

impl<'a> BoundedText<'a> {
    pub(crate) fn new(initial: usize, max: usize, mut lease: Charge<'a>) -> Result<Self, ()> {
        let initial = initial.min(max);
        if initial > 0 && !lease.ensure(initial) {
            return Err(());
        }
        Ok(Self {
            buf: Vec::with_capacity(initial),
            max,
            lease: Some(lease),
        })
    }

    /// Unbudgeted builder strictly for HTTP header/URL regex replacement (never body text).
    pub(crate) fn for_header(initial: usize) -> Self {
        Self {
            buf: Vec::with_capacity(initial),
            max: usize::MAX,
            lease: None,
        }
    }

    pub(crate) fn ensure_extra(&mut self, extra: usize) -> Result<(), ()> {
        let next = self.buf.len().checked_add(extra).ok_or(())?;
        if next > self.max {
            return Err(());
        }
        if next > self.buf.capacity()
            && !reserve_charged(&mut self.buf, next, self.max, |target| {
                self.lease.as_mut().is_none_or(|lease| lease.ensure(target))
            })
        {
            return Err(());
        }
        Ok(())
    }

    pub(crate) fn push_str(&mut self, text: &str) -> Result<(), ()> {
        self.ensure_extra(text.len())?;
        self.buf.extend_from_slice(text.as_bytes());
        Ok(())
    }

    pub(crate) fn push(&mut self, ch: char) -> Result<(), ()> {
        let mut encoded = [0u8; 4];
        self.push_str(ch.encode_utf8(&mut encoded))
    }

    pub(crate) fn into_string(self) -> String {
        String::from_utf8(self.buf).unwrap_or_default()
    }
}

impl std::fmt::Write for BoundedText<'_> {
    fn write_str(&mut self, s: &str) -> std::fmt::Result {
        self.push_str(s).map_err(|()| std::fmt::Error)
    }
}

pub(crate) enum RewriteOutcome {
    Unchanged(Content),
    Rewritten(Bytes),
    Overflow,
}

/// Runs every rule over `content` under `lease`, which comes back with what the run took.
pub(crate) fn apply_rules(
    content: Content,
    rules: &[Arc<BodyRewrite>],
    max_bytes: usize,
    mut lease: BodyLease,
) -> (RewriteOutcome, BodyLease) {
    enum Input {
        Original(Content),
        Rewritten(String),
    }
    let wire = content.wire().len();
    let mut input = Input::Original(content);
    for rule in rules {
        // The text, and the capacity of its buffer when that is not the wire's.
        let (text, held) = match &input {
            Input::Original(content) => {
                let Ok(text) = std::str::from_utf8(content.bytes()) else {
                    break;
                };
                let held = match content {
                    Content::Plain(_) => 0,
                    Content::Encoded { decoded, .. } => decoded.capacity(),
                };
                (text, held)
            }
            Input::Rewritten(text) => (text.as_str(), text.capacity()),
        };
        let charge = Charge {
            held: wire + held,
            lease: &mut lease,
        };
        match rule.apply(text, max_bytes, charge) {
            RuleRewrite::Unchanged => {}
            RuleRewrite::Rewritten(next) => input = Input::Rewritten(next),
            RuleRewrite::Overflow => return (RewriteOutcome::Overflow, lease),
        }
    }
    match input {
        Input::Rewritten(out) => (RewriteOutcome::Rewritten(Bytes::from(out)), lease),
        Input::Original(content) => (RewriteOutcome::Unchanged(content), lease),
    }
}

pub(crate) struct RewriteInput {
    pub limit: i64,
    pub rules: Vec<Arc<BodyRewrite>>,
    pub coding: Coding,
    pub jq: JqGate,
}

/// Makes `headers` say how `body` goes out. A body read to its end declares by name exactly the
/// trailers it brought and, without any, states its length when it has one. One still unread
/// keeps the head it has, less a length beside a declared trailer, and declares none once the
/// wire has ended without them. The send path runs it after `remove_hop_by_hop`, which may take
/// a declaration out, and hands the head to [`ExchangeBody::into_body`].
pub(crate) fn finalize_outbound_headers(headers: &mut HeaderMap, body: &ExchangeBody) {
    let read = body.trailers();
    if read.is_some() || body.is_spent() {
        headers.remove(TRAILER);
        for name in read.flatten().into_iter().flat_map(HeaderMap::keys) {
            headers.append(TRAILER, HeaderValue::from_name(name.clone()));
        }
    }
    if headers.contains_key(TRAILER) {
        set_length(headers, None);
    } else if read.is_some() {
        set_length(headers, body.length());
    }
}

/// Reads `body` whole and runs all rules off-runtime within `budget`; `true` when a rule
/// changed it. Any rule overflow, no room for a jq run, or timeout discards all partial
/// rewrites and leaves it [`BodyState::Sealed`]: the original wire bytes, `Content-Encoding`,
/// length or chunked framing, and trailers go on, in DATA frames that may be joined. A `Trailer`
/// declaring fields that never came goes, as do hop-by-hop fields, a `Content-Encoding` that
/// `Connection` names among them.
pub(crate) async fn rewrite_body(
    headers: &mut HeaderMap,
    body: &mut ExchangeBody,
    input: RewriteInput,
    tasks: &concord_common::Tasks,
    budget: std::time::Duration,
) -> io::Result<bool> {
    body.read_whole(input.coding, input.limit).await?;
    let (content, trailers, length, lease) = match body.take_state() {
        BodyState::Whole {
            content,
            trailers,
            length,
            lease,
        } => (content, trailers, length, lease),
        state => {
            body.state = state;
            return Ok(false);
        }
    };
    let wire = content.wire().clone();
    let trailers = trailers.filter(|t| !t.is_empty());
    let length = trailers.is_none().then_some(length).flatten();
    let was_encoded = matches!(content, Content::Encoded { .. });
    let max_bytes = usize::try_from(input.limit).unwrap_or(0);
    // A run that outlives its budget keeps its share of the quota until it returns; `lease`
    // goes on covering the wire bytes that are sent in its place.
    let done = run_work_off_runtime(
        content,
        input.rules,
        max_bytes,
        lease.clone(),
        budget,
        input.jq,
        tasks,
    )
    .await;
    match done {
        Some((RewriteOutcome::Rewritten(data), grown)) => {
            if was_encoded {
                headers.remove(CONTENT_ENCODING);
            }
            *body.lease_mut() = grown;
            body.replace(data, trailers);
            return Ok(true);
        }
        Some((RewriteOutcome::Unchanged(content), grown)) => {
            body.state = BodyState::Whole {
                content,
                trailers,
                length,
                lease: grown,
            };
        }
        Some((RewriteOutcome::Overflow, _)) | None => {
            let replay = ResumedBody::from_buffered(wire, lease, trailers, length);
            body.state = BodyState::Sealed(replay);
        }
    }
    Ok(false)
}

/// Runs [`apply_rules`] off-runtime, where it owns `content` and `lease` until it returns.
/// Any chain containing a `jq` rule is admitted by `jq`, with room for the parse tree of
/// `content`, and runs on a dedicated `"mitm-jq"` thread with an explicit
/// [`crate::jq::JQ_THREAD_STACK_BYTES`] stack. Timing out abandons waiting only; both `BodyLease`
/// permits and the `jq` permit remain held inside the thread until it exits.
pub(crate) async fn run_work_off_runtime(
    content: Content,
    rules: Vec<Arc<BodyRewrite>>,
    max_bytes: usize,
    lease: BodyLease,
    budget: std::time::Duration,
    jq: JqGate,
    tasks: &concord_common::Tasks,
) -> Option<(RewriteOutcome, BodyLease)> {
    let jq_tree = if rules.iter().any(|rule| rule.uses_jq()) {
        Some(crate::jq::tree_estimate(content.bytes()).await)
    } else {
        None
    };
    let work = move || apply_rules(content, &rules, max_bytes, lease);
    let result = if let Some(tree) = jq_tree {
        let wait = budget.min(BODY_WAIT);
        let Some(jq_permit) = jq.enter(tree, wait).await else {
            tracing::warn!(
                "[MITM] no room for a jq evaluation within {wait:?}, the body passes on as it came"
            );
            return None;
        };
        let (tx, rx) = tokio::sync::oneshot::channel();
        let spawned = std::thread::Builder::new()
            .name("mitm-jq".to_string())
            .stack_size(crate::jq::JQ_THREAD_STACK_BYTES)
            .spawn(move || {
                let _jq_permit = jq_permit;
                let _ = tx.send(std::panic::catch_unwind(std::panic::AssertUnwindSafe(work)));
            });
        if let Err(err) = spawned {
            tracing::warn!("[MITM] failed to start jq evaluation thread: {err}");
            return None;
        }
        tokio::time::timeout(budget, rx).await.map(|r| match r {
            Ok(Ok(done)) => Ok(done),
            Ok(Err(_)) => Err("a jq body rewrite panicked".to_string()),
            Err(_) => Err("a jq body rewrite ended unexpectedly".to_string()),
        })
    } else {
        let task = tasks.spawn_blocking(work);
        tokio::time::timeout(budget, task)
            .await
            .map(|r| r.map_err(|err| format!("a body rewrite failed: {err}")))
    };
    match result {
        Ok(Ok(done)) => Some(done),
        Ok(Err(msg)) => {
            tracing::warn!("[MITM] {msg}");
            None
        }
        Err(_) => {
            tracing::warn!(
                "[MITM] a body rewrite ran past {budget:?}, the body passes on as it came"
            );
            None
        }
    }
}
