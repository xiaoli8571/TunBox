use std::io;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use bytes::Bytes;
use http::header::{
    ACCEPT_ENCODING, CONNECTION, CONTENT_ENCODING, CONTENT_LENGTH, HOST, TRAILER,
    TRANSFER_ENCODING, UPGRADE,
};
use http::{HeaderMap, HeaderValue, Method, Request, Response, StatusCode, Uri, Version};
use hyper::body::Incoming;
use hyper::upgrade::OnUpgrade;

use crate::body::{Body, Coding, ExchangeBody, Tap, failing, file_body, full};
use crate::body_pool::BodyLease;
use crate::capture::{Cap, PHASE_REQUEST, PHASE_RESPONSE};
use crate::exchange::{
    OutRequest, ReplyError, Sent, Target, Unsent, has_response_body, set_length,
};
use crate::headers::{
    head_text, is_grpc, parse_head, remove_hop_by_hop, response_head, text, version_text, with_host,
};
use crate::heads::Heads;
use crate::limits::{BODY_WAIT, PRESSURE_NO_BODIES, REQUEST_REWRITE_LIMIT};
use crate::pattern::Pattern;
use crate::rewrite::{RewriteInput, finalize_outbound_headers, rewrite_body};
#[cfg(test)]
use crate::rewrite::{RewriteOutcome, apply_rules, run_work_off_runtime};
use crate::rules::{BodyRewrite, HeaderRewrite, LocalBody, RequestScan, ResponsePlan};
use crate::script::DEFAULT_SCRIPT_TIMEOUT;
use crate::session::{PoolKey, Routed, Sender, Session};
use crate::target::TargetUrl;
use http_body_util::{BodyExt, LengthLimitError, Limited};

impl Session {
    /// Applies the rules to a request about to go upstream and prepares the response-phase plan
    /// for the final sent URL.
    pub(crate) async fn rewrite_request(
        self: &Arc<Self>,
        out: &mut OutRequest,
        target: &mut Target,
        scan: &RequestScan,
    ) -> ResponsePlan {
        let plan = self.apply_request_rules(out, target, scan).await;
        let cap = &target.cap;
        if cap.is_some() {
            cap.set_request_length(
                out.body
                    .length()
                    .and_then(|length| i64::try_from(length).ok())
                    .unwrap_or(-1),
            );
            cap.retargeted(&out.url.raw);
        }
        plan
    }

    /// Header Rewrite comes first, as in Surge, so a URL rewrite and Map Local see its result.
    /// Returns `true` when a whole-head rewrite may have changed `out.url`.
    pub(crate) fn rewrite_request_headers(
        &self,
        out: &mut OutRequest,
        target: &Target,
        scan: &RequestScan,
    ) -> bool {
        if scan.headers.is_empty() {
            return false;
        }
        let header_rules = {
            let request = || request_text(out, target.version);
            let heads = Heads::new(Some(&request), None);
            self.core
                .config
                .rules
                .request_header_rewrites_from(scan, &out.url.raw, &heads)
        };
        if header_rules.is_empty() {
            return false;
        }
        let mut url_changed = false;
        let rewritten =
            apply_header_rules(header_rules, &target.cap, PHASE_REQUEST, |rule| match rule
                .whole_head()
            {
                Some((pattern, with)) => {
                    let changed = replace_request_head(out, target.version, pattern, with);
                    url_changed |= changed;
                    changed
                }
                None => rule.apply(&mut out.headers),
            });
        if rewritten {
            tracing::info!("[MITM] rewrite request headers to {}", out.url.host);
        }
        url_changed
    }

    async fn apply_request_rules(
        self: &Arc<Self>,
        out: &mut OutRequest,
        target: &mut Target,
        scan: &RequestScan,
    ) -> ResponsePlan {
        let rules = &self.core.config.rules;
        let max_body = self.core.config.limits.max_body_size;
        let (mock, body_rules, script) =
            if scan.request_mocks.is_empty() && scan.bodies.is_empty() && scan.scripts.is_empty() {
                (None, Vec::new(), None)
            } else {
                let request = || request_text(out, target.version);
                let heads = Heads::new(Some(&request), None);
                (
                    rules.request_mock_from(scan, &out.url.raw, &heads),
                    rules.request_body_rewrites_from(scan, &out.url.raw, &heads),
                    rules.request_script_from(scan, &out.url.raw, &heads),
                )
            };
        if let Some(mock) = mock {
            mock_body(out, &mock.header, &mock.body, &self.core.tasks).await;
            target.cap.note(
                "request-body-mock",
                PHASE_REQUEST,
                "",
                mock.module.as_deref(),
            );
            tracing::info!("[MITM] mock a request body to {}", out.url.host);
        }
        let grpc = is_grpc(&out.headers);
        let streamed = out.streamed;
        let rewrites = !body_rules.is_empty() && !grpc && !streamed;
        if !body_rules.is_empty() && streamed {
            tracing::warn!(
                "[MITM] a request body to {} is streamed and not rewritten",
                out.url.host
            );
        }
        if rewrites {
            if out
                .body
                .length()
                .is_some_and(|length| length > REQUEST_REWRITE_LIMIT as u64)
            {
                tracing::warn!(
                    "[MITM] a request body to {} is past the rewrite limit",
                    out.url.host
                );
                target.abort = true;
                return rules.prepare_response(&out.url.raw);
            }
            let over = target.over_limit.insert(Arc::default()).clone();
            out.body.wrap(|body| {
                let limited = Limited::new(body, REQUEST_REWRITE_LIMIT).map_err(move |err| {
                    if err.is::<LengthLimitError>() {
                        over.store(true, Ordering::Relaxed);
                    }
                    io::Error::other(err)
                });
                limited.boxed_unsync()
            });
        }
        let length = out.body.length();
        if rewrites
            && self.core.shared.pressure.level() < PRESSURE_NO_BODIES
            && let Some(coding) = Coding::of(&out.headers)
            && let Some(lease) = self
                .reserve_body_lease(&out.url.host, coding, length, max_body)
                .await
        {
            *out.body.lease_mut() = lease;
            let notes = body_notes(&target.cap, &body_rules);
            let input = RewriteInput {
                limit: REQUEST_REWRITE_LIMIT as i64,
                rules: body_rules,
                coding,
                jq: self.core.shared.jq.clone(),
            };
            match rewrite_body(
                &mut out.headers,
                &mut out.body,
                input,
                &self.core.tasks,
                DEFAULT_SCRIPT_TIMEOUT,
            )
            .await
            {
                Ok(rewritten) => {
                    if rewritten {
                        note_body(&target.cap, PHASE_REQUEST, notes);
                        tracing::info!("[MITM] rewrite a request body to {}", out.url.host);
                    }
                }
                Err(err) => {
                    out.body.set_stream(failing(err), length);
                    return rules.prepare_response(&out.url.raw);
                }
            }
        }
        if let Some(script) = script {
            self.run_request_script(out, target, script).await;
        }
        let plan = rules.prepare_response(&out.url.raw);
        if !grpc && rules.response_plan_rewrites_body(&plan) {
            out.headers
                .insert(ACCEPT_ENCODING, HeaderValue::from_static("identity"));
        }
        plan
    }

    /// A [`BodyLease`] that covers a body of `length` about to be read whole.
    pub(crate) async fn reserve_body_lease(
        &self,
        host: &str,
        coding: Coding,
        length: Option<u64>,
        limit: i64,
    ) -> Option<BodyLease> {
        let mut lease = BodyLease::empty(self.core.shared.bodies.clone());
        let granted = self.top_up_body_lease(&mut lease, host, coding, length, limit);
        granted.await.then_some(lease)
    }

    /// Tops up `lease` by what reading the body still needs, waiting a turn only for an
    /// empty one; `false` leaves it as it was.
    pub(crate) async fn top_up_body_lease(
        &self,
        lease: &mut BodyLease,
        host: &str,
        coding: Coding,
        length: Option<u64>,
        limit: i64,
    ) -> bool {
        let cap = u64::try_from(limit).unwrap_or(0);
        let want = match length {
            Some(length) if coding == Coding::Identity => length,
            _ => cap,
        };
        let target = usize::try_from(want).unwrap_or(usize::MAX);
        let granted = if lease.accounted() > 0 {
            // Queueing while holding some can leave the head of the queue waiting for us.
            lease.ensure(target)
        } else if target == 0 {
            true
        } else {
            let acquire = self.core.shared.bodies.acquire(target);
            match tokio::time::timeout(BODY_WAIT, acquire).await {
                Ok(Some(permit)) => {
                    lease.add_permit(permit);
                    true
                }
                Ok(None) | Err(_) => false,
            }
        };
        if !granted {
            tracing::info!(
                "[MITM] a body of {host} passes on as it came: the bodies being worked on fill the buffer"
            );
        }
        granted
    }

    pub(crate) async fn rewrite_response(
        self: &Arc<Self>,
        head: &mut http::response::Parts,
        body: &mut ExchangeBody,
        sent: &Sent,
        target: &mut Target,
        plan: &ResponsePlan,
    ) -> Result<(), ReplyError> {
        if plan.headers.is_empty() && plan.bodies.is_empty() && plan.scripts.is_empty() {
            return Ok(());
        }
        let rules = &self.core.config.rules;
        let max_body = self.core.config.limits.max_body_size;
        let host = &sent.url.host;
        let (header_rules, body_rules, script) = {
            let request = || {
                request_head_text(
                    &sent.method,
                    &sent.url,
                    sent.version,
                    &sent.host,
                    &sent.headers,
                )
            };
            let response = || response_head(head.status, version_text(head.version), &head.headers);
            let heads = Heads::new(Some(&request), Some(&response));
            rules.response_rules_from(plan, &heads)
        };
        let rewritten =
            apply_header_rules(header_rules, &target.cap, PHASE_RESPONSE, |rule| match rule
                .whole_head()
            {
                Some((pattern, with)) => replace_response_head(head, pattern, with),
                None => rule.apply(&mut head.headers),
            });
        if rewritten {
            tracing::info!("[MITM] rewrite response headers from {host}");
        }
        if head.status == StatusCode::SWITCHING_PROTOCOLS {
            return Ok(());
        }
        let length = body.length();
        if !body_rules.is_empty()
            && has_response_body(&sent.method, head.status)
            && !is_grpc(&head.headers)
            && self.core.shared.pressure.level() < PRESSURE_NO_BODIES
            && let Some(coding) =
                Coding::for_body(&head.headers, length, u64::try_from(max_body).unwrap_or(0))
            && let Some(lease) = self
                .reserve_body_lease(host, coding, length, max_body)
                .await
        {
            *body.lease_mut() = lease;
            let notes = body_notes(&target.cap, &body_rules);
            let input = RewriteInput {
                limit: max_body,
                rules: body_rules,
                coding,
                jq: self.core.shared.jq.clone(),
            };
            let tasks = &self.core.tasks;
            if rewrite_body(
                &mut head.headers,
                body,
                input,
                tasks,
                DEFAULT_SCRIPT_TIMEOUT,
            )
            .await?
            {
                note_body(&target.cap, PHASE_RESPONSE, notes);
                tracing::info!("[MITM] rewrite a response body from {host}");
            }
        }
        if let Some(script) = script {
            self.run_response_script(head, body, sent, target, script)
                .await?;
        }
        Ok(())
    }

    /// Sends a request upstream by its own route when it needs one.
    pub(crate) async fn round_trip(
        &self,
        out: OutRequest,
        target: &Target,
        keep_head: bool,
    ) -> Result<(Response<Incoming>, Option<OnUpgrade>, Sent), Unsent> {
        let routed = self.route_request(&out, target).await?;
        self.send_upstream(out, target, routed, keep_head)
            .await
            .map_err(|err| Unsent::Failed(err.to_string()))
    }

    /// Sends the request to its server on a connection from the pool, a fresh
    /// one if a reused one turns out to be gone.
    async fn send_upstream(
        &self,
        out: OutRequest,
        target: &Target,
        mut routed: Option<Routed>,
        keep_head: bool,
    ) -> io::Result<(Response<Incoming>, Option<OnUpgrade>, Sent)> {
        let OutRequest {
            method,
            headers,
            host,
            url,
            body,
            ..
        } = out;
        let key = PoolKey {
            https: url.https,
            host: url.host.to_ascii_lowercase(),
            port: url.port,
            route: routed
                .as_ref()
                .and_then(|routed| routed.route.as_ref())
                .map(|route| route.chain.clone()),
        };
        let cap = &target.cap;
        let authority = host.unwrap_or_else(|| url.authority.clone());
        let mut sent_headers = HeaderMap::new();
        let mut sent_version = "";
        let mut request = build_request(method.clone(), headers, body, target.http1)?;
        if cap.is_some() && !hyper::body::Body::is_end_stream(request.body()) {
            let kept = cap.clone();
            let keep = Box::new(move |data: &Bytes| kept.keep_request(data));
            request = request.map(|body| Tap::new(body, Some(keep), None).boxed_unsync());
        }
        let mut attempt = 0;
        loop {
            let (mut conn, reused) = self
                .connection_for(&key, target.http1, cap, routed.as_mut())
                .await?;
            let can_retry = reused && attempt == 0;
            if !can_retry {
                routed = None;
            }
            adapt(
                &mut request,
                conn.is_h2(),
                url.https,
                &authority,
                &url.path_and_query,
            )?;
            // Each attempt records anew: the one that succeeds may speak another protocol.
            if cap.is_some() || keep_head {
                let mut headers = request.headers().clone();
                headers.remove(HOST);
                cap.sent(|| with_host(&headers, &authority));
                if keep_head {
                    sent_headers = headers;
                    sent_version = version_text(request.version());
                }
            }
            let answered = match &mut conn.sender {
                Sender::H1(sender) => sender.try_send_request(request).await,
                Sender::H2(sender) => {
                    sender.ready().await.map_err(io::Error::other)?;
                    sender.try_send_request(request).await
                }
            };
            match answered {
                Ok(mut response) => {
                    let upgrade = (response.status() == StatusCode::SWITCHING_PROTOCOLS)
                        .then(|| hyper::upgrade::on(&mut response));
                    if upgrade.is_none() {
                        self.give_back(key, conn);
                    }
                    let sent = Sent {
                        method,
                        url,
                        headers: sent_headers,
                        host: if keep_head { authority } else { String::new() },
                        version: sent_version,
                    };
                    return Ok((response, upgrade, sent));
                }
                Err(mut err) => match err.take_message() {
                    Some(returned) if can_retry => {
                        request = returned;
                        attempt += 1;
                    }
                    _ => return Err(io::Error::other(err.into_error())),
                },
            }
        }
    }
}

/// Sends `body` in place of the request's own, a request that had none included.
async fn mock_body(
    out: &mut OutRequest,
    header: &HeaderMap,
    body: &LocalBody,
    tasks: &concord_common::Tasks,
) {
    let body = match body {
        LocalBody::Bytes(bytes) => full(bytes.clone()),
        LocalBody::File { home, path, range } => {
            match file_body(home.clone(), path.clone(), *range, tasks).await {
                Ok(opened) => opened,
                Err(err) => {
                    tracing::warn!(
                        "[MITM] request-body-mock {} cannot be read: {err}",
                        path.display()
                    );
                    return;
                }
            }
        }
    };
    for name in header.keys() {
        out.headers.remove(name);
    }
    for (name, value) in header {
        out.headers.append(name.clone(), value.clone());
    }
    out.headers.remove(CONTENT_ENCODING);
    out.headers.remove(TRANSFER_ENCODING);
    out.headers.remove(TRAILER);
    let length = hyper::body::Body::size_hint(&body).exact();
    set_length(&mut out.headers, length);
    out.body.set_stream(body, length);
}

/// The head of a request as Quantumult X's `url-and-header` reads it: the request line, the
/// host, then every header as `Name: value`, each line ending in CRLF, and the blank line.
pub(crate) fn request_text(out: &OutRequest, version: &str) -> String {
    request_head_text(
        &out.method,
        &out.url,
        version,
        &out.host_header(),
        &out.headers,
    )
}

fn request_head_text(
    method: &Method,
    url: &TargetUrl,
    version: &str,
    host: &str,
    headers: &HeaderMap,
) -> String {
    let line = format!("{method} {} {version}", url.path_and_query);
    head_text(&line, host, headers)
}

/// The rewritten request line moves the request to another method and path on the same
/// host, which a `Host` line cannot change: one that names another host is put back.
fn replace_request_head(
    out: &mut OutRequest,
    version: &str,
    pattern: &Pattern,
    with: &str,
) -> bool {
    let Some((line, mut headers)) = rewritten_head(&request_text(out, version), pattern, with)
    else {
        return false;
    };
    let mut words = line.split(' ');
    let method = words
        .next()
        .and_then(|word| Method::from_bytes(word.as_bytes()).ok());
    let url = words
        .next()
        .filter(|path| path.starts_with('/'))
        .and_then(|path| TargetUrl::from_request(out.url.https, &out.url.authority, path));
    let (Some(method), Some(url)) = (method, url) else {
        tracing::debug!("[MITM] the rewritten request line is not one; the head is kept");
        return false;
    };
    if let Some(named) = headers.remove(HOST)
        && named.as_bytes() != out.host_header().as_bytes()
    {
        tracing::debug!("[MITM] a head rewrite named another host; the request keeps its own");
    }
    keep_framing(&out.headers, &mut headers);
    out.method = method;
    out.url = url;
    out.headers = headers;
    true
}

fn replace_response_head(head: &mut http::response::Parts, pattern: &Pattern, with: &str) -> bool {
    let text = response_head(head.status, version_text(head.version), &head.headers);
    let Some((line, mut headers)) = rewritten_head(&text, pattern, with) else {
        return false;
    };
    let Some(status) = line
        .split(' ')
        .nth(1)
        .and_then(|code| StatusCode::from_bytes(code.as_bytes()).ok())
    else {
        tracing::debug!("[MITM] the rewritten status line is not one; the head is kept");
        return false;
    };
    keep_framing(&head.headers, &mut headers);
    head.status = status;
    head.headers = headers;
    true
}

/// `None` when the rule changes nothing or leaves what is not a head.
fn rewritten_head(text: &str, pattern: &Pattern, with: &str) -> Option<(String, HeaderMap)> {
    let replaced = pattern
        .replace(text, with, true)
        .filter(|replaced| replaced != text)?;
    let parsed = parse_head(&replaced);
    if parsed.is_none() {
        tracing::debug!("[MITM] a head rewrite gave {replaced:?}, which is not a head; it is kept");
    }
    parsed
}

/// What frames the message stays the body's, as a header rewrite cannot change it.
fn keep_framing(from: &HeaderMap, to: &mut HeaderMap) {
    for name in [CONTENT_LENGTH, TRANSFER_ENCODING] {
        to.remove(&name);
        for value in from.get_all(&name) {
            to.append(name.clone(), value.clone());
        }
    }
}

/// The request to send; `adapt` fits it, URI and `Host` included, to the connection it
/// goes out on.
fn build_request(
    method: Method,
    mut headers: HeaderMap,
    body: ExchangeBody,
    upgrading: bool,
) -> io::Result<Request<Body>> {
    let upgrade_type = text(&headers, UPGRADE).to_string();
    remove_hop_by_hop(&mut headers);
    finalize_outbound_headers(&mut headers, &body);
    if upgrading && !upgrade_type.is_empty() {
        headers.insert(CONNECTION, HeaderValue::from_static("Upgrade"));
        if let Ok(value) = HeaderValue::from_str(&upgrade_type) {
            headers.insert(UPGRADE, value);
        }
    }
    let mut request = Request::new(body.into_body(&headers));
    *request.method_mut() = method;
    *request.headers_mut() = headers;
    Ok(request)
}

fn adapt(
    request: &mut Request<Body>,
    h2: bool,
    https: bool,
    authority: &str,
    path: &str,
) -> io::Result<()> {
    let exact = hyper::body::Body::size_hint(request.body()).exact();
    let ended = hyper::body::Body::is_end_stream(request.body());
    let states_empty =
        ![Method::GET, Method::HEAD, Method::DELETE, Method::CONNECT].contains(request.method());
    let headers = request.headers_mut();
    let uri = if h2 {
        headers.remove(HOST);
        headers.remove(TRANSFER_ENCODING);
        // hyper's HTTP/2 client states a known length itself, after the request is recorded.
        if let Some(length) = exact.filter(|length| *length != 0 || states_empty) {
            headers.entry(CONTENT_LENGTH).or_insert(length.into());
        }
        Uri::builder()
            .scheme(if https { "https" } else { "http" })
            .authority(authority)
            .path_and_query(path)
            .build()
    } else {
        let host = HeaderValue::from_str(authority).map_err(io::Error::other)?;
        headers.insert(HOST, host);
        let needs_chunked = !ended && !headers.contains_key(CONTENT_LENGTH);
        if needs_chunked && !headers.contains_key(TRANSFER_ENCODING) {
            headers.insert(TRANSFER_ENCODING, HeaderValue::from_static("chunked"));
        }
        path.parse::<Uri>().map_err(Into::into)
    }
    .map_err(io::Error::other)?;
    *request.uri_mut() = uri;
    *request.version_mut() = if h2 {
        Version::HTTP_2
    } else {
        Version::HTTP_11
    };
    Ok(())
}

/// Applies each rule with `apply`, noting the ones that changed the head; true if any did.
fn apply_header_rules(
    rules: Vec<&HeaderRewrite>,
    cap: &Cap,
    phase: &str,
    mut apply: impl FnMut(&HeaderRewrite) -> bool,
) -> bool {
    let mut rewritten = false;
    for rule in rules {
        if apply(rule) {
            rewritten = true;
            if cap.is_some() {
                cap.note(
                    "header-rewrite",
                    phase,
                    &rule.note(),
                    rule.module.as_deref(),
                );
            }
        }
    }
    rewritten
}

/// Read before the rules go to the rewrite, and only while capture is on.
fn body_notes(cap: &Cap, rules: &[Arc<BodyRewrite>]) -> Vec<(String, Option<Arc<str>>)> {
    if !cap.is_some() {
        return Vec::new();
    }
    rules
        .iter()
        .map(|rule| (rule.note(), rule.module.clone()))
        .collect()
}

fn note_body(cap: &Cap, phase: &str, notes: Vec<(String, Option<Arc<str>>)>) {
    for (detail, module) in notes {
        cap.note("body-rewrite", phase, &detail, module.as_deref());
    }
}

#[cfg(test)]
#[path = "forward_tests.rs"]
mod tests;
