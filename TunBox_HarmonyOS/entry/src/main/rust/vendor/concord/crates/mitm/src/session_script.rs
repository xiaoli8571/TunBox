use std::sync::Arc;

use bytes::Bytes;
use concord_config::mitm::ScriptBodyMode;
use http::header::{CONTENT_ENCODING, HOST};
use http::{HeaderMap, HeaderValue, Method, StatusCode};

use crate::body::{BodyState, Coding, Content, ExchangeBody, empty, failing, leased};
use crate::body_pool::BodyLease;
use crate::capture::{AnsweredBy, PHASE_REQUEST, PHASE_RESPONSE};
use crate::exchange::{
    Answer, OutRequest, RULE_SCRIPT, ReplyError, Sent, Target, has_response_body, set_length,
};
use crate::headers::{
    from_list, is_grpc, parse_header_list, remove_hop_by_hop, script_header, to_list, with_host,
};
use crate::limits::ScriptPermit;
use crate::rewrite::finalize_outbound_headers;
use crate::script::{Script, ScriptInvocation, ScriptRequest, ScriptResponse, ScriptResult};
use crate::session::{Session, SessionDial};
use crate::target::TargetUrl;

/// A body read whole for a script, and the trailers that followed it.
#[derive(Default)]
struct ScriptBody {
    data: Bytes,
    trailers: Option<HeaderMap>,
    encoded: Option<Encoded>,
}

/// A body that came encoded, kept beside the bytes a script reads of it: it goes on as it came
/// unless the script changes them.
#[derive(Clone)]
struct Encoded {
    wire: Bytes,
    coding: HeaderValue,
    decoded: Bytes,
}

impl Encoded {
    /// `None` once the script has changed the body, which handing it back byte for byte
    /// has not.
    fn unchanged_by(self, returned: &mut Option<Vec<u8>>) -> Option<Self> {
        if returned.as_deref() == Some(&self.decoded[..]) {
            *returned = None;
        }
        returned.is_none().then_some(self)
    }

    /// A head that names a coding of its own, as a script's may, keeps the decoded bytes.
    fn restore(self, headers: &mut HeaderMap, body: &mut ExchangeBody) {
        if headers.contains_key(CONTENT_ENCODING) {
            return;
        }
        headers.insert(CONTENT_ENCODING, self.coding);
        let trailers = body.trailers().flatten().cloned();
        body.replace(self.wire, trailers);
        finalize_outbound_headers(headers, body);
    }
}

fn non_empty(data: &Bytes) -> Option<Bytes> {
    (!data.is_empty()).then(|| data.clone())
}

fn script_answer(answer: ScriptResponse) -> Answer {
    let status = StatusCode::from_u16(answer.status).unwrap_or(StatusCode::OK);
    Answer {
        status,
        headers: script_header(from_list(&answer.header)),
        body: answer.body.unwrap_or_default(),
    }
}

impl Session {
    /// Leaves what it was to change as it was when the script fails, runs out
    /// of time, finds no slot within its timeout or is paused for memory.
    async fn run_script(
        &self,
        script: &Script,
        address: &str,
        invocation: ScriptInvocation,
    ) -> Option<(ScriptResult, Arc<ScriptPermit>)> {
        match self.core.invoke(script, invocation).await {
            Ok(ran) => Some(ran),
            Err(err) => {
                tracing::warn!("[MITM] script {} on {address}: {err}", script.name);
                None
            }
        }
    }

    /// Whether `lease` can cover the `sent` bytes of a returned body; if not, the run fails.
    fn has_room(
        script: &Script,
        address: &str,
        lease: &mut BodyLease,
        sent: Option<usize>,
    ) -> bool {
        let fits = sent.is_none_or(|bytes| lease.ensure(bytes));
        if !fits {
            tracing::warn!(
                "[MITM] script {} on {address}: no room for the body it returned",
                script.name
            );
        }
        fits
    }

    fn base_invocation(self: &Arc<Self>, target: &Target) -> ScriptInvocation {
        let mut invocation = ScriptInvocation::base(Arc::new(SessionDial {
            session: self.clone(),
        }));
        invocation.connection = target
            .cap
            .connection()
            .or_else(|| self.opened_for(&target.url.host, target.url.port));
        invocation.exchange = target.cap.exchange();
        invocation
    }

    pub(crate) async fn run_request_script(
        self: &Arc<Self>,
        out: &mut OutRequest,
        target: &mut Target,
        script: &Arc<Script>,
    ) {
        if target.http1 || self.core.check_script_pressure(script.kind).is_err() {
            return;
        }
        let address = out.url.raw.clone();
        let wants_body = script.requires_body && !out.streamed;
        let read = if wants_body {
            self.buffer_for_script(script, &address, &mut out.headers, &mut out.body)
                .await
        } else {
            None
        };
        finalize_outbound_headers(&mut out.headers, &out.body);
        let mut request = ScriptRequest {
            id: target.request_id(),
            url: out.url.raw.clone(),
            method: out.method.to_string(),
            header: with_host(&out.headers, &out.host_header()),
            body: None,
        };
        let mut buffered = None;
        let mut encoded = None;
        if wants_body {
            let Some(read) = read else { return };
            request.body = non_empty(&read.data);
            buffered = Some(read.trailers);
            encoded = read.encoded;
        }
        let mut invocation = self.base_invocation(target);
        invocation.request = Some(request);
        let Some((mut result, _slot)) = self.run_script(script, &address, invocation).await else {
            if let Some(encoded) = encoded {
                encoded.restore(&mut out.headers, &mut out.body);
            }
            return;
        };
        target.cap.note(
            "script",
            PHASE_REQUEST,
            &script.name,
            script.module.as_deref(),
        );
        if result.abort {
            target.abort = true;
            self.answered(target, AnsweredBy::Script, RULE_SCRIPT, &script.name);
            tracing::info!("[MITM] script {} aborted {address}", script.name);
            return;
        }
        if let Some(response) = result.response {
            let mut answer = script_answer(response);
            let carries = has_response_body(&target.method, answer.status);
            let sent = Some(answer.body.len()).filter(|len| carries && *len > 0);
            let mut lease = BodyLease::empty(self.core.shared.bodies.clone());
            if !Self::has_room(script, &address, &mut lease, sent) {
                if let Some(encoded) = encoded {
                    encoded.restore(&mut out.headers, &mut out.body);
                }
                return;
            }
            answer.body = leased(answer.body, lease);
            target.answer = Some(answer);
            self.answered(target, AnsweredBy::Script, RULE_SCRIPT, &script.name);
            tracing::info!("[MITM] script {} answered {address}", script.name);
            return;
        }
        let unchanged = encoded
            .clone()
            .and_then(|it| it.unchanged_by(&mut result.body));
        let applied = apply_request_script_result(out, target, script, &address, buffered, result);
        if let Some(encoded) = unchanged.or(encoded.filter(|_| !applied)) {
            encoded.restore(&mut out.headers, &mut out.body);
        }
    }

    pub(crate) async fn run_response_script(
        self: &Arc<Self>,
        head: &mut http::response::Parts,
        body: &mut ExchangeBody,
        sent: &Sent,
        target: &mut Target,
        script: &Arc<Script>,
    ) -> Result<(), ReplyError> {
        if self.core.check_script_pressure(script.kind).is_err() {
            return Ok(());
        }
        let address = &sent.url.raw;
        let data_seen = if script.requires_body {
            let read = self.buffer_for_script(script, address, &mut head.headers, body);
            let Some(read) = read.await else {
                return Ok(());
            };
            Some(read)
        } else {
            None
        };
        finalize_outbound_headers(&mut head.headers, body);
        let request = ScriptRequest {
            id: target.request_id(),
            url: sent.url.raw.clone(),
            method: sent.method.to_string(),
            header: with_host(&sent.headers, &sent.host),
            body: None,
        };
        let response = ScriptResponse {
            status: head.status.as_u16(),
            header: to_list(&head.headers),
            body: data_seen.as_ref().and_then(|read| non_empty(&read.data)),
            trailers: data_seen
                .as_ref()
                .and_then(|read| read.trailers.as_ref().map(to_list)),
        };
        let mut invocation = self.base_invocation(target);
        invocation.request = Some(request);
        invocation.response = Some(response);
        let Some((result, _slot)) = self.run_script(script, address, invocation).await else {
            if let Some(encoded) = data_seen.and_then(|read| read.encoded) {
                encoded.restore(&mut head.headers, body);
            }
            return Ok(());
        };
        target.cap.note(
            "script",
            PHASE_RESPONSE,
            &script.name,
            script.module.as_deref(),
        );
        apply_response_script_result(
            head,
            body,
            &target.method,
            address,
            script,
            data_seen,
            result,
        )
    }

    /// Reads the body for a script that requires it, or leaves it to go on and the script
    /// unrun when the body is too large, cannot be decoded or is not text for a script that
    /// takes text.
    async fn buffer_for_script(
        &self,
        script: &Script,
        address: &str,
        headers: &mut HeaderMap,
        body: &mut ExchangeBody,
    ) -> Option<ScriptBody> {
        match body.state {
            // A failed rewrite's replay goes on as it came, however little it holds.
            BodyState::Sealed(_) => return None,
            _ if body.is_empty() => return Some(ScriptBody::default()),
            _ => {}
        }
        if is_grpc(headers) && script.body_mode == ScriptBodyMode::Text {
            return None;
        }
        let limit = script.body_limit(&self.core.config.limits);
        let cap = u64::try_from(limit).unwrap_or(0);
        let skip = || {
            tracing::info!(
                "[MITM] script {} skips {address}, whose body is too large or in an unknown encoding",
                script.name
            );
        };
        if let BodyState::Open(source) = &mut body.state {
            let length = source.length;
            let Some(coding) = Coding::for_body(headers, length, cap) else {
                skip();
                return None;
            };
            if !self
                .top_up_body_lease(&mut source.lease, address, coding, length, limit)
                .await
            {
                return None;
            }
            if let Err(err) = body.read_whole(coding, limit).await {
                body.set_stream(failing(err), None);
                return None;
            }
        }
        match body.take_state() {
            BodyState::Whole {
                content,
                trailers,
                length,
                lease,
            } if content.bytes().len() as u64 <= cap => {
                if script.body_mode == ScriptBodyMode::Text
                    && simdutf8::basic::from_utf8(content.bytes()).is_err()
                {
                    body.state = BodyState::Whole {
                        content,
                        trailers,
                        length,
                        lease,
                    };
                    return None;
                }
                *body.lease_mut() = lease;
                Some(decode_for_script(content, headers, body, trailers))
            }
            state => {
                body.state = state;
                skip();
                None
            }
        }
    }
}

fn decode_for_script(
    content: Content,
    headers: &mut HeaderMap,
    body: &mut ExchangeBody,
    trailers: Option<HeaderMap>,
) -> ScriptBody {
    let came = match &content {
        Content::Encoded { wire, .. } => {
            // Not the fields as they came: `Connection` may name this one, and then it is
            // never sent.
            let mut sent = headers.clone();
            remove_hop_by_hop(&mut sent);
            let coding = sent.get(CONTENT_ENCODING).cloned();
            coding.map(|coding| (wire.clone(), coding))
        }
        Content::Plain(_) => None,
    };
    let data = content.into_plain(headers);
    body.replace(data.clone(), trailers.clone());
    let encoded = came.map(|(wire, coding)| Encoded {
        wire,
        coding,
        decoded: data.clone(),
    });
    ScriptBody {
        data,
        trailers,
        encoded,
    }
}

/// `false` when there is no room for the body it returned, and nothing was applied.
fn apply_request_script_result(
    out: &mut OutRequest,
    target: &mut Target,
    script: &Script,
    address: &str,
    buffered: Option<Option<HeaderMap>>,
    result: crate::script::ScriptResult,
) -> bool {
    let unread = buffered.is_none();
    let sent = buffered.as_ref().and(result.body.as_ref()).map(Vec::len);
    let replacement = result.body.zip(buffered).map(|(data, trailers)| {
        let mut body = ExchangeBody::open(empty(), None, out.body.lease_mut().sibling());
        body.replace(data, trailers);
        body
    });
    let mut head = None;
    if let Some(list) = &result.header {
        let (given, invalid_framing) = parse_header_list(list);
        let mut header = script_head(given.clone(), unread.then_some(&out.headers));
        let script_host = header
            .remove(HOST)
            .and_then(|value| value.to_str().ok().map(str::to_string))
            .filter(|host| !host.is_empty());
        let length = frame_script_head(&mut header, replacement.as_ref().unwrap_or(&out.body));
        if invalid_framing || ambiguous_framing(&given, &out.headers, length) {
            target.abort = true;
            tracing::warn!(
                "[MITM] script {} framed {address} ambiguously; the request is rejected",
                script.name
            );
            return true;
        }
        head = Some((header, script_host));
    }
    if !Session::has_room(script, address, out.body.lease_mut(), sent) {
        return false;
    }
    let mut changed = replacement.is_some() || head.is_some();
    if !result.url.is_empty() {
        match TargetUrl::parse_http(&result.url) {
            Some(rewritten) => {
                out.url = rewritten;
                changed = true;
            }
            None => tracing::warn!(
                "[MITM] script {} gave {:?} for {address}, which is not an http or https URL",
                script.name,
                result.url
            ),
        }
    }
    if let Some(mut body) = replacement {
        out.headers.remove(http::header::CONTENT_ENCODING);
        std::mem::swap(body.lease_mut(), out.body.lease_mut());
        out.body = body;
    }
    if let Some((header, script_host)) = head {
        out.host = script_host.or(out.host.take());
        out.headers = header;
    }
    if changed {
        tracing::info!(
            "[MITM] script {} rewrote the request of {address}",
            script.name
        );
    }
    true
}

/// Whether the framing `given` fails to frame a body of `length` in one way. Handed back
/// whole as the script saw it, it is not framing the script gave.
fn ambiguous_framing(given: &HeaderMap, seen: &HeaderMap, length: Option<u64>) -> bool {
    use http::header::{CONTENT_LENGTH, TRANSFER_ENCODING};
    let mut matches_length = true;
    for value in given.get_all(CONTENT_LENGTH) {
        let Some(stated) = value
            .to_str()
            .ok()
            .filter(|value| value.bytes().all(|byte| byte.is_ascii_digit()))
            .and_then(|value| value.parse().ok())
        else {
            return true;
        };
        matches_length &= Some(stated) == length;
    }
    let mut framing = [CONTENT_LENGTH, TRANSFER_ENCODING].into_iter();
    if framing.all(|name| given.get_all(&name).iter().eq(seen.get_all(&name))) {
        return false;
    }
    let mut codings = given.get_all(TRANSFER_ENCODING).iter();
    match (codings.next(), codings.next()) {
        (None, _) => !matches_length,
        (Some(only), None) => {
            length.is_some()
                || given.contains_key(CONTENT_LENGTH)
                || !only.as_bytes().eq_ignore_ascii_case(b"chunked")
        }
        _ => true,
    }
}

/// The head that takes the place of one with a script's: `unread` is the replaced one over a
/// body the script did not read, which still says how that body is encoded and how long it is,
/// as far as it may be passed on.
fn script_head(mut given: HeaderMap, unread: Option<&HeaderMap>) -> HeaderMap {
    use http::header::{CONTENT_ENCODING, CONTENT_LENGTH, TRAILER};
    let mut kept = unread.cloned().unwrap_or_default();
    remove_hop_by_hop(&mut kept);
    given.remove(CONTENT_LENGTH);
    for name in [CONTENT_ENCODING, CONTENT_LENGTH, TRAILER] {
        if !given.contains_key(&name) {
            for value in kept.get_all(&name) {
                given.append(&name, value.clone());
            }
        }
    }
    remove_hop_by_hop(&mut given);
    given
}

/// Frames a script's head for `body` and returns the length it states, `None` when the body
/// goes out without one.
fn frame_script_head(header: &mut HeaderMap, body: &ExchangeBody) -> Option<u64> {
    set_length(header, body.length());
    finalize_outbound_headers(header, body);
    body.length()
        .filter(|_| header.contains_key(http::header::CONTENT_LENGTH))
}

fn apply_response_script_result(
    head: &mut http::response::Parts,
    body: &mut ExchangeBody,
    asked: &Method,
    address: &str,
    script: &Script,
    mut data_seen: Option<ScriptBody>,
    mut result: crate::script::ScriptResult,
) -> Result<(), ReplyError> {
    if result.abort {
        tracing::info!(
            "[MITM] script {} aborted the response of {address}",
            script.name
        );
        return Err(ReplyError::Abort);
    }
    if result.body.is_some() && !script.requires_body {
        tracing::warn!(
            "[MITM] script {} returned a body without requires-body; the response of {address} is aborted",
            script.name
        );
        return Err(ReplyError::Abort);
    }
    let status = StatusCode::from_u16(result.status).ok();
    if status.is_none() && result.status != 0 {
        tracing::warn!(
            "[MITM] script {} gave status {} for {address}",
            script.name,
            result.status
        );
    }
    let carries = has_response_body(asked, status.unwrap_or(head.status));
    let encoded = data_seen.as_mut().and_then(|read| read.encoded.take());
    let sent = result
        .body
        .as_ref()
        .filter(|body| carries && !encoded.as_ref().is_some_and(|it| it.decoded == body[..]));
    if !Session::has_room(script, address, body.lease_mut(), sent.map(Vec::len)) {
        if let Some(encoded) = encoded {
            encoded.restore(&mut head.headers, body);
        }
        return Ok(());
    }
    let encoded = encoded
        .filter(|_| carries)
        .and_then(|it| it.unchanged_by(&mut result.body));
    let mut changed = status.is_some();
    head.status = status.unwrap_or(head.status);
    if carries && result.body.is_some() {
        head.headers.remove(http::header::CONTENT_ENCODING);
    }
    if let Some(list) = &result.header {
        // A body known to be empty was read without taking anything the head describes.
        let unread = (data_seen.is_none() || body.is_spent()).then_some(&head.headers);
        head.headers = script_head(from_list(list), unread);
        changed = true;
    }
    if !carries {
        if result.body.is_some() {
            // How long what this answer only stands for would be is not known.
            head.headers.remove(http::header::CONTENT_LENGTH);
            body.set_stream(empty(), None);
            changed = true;
        }
    } else if let Some(read) = data_seen
        && (result.body.is_some() || result.trailers.is_some())
    {
        let data = result.body.map(Bytes::from).unwrap_or(read.data);
        let trailers = match &result.trailers {
            Some(list) => Some(from_list(list)).filter(|map| !map.is_empty()),
            None => read.trailers,
        };
        body.replace(data, trailers);
        changed = true;
    }
    if let Some(encoded) = encoded {
        encoded.restore(&mut head.headers, body);
    }
    if changed {
        tracing::info!(
            "[MITM] script {} rewrote the response of {address}",
            script.name
        );
    }
    Ok(())
}

#[cfg(test)]
#[path = "session_script_tests.rs"]
mod tests;
