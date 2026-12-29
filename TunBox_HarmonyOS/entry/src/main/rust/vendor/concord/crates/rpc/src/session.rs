use std::collections::HashMap;
use std::future::Future;
use std::panic::AssertUnwindSafe;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use concord_api::ControlService;
use concord_common::sync::lock;
use concord_proto::types::{HelloParams, HelloResult, Limits};
use concord_proto::{
    ApiError, Cap, DEFAULT_BATCH_MS, DEFAULT_CREDIT, Kind, MAX_BATCH_BYTES, METHODS,
    PROTOCOL_VERSION,
};
use futures_util::FutureExt;
use serde_json::Value;
use serde_json::value::RawValue;
use tokio::sync::mpsc::error::TrySendError;
use tokio::sync::{Semaphore, mpsc};
use tokio_util::sync::CancellationToken;

use crate::dispatch::{Call, Reply, StreamReply, decode, invoke};
use crate::envelope::{Envelope, error_response, id_key, reply_within, result_room};
use crate::pump::Pump;
use crate::server::ServerConfig;

type SerialJob = Pin<Box<dyn Future<Output = ()> + Send>>;

const MAX_INFLIGHT: usize = 200;

/// A session's admitted requests, each from admission until its final reply is in the
/// outbox or its stream ends, and the parameter bytes they still hold.
#[derive(Default)]
struct Admitted {
    requests: HashMap<String, CancellationToken>,
    input: u64,
}

/// Holds its request's admission; dropping it frees the slot.
pub struct Request {
    pub id: String,
    pub token: CancellationToken,
    admitted: Arc<Mutex<Admitted>>,
}

impl Drop for Request {
    fn drop(&mut self) {
        lock(&self.admitted).requests.remove(&self.id);
    }
}

/// The parameter bytes a request is charged until its call has consumed them.
struct Input {
    bytes: u64,
    admitted: Arc<Mutex<Admitted>>,
}

impl Drop for Input {
    fn drop(&mut self) {
        lock(&self.admitted).input -= self.bytes;
    }
}

enum Refusal {
    Full,
    Duplicate,
}

#[derive(Clone, Copy)]
struct Hello {
    debug: bool,
}

pub struct Session<S: ControlService> {
    service: Arc<S>,
    limits: ServerConfig,
    outbox: mpsc::Sender<Vec<u8>>,
    admitted: Arc<Mutex<Admitted>>,
    subs: Mutex<HashMap<u64, Arc<Semaphore>>>,
    next_sub: AtomicU64,
    hello: Mutex<Option<Hello>>,
    serial: mpsc::UnboundedSender<SerialJob>,
    pub root: CancellationToken,
}

fn panic_error(panic: Box<dyn std::any::Any + Send>) -> ApiError {
    let reason = panic
        .downcast_ref::<&str>()
        .map(|text| (*text).to_string())
        .or_else(|| panic.downcast_ref::<String>().cloned())
        .unwrap_or_else(|| "unknown".to_string());
    ApiError::internal(format!("internal panic: {reason}"))
}

impl<S: ControlService> Session<S> {
    pub fn new(
        service: Arc<S>,
        limits: ServerConfig,
        outbox: mpsc::Sender<Vec<u8>>,
        serial: mpsc::UnboundedSender<SerialJob>,
    ) -> Arc<Self> {
        Arc::new(Session {
            service,
            limits,
            outbox,
            admitted: Arc::default(),
            subs: Mutex::new(HashMap::new()),
            next_sub: AtomicU64::new(0),
            hello: Mutex::new(None),
            serial,
            root: CancellationToken::new(),
        })
    }

    pub fn close(&self) {
        self.root.cancel();
    }

    /// Sends the answer to request `id`. One above the reply limit goes out as
    /// `payload_too_large` instead, with a null id when `id` leaves that no room, and `false`
    /// says so.
    async fn send(&self, id: &str, outcome: Result<&[u8], &ApiError>) -> bool {
        let reply = reply_within(id, outcome, self.limits.max_reply);
        let fits = reply.is_some();
        let reply = reply.unwrap_or_else(|| {
            let error = ApiError::payload_too_large(self.limits.max_reply);
            reply_within(id, Err(&error), self.limits.max_reply)
                .unwrap_or_else(|| error_response(None, &error))
        });
        let _ = self.outbox.send(reply).await;
        fits
    }

    /// Answers from the read loop without waiting: when the outbox is full the answer is
    /// dropped, so that the loop keeps reading `$/cancel` and `$/credit`.
    pub fn refuse(&self, reply: Vec<u8>) {
        if let Err(TrySendError::Full(_)) = self.outbox.try_send(reply) {
            tracing::debug!("the outbox is full; dropped a refusal");
        }
    }

    pub fn oversized(&self, len: u64) -> Vec<u8> {
        let mut error = ApiError::payload_too_large(self.limits.max_message);
        error.message = format!(
            "a message of {len} bytes is larger than {}",
            self.limits.max_message
        );
        error_response(None, &error)
    }

    fn hello_state(&self) -> Option<Hello> {
        *lock(&self.hello)
    }

    /// Reads one message. A request is run, queued or started according to its
    /// `Exec`; the notifications `$/cancel` and `$/credit` act at once. Returns the
    /// answer to a message refused before it was admitted, for `refuse`.
    pub fn handle(
        self: &Arc<Self>,
        bytes: &[u8],
        tasks: &mut tokio::task::JoinSet<()>,
    ) -> Option<Vec<u8>> {
        while tasks.try_join_next().is_some() {}
        let envelope: Envelope = match serde_json::from_slice(bytes) {
            Ok(envelope) => envelope,
            Err(err) => {
                let error = ApiError::new(
                    concord_proto::ErrorData::InvalidParams { path: None },
                    format!("parse error: {err}"),
                );
                return Some(raw_error(concord_proto::PARSE_ERROR, None, &error));
            }
        };
        let Some(name) = envelope.method.as_deref() else {
            let id = envelope.id;
            let error = ApiError::new(
                concord_proto::ErrorData::InvalidParams { path: None },
                "a request needs a method",
            );
            let answer = |id| raw_error(concord_proto::INVALID_REQUEST, id, &error);
            return Some(match id {
                Some(id) => self.unadmitted(&id, || answer(Some(&id))),
                None => answer(None),
            });
        };
        match name {
            "$/cancel" => {
                self.cancel(envelope.params.as_deref());
                return None;
            }
            "$/credit" => {
                self.credit(envelope.params.as_deref());
                return None;
            }
            _ => {}
        }
        let Some(id) = envelope.id else {
            tracing::debug!("ignored the notification {name}");
            return None;
        };
        let spec = match self.gate(name) {
            Ok(Some(spec)) => spec,
            Ok(None) => {
                let error = ApiError::unsupported_method(name);
                return Some(self.unadmitted(&id, || error_response(Some(&id), &error)));
            }
            Err(error) => {
                return Some(self.unadmitted(&id, || error_response(Some(&id), &error)));
            }
        };
        let held = envelope
            .params
            .as_ref()
            .map_or(0, |params| params.get().len() as u64);
        let (request, input) = match self.claim(id, held) {
            Ok(admitted) => admitted,
            Err((id, Refusal::Full)) => {
                let error = ApiError::unavailable("session", "too many requests in flight");
                return Some(error_response(Some(&id), &error));
            }
            Err((id, Refusal::Duplicate)) => return Some(still_in_flight(&id)),
        };
        let session = self.clone();

        if spec.kind == Kind::Rpc {
            let outcome = self.hello(envelope.params.as_deref());
            drop(input);
            tasks.spawn(async move { session.settle(request, outcome).await });
            return None;
        }
        // A sized method splits its answer into batches, which stay as small as a request.
        let batch = self.limits.max_message.min(self.limits.max_reply);
        let room = result_room(&request.id, batch);
        let Some(call) = invoke(self.service.clone(), name, envelope.params, room) else {
            drop(input);
            let error = ApiError::unsupported_method(name);
            tasks.spawn(async move { session.settle(request, Err(error)).await });
            return None;
        };
        match spec.exec {
            concord_proto::Exec::Inline => {
                let mut call = call;
                let ready = (&mut call).now_or_never();
                match ready {
                    Some(outcome) => {
                        drop((call, input));
                        tasks.spawn(async move { session.settle(request, outcome).await });
                    }
                    None => {
                        tasks.spawn(session.run(request, call, input));
                    }
                }
            }
            concord_proto::Exec::Serial => {
                let _ = self
                    .serial
                    .send(Box::pin(session.run(request, call, input)));
            }
            concord_proto::Exec::Concurrent => {
                tasks.spawn(session.run(request, call, input));
            }
        }
        None
    }

    /// The answer to a message refused without a claim. It goes under the message's id only
    /// while no admitted request holds that id, or the host would take it for that request's.
    fn unadmitted(&self, id: &str, answer: impl FnOnce() -> Vec<u8>) -> Vec<u8> {
        if lock(&self.admitted).requests.contains_key(id) {
            still_in_flight(id)
        } else {
            answer()
        }
    }

    /// Takes a slot and the parameter bytes for a request whose id is not in flight.
    fn claim(&self, id: String, bytes: u64) -> Result<(Request, Input), (String, Refusal)> {
        let token = self.root.child_token();
        {
            let mut admitted = lock(&self.admitted);
            if admitted.requests.contains_key(&id) {
                return Err((id, Refusal::Duplicate));
            }
            let charged = admitted
                .input
                .checked_add(bytes)
                .filter(|&total| total <= self.limits.max_message);
            let Some(charged) = charged else {
                return Err((id, Refusal::Full));
            };
            if admitted.requests.len() >= MAX_INFLIGHT {
                return Err((id, Refusal::Full));
            }
            admitted.requests.insert(id.clone(), token.clone());
            admitted.input = charged;
        }
        let input = Input {
            bytes,
            admitted: self.admitted.clone(),
        };
        let request = Request {
            id,
            token,
            admitted: self.admitted.clone(),
        };
        Ok((request, input))
    }

    async fn run(self: Arc<Self>, request: Request, call: Call, input: Input) {
        let outcome = self.execute(&request, call).await;
        drop(input);
        self.settle(request, outcome).await;
    }

    /// The method's spec when this session may call it, `None` for a name no method has.
    fn gate(&self, name: &str) -> Result<Option<&'static concord_proto::MethodSpec>, ApiError> {
        let spec = METHODS.iter().find(|spec| spec.name == name);
        if spec.is_some_and(|spec| spec.kind == Kind::Rpc) {
            return Ok(spec);
        }
        let Some(hello) = self.hello_state() else {
            return Err(ApiError::conflict(
                "hello_required",
                "core.hello must be the first call on a connection",
            ));
        };
        let Some(spec) = spec else {
            return Ok(None);
        };
        match spec.capability {
            Cap::Mitm if !self.service.info().features.mitm => Err(
                ApiError::unsupported_capability("mitm", "this core has no MITM"),
            ),
            Cap::Debug if !(hello.debug && self.service.info().debug) => {
                Err(ApiError::unsupported_method(name))
            }
            Cap::None | Cap::Mitm | Cap::Debug => Ok(Some(spec)),
        }
    }

    fn hello(&self, raw: Option<&RawValue>) -> Result<Reply, ApiError> {
        let params: HelloParams = decode(raw)?;
        if params.protocol.min > PROTOCOL_VERSION || params.protocol.max < PROTOCOL_VERSION {
            return Err(ApiError::unsupported_capability(
                "protocol",
                format!(
                    "this core speaks protocol {PROTOCOL_VERSION}, the client {}..{}",
                    params.protocol.min, params.protocol.max
                ),
            ));
        }
        let info = self.service.info();
        let debug = params.capabilities.iter().any(|name| name == "debug") && info.debug;
        *lock(&self.hello) = Some(Hello { debug });
        let methods = METHODS
            .iter()
            .filter(|spec| match spec.capability {
                Cap::None => true,
                Cap::Mitm => info.features.mitm,
                Cap::Debug => debug,
            })
            .map(|spec| spec.name.to_string())
            .collect();
        let result = HelloResult {
            protocol: PROTOCOL_VERSION,
            server: info.server,
            platform: info.platform,
            limits: Limits {
                max_message: self.limits.max_message,
                max_batch_bytes: MAX_BATCH_BYTES,
            },
            methods,
            features: info.features,
            engine: info.engine,
        };
        let body = serde_json::to_vec(&result)
            .map_err(|err| ApiError::internal(format!("encode result: {err}")))?;
        Ok(Reply::Unary(body))
    }

    fn cancel(&self, raw: Option<&RawValue>) {
        let id = raw.and_then(|raw| {
            let named: HashMap<String, &RawValue> = serde_json::from_str(raw.get()).ok()?;
            Some(id_key(named.get("id")?.get()))
        });
        if let Some(id) = id
            && let Some(token) = lock(&self.admitted).requests.get(&id)
        {
            token.cancel();
        }
    }

    fn credit(&self, raw: Option<&RawValue>) {
        let params = raw.and_then(|raw| serde_json::from_str::<Value>(raw.get()).ok());
        let field = |key: &str| params.as_ref()?.get(key)?.as_u64();
        let (Some(sub), Some(count)) = (field("sub"), field("n")) else {
            return;
        };
        let subs = lock(&self.subs);
        if let Some(credit) = subs.get(&sub) {
            let room = Semaphore::MAX_PERMITS.saturating_sub(credit.available_permits());
            credit.add_permits(
                usize::try_from(count)
                    .unwrap_or(Semaphore::MAX_PERMITS)
                    .min(room),
            );
        }
    }

    /// Runs the call unless it was cancelled while queued.
    async fn execute(&self, request: &Request, call: Call) -> Result<Reply, ApiError> {
        if request.token.is_cancelled() {
            return Err(ApiError::cancelled());
        }
        tokio::select! {
            biased;
            () = request.token.cancelled() => Err(ApiError::cancelled()),
            outcome = AssertUnwindSafe(call).catch_unwind() => {
                outcome.unwrap_or_else(|panic| Err(panic_error(panic)))
            }
        }
    }

    pub async fn settle(self: Arc<Self>, request: Request, outcome: Result<Reply, ApiError>) {
        match outcome {
            Err(error) => {
                self.send(&request.id, Err(&error)).await;
            }
            Ok(Reply::Unary(body)) => {
                self.send(&request.id, Ok(&body)).await;
            }
            Ok(Reply::Stream(reply)) => self.stream(request, reply).await,
        }
    }

    async fn stream(self: Arc<Self>, request: Request, reply: StreamReply) {
        let StreamReply {
            options,
            snapshot,
            events,
        } = reply;
        let sub = self.next_sub.fetch_add(1, Ordering::SeqCst) + 1;
        let credit = Arc::new(Semaphore::new(
            usize::try_from(options.credit.unwrap_or(DEFAULT_CREDIT))
                .unwrap_or(Semaphore::MAX_PERMITS)
                .min(Semaphore::MAX_PERMITS),
        ));
        lock(&self.subs).insert(sub, credit.clone());
        // FlClash matches `proxy.watch`'s bytes up to the snapshot (lib/core/api/core_watch.dart).
        let mut body = format!("{{\"sub\":{sub}").into_bytes();
        if let Some(snapshot) = snapshot {
            body.extend_from_slice(b",\"snapshot\":");
            body.extend_from_slice(&snapshot);
        }
        body.push(b'}');
        if !self.send(&request.id, Ok(&body)).await {
            self.finish_stream(sub);
            return;
        }
        let pump = Pump {
            sub,
            events,
            credit,
            batch_window: Duration::from_millis(u64::from(
                options.max_batch_ms.unwrap_or(DEFAULT_BATCH_MS),
            )),
            batch_bytes: options
                .max_batch_bytes
                .map_or(MAX_BATCH_BYTES, |bytes| bytes.clamp(1, MAX_BATCH_BYTES))
                as usize,
            max_reply: usize::try_from(self.limits.max_reply).unwrap_or(usize::MAX),
            token: request.token.clone(),
            outbox: self.outbox.clone(),
        };
        pump.run().await;
        self.finish_stream(sub);
    }

    fn finish_stream(&self, sub: u64) {
        lock(&self.subs).remove(&sub);
    }
}

fn raw_error(code: i32, id: Option<&str>, error: &ApiError) -> Vec<u8> {
    let mut object = error.to_object();
    object.code = code;
    let mut out = Vec::with_capacity(160);
    out.extend_from_slice(br#"{"jsonrpc":"2.0","id":"#);
    out.extend_from_slice(id.unwrap_or("null").as_bytes());
    out.extend_from_slice(br#","error":"#);
    out.extend_from_slice(&serde_json::to_vec(&object).unwrap_or_default());
    out.push(b'}');
    out
}

fn still_in_flight(id: &str) -> Vec<u8> {
    let error = ApiError::new(
        concord_proto::ErrorData::InvalidParams { path: None },
        format!("request id {id} is still in flight"),
    );
    raw_error(concord_proto::INVALID_REQUEST, None, &error)
}

#[cfg(test)]
mod tests {
    use concord_api::ServiceInfo;
    use concord_proto::types::{EngineState, EngineStatus, Features, PlatformInfo, ServerInfo};
    use tokio::task::JoinSet;

    use super::*;

    struct Bare;

    impl ControlService for Bare {
        fn info(&self) -> ServiceInfo {
            ServiceInfo {
                server: ServerInfo {
                    implementation: "bare".into(),
                    version: "0".into(),
                    build: "test".into(),
                },
                platform: PlatformInfo {
                    os: "test".into(),
                    privileged: false,
                    capabilities: vec![],
                },
                features: Features {
                    mitm: false,
                    ech: false,
                    system_stack: false,
                },
                engine: EngineStatus {
                    state: EngineState::Created,
                    kind: None,
                    faults: Vec::new(),
                },
                debug: false,
            }
        }
    }

    #[tokio::test]
    async fn a_request_before_hello_under_an_id_in_flight_is_not_answered_for_that_id() {
        let (outbox, mut sink) = mpsc::channel(8);
        let (serial, _jobs) = mpsc::unbounded_channel();
        let session = Session::new(Arc::new(Bare), ServerConfig::default(), outbox, serial);
        let mut tasks = JoinSet::new();
        let refused = r#"{"jsonrpc":"2.0","id":5,"method":"core.hello","params":{"protocol":{"min":0,"max":0},"client":{"name":"t","version":"0"}}}"#;
        assert!(session.handle(refused.as_bytes(), &mut tasks).is_none());

        // The hello's answer is queued by a task that has not run yet.
        let early = r#"{"jsonrpc":"2.0","id":5,"method":"core.stats"}"#;
        let reply = session.handle(early.as_bytes(), &mut tasks).unwrap();
        let reply: serde_json::Value = serde_json::from_slice(&reply).unwrap();
        assert_eq!(reply["id"], serde_json::Value::Null, "{reply}");
        assert_eq!(reply["error"]["code"], -32600, "{reply}");

        sink.recv().await.expect("the hello is answered");
        while tasks.join_next().await.is_some() {}
        let reply = session.handle(early.as_bytes(), &mut tasks).unwrap();
        let reply: serde_json::Value = serde_json::from_slice(&reply).unwrap();
        assert_eq!(reply["id"], 5, "{reply}");
        assert_eq!(reply["error"]["data"]["state"], "hello_required", "{reply}");
    }

    #[tokio::test]
    async fn finished_request_tasks_are_reaped_while_the_connection_lives() {
        let (outbox, mut sink) = mpsc::channel(8);
        let (serial, _jobs) = mpsc::unbounded_channel();
        let session = Session::new(Arc::new(Bare), ServerConfig::default(), outbox, serial);
        let mut tasks = JoinSet::new();
        let hello = r#"{"jsonrpc":"2.0","id":0,"method":"core.hello","params":{"protocol":{"min":1,"max":1},"client":{"name":"t","version":"0"}}}"#;
        assert!(session.handle(hello.as_bytes(), &mut tasks).is_none());
        sink.recv().await.expect("the hello is answered");
        for id in 1..200 {
            let message = format!(r#"{{"jsonrpc":"2.0","id":{id},"method":"core.stats"}}"#);
            if let Some(reply) = session.handle(message.as_bytes(), &mut tasks) {
                session.refuse(reply);
            }
            sink.recv().await.expect("the refusal is sent");
            tokio::task::yield_now().await;
        }
        assert!(tasks.len() <= 2, "{} tasks kept", tasks.len());
    }
}
