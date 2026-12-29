use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::io::Read;
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use concord_common::ScriptNotification;
use concord_config::mitm::ScriptBodyMode;
use concord_config::mitm::text::canonical_header;
use concord_tls::TrustStore;
use rand::Rng;

use crate::body_pool::{BodyLease, BodyPool};
use rquickjs::function::Func;
use rquickjs::{
    CatchResultExt, CaughtError, Context, Ctx, Exception, FromJs, Function, IntoJs, Object,
    Runtime, TypedArray, Value,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use tokio::sync::mpsc::{UnboundedReceiver, UnboundedSender, unbounded_channel};
use url::Url;

use super::fetch::{Client, Fetch};
use super::store::Store;
use crate::script::{
    ConsoleSink, HeaderList, NotifySink, ScriptError, ScriptInvocation, ScriptResponse,
    ScriptResult,
};

pub(super) const POLYFILL: &str = include_str!("polyfill.js");
pub(super) const PRELUDE: &str = include_str!("prelude.js");
pub(super) const QUANTUMULT: &str = include_str!("quantumult.js");
const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_LOG_LINE: usize = 4096;
const MAX_REQUESTS: usize = 20;
const MAX_TIMERS: usize = 64;
const MAX_TIMER_DELAY: Duration = Duration::from_secs(24 * 3600);
const NO_DONE: &str = "the script ended without calling $done";
const CANCELLED: &str = "the script was cancelled";

enum Msg {
    Http { id: u32, reply: CallbackArgs },
    Stop,
}

struct HttpJob {
    id: u32,
    json: String,
    body: Option<Vec<u8>>,
}

/// What `$httpClient` hands its callback: the response's head, or why there is none, and its body.
struct CallbackArgs {
    head: String,
    body: Option<Body>,
}

struct Cancel {
    flag: Arc<AtomicBool>,
    wake: mpsc::Sender<Msg>,
}

impl Drop for Cancel {
    fn drop(&mut self) {
        self.flag.store(true, Ordering::Relaxed);
        let _ = self.wake.send(Msg::Stop);
    }
}

struct Setup {
    program: Arc<Compiled>,
    input: String,
    body: Option<Body>,
    store: Arc<Store>,
    name: String,
    console: Option<ConsoleSink>,
    notify: Option<NotifySink>,
    memory_limit: u64,
    max_body: i64,
    jobs: UnboundedSender<HttpJob>,
    inbox: mpsc::Receiver<Msg>,
    cancel: Arc<AtomicBool>,
}

pub(super) fn describe_exception(exception: &Exception<'_>) -> String {
    let message = exception.message().unwrap_or_default();
    let name = exception
        .as_object()
        .get::<_, Option<String>>("name")
        .ok()
        .flatten();
    let text = match name {
        Some(name) if !name.is_empty() => format!("{name}: {message}"),
        _ => message,
    };
    text.lines().next().unwrap_or_default().to_string()
}

pub(super) fn describe(err: &CaughtError<'_>) -> String {
    match err {
        CaughtError::Exception(exception) => describe_exception(exception),
        CaughtError::Value(value) => format!("{value:?}"),
        CaughtError::Error(err) => err.to_string(),
    }
}

fn os_name() -> &'static str {
    match std::env::consts::OS {
        "macos" => "macOS",
        "windows" => "Windows",
        "linux" => "Linux",
        "android" => "Android",
        "ios" => "iOS",
        _ => "",
    }
}

/// Bytes the engine takes as a `Uint8Array` of its own, within its memory limit.
struct Octets<T>(T);

impl<'js, T: AsRef<[u8]>> IntoJs<'js> for Octets<T> {
    fn into_js(self, ctx: &Ctx<'js>) -> rquickjs::Result<Value<'js>> {
        TypedArray::new_copy(ctx.clone(), self.0).map(TypedArray::into_value)
    }
}

/// A body on its way into the engine, which sees it as bytes or as text, with the quota for
/// the host's copy until the engine has its own.
pub(super) struct Body {
    data: Bytes,
    binary: bool,
    _lease: BodyLease,
}

impl Body {
    /// Repairing text that is not UTF-8 takes a copy, charged to `lease` on top of what it holds.
    fn new(mut data: Bytes, binary: bool, mut lease: BodyLease) -> Result<Body, ScriptError> {
        if !binary && simdutf8::basic::from_utf8(&data).is_err() {
            let pieces = || {
                data.utf8_chunks().flat_map(|chunk| {
                    let bad = !chunk.invalid().is_empty();
                    [chunk.valid(), if bad { "\u{FFFD}" } else { "" }]
                })
            };
            let length = pieces().map(str::len).sum();
            if !lease.ensure(lease.accounted() + length) {
                return Err(ScriptError("the MITM memory budget is full".to_string()));
            }
            let mut text = String::with_capacity(length);
            text.extend(pieces());
            data = text.into();
        }
        Ok(Body {
            data,
            binary,
            _lease: lease,
        })
    }
}

impl<'js> IntoJs<'js> for Body {
    fn into_js(self, ctx: &Ctx<'js>) -> rquickjs::Result<Value<'js>> {
        if self.binary {
            Octets(&self.data).into_js(ctx)
        } else {
            simdutf8::basic::from_utf8(&self.data)
                .or_else(|_| std::str::from_utf8(&self.data))?
                .into_js(ctx)
        }
    }
}

/// Bytes the script hands over, as a string or a `Uint8Array`.
struct Given(Vec<u8>);

impl<'js> FromJs<'js> for Given {
    fn from_js(ctx: &Ctx<'js>, value: Value<'js>) -> rquickjs::Result<Self> {
        if let Some(text) = value.as_string() {
            return Ok(Given(text.to_string()?.into_bytes()));
        }
        let array = TypedArray::<u8>::from_js(ctx, value)?;
        Ok(Given(super::bytecode::copy_bytes(&array)))
    }
}

#[derive(Serialize)]
struct RequestPayload<'a> {
    id: &'a str,
    url: &'a str,
    method: &'a str,
    headers: &'a HeaderList,
    #[serde(skip_serializing_if = "Option::is_none")]
    scheme: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    path: Option<String>,
}

#[derive(Serialize)]
struct ResponsePayload<'a, H = HeaderList> {
    status: u16,
    headers: &'a H,
    #[serde(skip_serializing_if = "Option::is_none")]
    trailers: Option<&'a HeaderList>,
}

#[derive(Serialize)]
struct InputPayload<'a> {
    name: &'a str,
    kind: &'a str,
    binary: bool,
    body_bytes: bool,
    full: bool,
    system: &'static str,
    started: f64,
    session: String,
    cronexp: &'a str,
    trigger: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    event: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    argument: Option<&'a serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    rule: Option<&'a serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    domain: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    request: Option<RequestPayload<'a>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    response: Option<ResponsePayload<'a>>,
}

pub(super) fn build_input(invocation: &ScriptInvocation) -> Result<String, ScriptError> {
    let mut session = [0u8; 4];
    rand::rng().fill_bytes(&mut session);
    let started = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0.0, |elapsed| elapsed.as_secs_f64());
    let request = invocation.request.as_ref().map(|request| {
        let (scheme, path) = match Url::parse(&request.url) {
            Ok(target) => {
                let mut path = target.path().to_string();
                if let Some(query) = target.query() {
                    path.push('?');
                    path.push_str(query);
                }
                (Some(target.scheme().to_string()), Some(path))
            }
            Err(_) => (None, None),
        };
        RequestPayload {
            id: &request.id,
            url: &request.url,
            method: &request.method,
            headers: &request.header,
            scheme,
            path,
        }
    });
    let response = invocation
        .response
        .as_ref()
        .map(|response| ResponsePayload {
            status: response.status,
            headers: &response.header,
            trailers: response.trailers.as_ref(),
        });
    let payload = InputPayload {
        name: &invocation.name,
        kind: &invocation.kind,
        binary: invocation.body_mode == ScriptBodyMode::Binary,
        body_bytes: invocation.body_mode == ScriptBodyMode::Quantumult,
        full: invocation.full_header,
        system: os_name(),
        started,
        session: hex::encode(session),
        cronexp: &invocation.cronexp,
        trigger: &invocation.trigger,
        event: invocation.event.as_ref().map(|e| e.name.as_str()),
        argument: invocation.argument.as_ref(),
        rule: invocation.rule.as_ref(),
        domain: invocation.domain.as_deref(),
        request,
        response,
    };
    serde_json::to_string(&payload).map_err(|err| ScriptError(err.to_string()))
}

/// The one body the prelude shows: the response's to a response script, else the request's.
fn input_body(
    invocation: &ScriptInvocation,
    pool: &Arc<BodyPool>,
) -> Result<Option<Body>, ScriptError> {
    let body = if invocation.kind == "http-response" {
        invocation.response.as_ref().and_then(|it| it.body.as_ref())
    } else {
        invocation.request.as_ref().and_then(|it| it.body.as_ref())
    };
    body.map(|data| {
        let binary = match invocation.body_mode {
            ScriptBodyMode::Text => false,
            ScriptBodyMode::Binary => true,
            ScriptBodyMode::Quantumult => simdutf8::basic::from_utf8(data).is_err(),
        };
        let lease = BodyLease::empty(pool.clone());
        Body::new(data.clone(), binary, lease)
    })
    .transpose()
}

pub(super) struct Compiled {
    pub(super) bytecode: Vec<u8>,
    pub(super) quantumult: bool,
}

pub(super) async fn execute(
    program: Arc<Compiled>,
    store: Arc<Store>,
    trust: Arc<TrustStore>,
    pool: &Arc<BodyPool>,
    mut invocation: ScriptInvocation,
) -> Result<ScriptResult, ScriptError> {
    let permit = invocation.permit.take();
    let (jobs, mut requests): (UnboundedSender<HttpJob>, UnboundedReceiver<HttpJob>) =
        unbounded_channel();
    let (wake, inbox) = mpsc::channel();
    let (finished, mut outcome) = tokio::sync::oneshot::channel();
    let cancel = Arc::new(AtomicBool::new(false));
    let _guard = Cancel {
        flag: cancel.clone(),
        wake: wake.clone(),
    };
    let setup = Setup {
        program,
        input: build_input(&invocation)?,
        body: input_body(&invocation, pool)?,
        store,
        name: invocation.name.clone(),
        console: invocation.console.clone(),
        notify: invocation.notify.clone(),
        memory_limit: invocation.memory_limit,
        max_body: invocation.max_body_size,
        jobs,
        inbox,
        cancel,
    };
    std::thread::Builder::new()
        .name("mitm-script".to_string())
        .spawn(move || {
            let result = run_thread(setup);
            // Release the concurrency permit only after the QuickJS runtime has been dropped.
            drop(permit);
            let _ = finished.send(result);
        })
        .map_err(|err| ScriptError(err.to_string()))?;
    let run = invocation.dial.tasks();
    let ended = run.child_token();
    let fetches = run.with_stop(ended.clone());
    let _ended = ended.drop_guard();
    let client = Arc::new(Client {
        dial: invocation.dial.clone(),
        trust,
        max_body: invocation.max_body_size,
        pool: pool.clone(),
        tasks: fetches.clone(),
    });
    loop {
        tokio::select! {
            result = &mut outcome => {
                return result.unwrap_or_else(|_| Err(ScriptError(CANCELLED.to_string())));
            }
            Some(job) = requests.recv() => {
                let (client, wake) = (client.clone(), wake.clone());
                fetches.spawn(async move {
                    let reply = answer(&client, &job.json, job.body).await;
                    let _ = wake.send(Msg::Http { id: job.id, reply });
                });
            }
        }
    }
}

#[derive(Deserialize)]
struct RequestJson {
    method: String,
    url: String,
    headers: Vec<(String, Vec<String>)>,
    timeout: Option<f64>,
    redirect: bool,
    #[serde(default)]
    binary: bool,
    insecure: bool,
}

/// The request a script's `$httpClient` call sent, as the prelude wrote it.
pub(super) fn fetch_of(json: &str, body: Option<Vec<u8>>) -> serde_json::Result<Fetch> {
    let request: RequestJson = serde_json::from_str(json)?;
    let timeout = request
        .timeout
        .and_then(|ms| Duration::try_from_secs_f64(ms / 1000.0).ok())
        .filter(|timeout| !timeout.is_zero())
        .unwrap_or(DEFAULT_REQUEST_TIMEOUT);
    Ok(Fetch {
        method: request.method,
        url: request.url,
        headers: request.headers,
        body,
        timeout,
        redirect: request.redirect,
        binary: request.binary,
        insecure: request.insecure,
    })
}

async fn answer(client: &Client, json: &str, body: Option<Vec<u8>>) -> CallbackArgs {
    let reply = async {
        let fetch = fetch_of(json, body).map_err(|err| err.to_string())?;
        let binary = fetch.binary;
        let fetched = client.fetch(fetch).await?;
        let head = serde_json::to_string(&ResponsePayload {
            status: fetched.status,
            headers: &fetched.headers,
            trailers: None,
        })
        .map_err(|err| err.to_string())?;
        let body = Body::new(fetched.body, binary, fetched.lease).map_err(|err| err.0)?;
        Ok::<_, String>(CallbackArgs {
            head,
            body: Some(body),
        })
    };
    reply.await.unwrap_or_else(|message| CallbackArgs {
        head: json!({ "error": message }).to_string(),
        body: None,
    })
}

struct State {
    timers: RefCell<HashMap<u32, Instant>>,
    http: Cell<usize>,
    done: RefCell<Option<(String, Option<Vec<u8>>)>>,
}

fn install(
    ctx: &Ctx<'_>,
    state: &Rc<State>,
    setup: &Rc<Setup>,
    input: String,
    body: Option<Body>,
) -> rquickjs::Result<()> {
    let native = Object::new(ctx.clone())?;
    let input = Cell::new(Some(input));
    native.set(
        "input",
        Func::from(move || input.take().unwrap_or_default()),
    )?;
    let body = Cell::new(body);
    native.set("body", Func::from(move || body.take()))?;
    let done = state.clone();
    let on_done = move |json: String, body: Option<Given>| {
        let body = body.map(|given| given.0);
        done.done.borrow_mut().get_or_insert((json, body));
    };
    native.set("done", Func::from(on_done))?;
    native.set(
        "utf8Encode",
        Func::from(|text: String| Octets(text.into_bytes())),
    )?;
    let decode = |data: Given, fatal: bool| {
        if fatal {
            String::from_utf8(data.0).ok()
        } else {
            Some(String::from_utf8_lossy(&data.0).into_owned())
        }
    };
    native.set("utf8Decode", Func::from(decode))?;
    let timers = state.clone();
    let timer = move |ctx: Ctx<'_>, id: u32, ms: f64| {
        if timers.timers.borrow().len() >= MAX_TIMERS {
            let full = format!("more than {MAX_TIMERS} timers are pending");
            return Err(Exception::throw_message(&ctx, &full));
        }
        // `max` first: it turns a NaN into no delay, where `clamp` would keep it.
        let secs = (ms / 1000.0).max(0.0).min(MAX_TIMER_DELAY.as_secs_f64());
        let due = Instant::now() + Duration::from_secs_f64(secs);
        timers.timers.borrow_mut().insert(id, due);
        Ok(())
    };
    native.set("timer", Func::from(timer))?;
    let timers = state.clone();
    let cancel = move |id: u32| {
        timers.timers.borrow_mut().remove(&id);
    };
    native.set("cancel", Func::from(cancel))?;
    let log = setup.clone();
    let line = move |level: String, text: rquickjs::CString<'_>| {
        let line = console_line(super::bytecode::string_bytes(&text));
        match level.as_str() {
            "debug" => tracing::debug!("[MITM] {}: {line}", log.name),
            "warn" => tracing::warn!("[MITM] {}: {line}", log.name),
            "error" => tracing::error!("[MITM] {}: {line}", log.name),
            _ => tracing::info!("[MITM] {}: {line}", log.name),
        }
        if let Some(console) = &log.console {
            console(&line);
        }
    };
    native.set("log", Func::from(line))?;
    let notify = setup.clone();
    let post = move |title: String, subtitle: String, body: String, url: String| {
        emit_notification(&notify, title, subtitle, body, url);
    };
    native.set("notify", Func::from(post))?;
    let store = setup.store.clone();
    native.set("read", Func::from(move |key: String| store.read(&key)))?;
    let store = setup.store.clone();
    let write = move |key: String, value: String| store.write(&key, &value);
    native.set("write", Func::from(write))?;
    let store = setup.store.clone();
    native.set("remove", Func::from(move |key: String| store.remove(&key)))?;
    let limit = setup.max_body;
    let gunzip = move |data: Given| ungzip(&data.0, limit).map(Octets);
    native.set("ungzip", Func::from(gunzip))?;
    let http = state.clone();
    let jobs = setup.jobs.clone();
    let send = move |ctx: Ctx<'_>, id: u32, json: String, body: Option<Given>| {
        if http.http.get() >= MAX_REQUESTS {
            let full = format!("more than {MAX_REQUESTS} requests are running");
            return Err(Exception::throw_message(&ctx, &full));
        }
        http.http.set(http.http.get() + 1);
        let body = body.map(|given| given.0);
        let _ = jobs.send(HttpJob { id, json, body });
        Ok(())
    };
    native.set("http", Func::from(send))?;
    ctx.globals().set("__native", native)
}

/// QuickJS hands over each lone surrogate as three bytes that are not UTF-8; the surrogate becomes
/// one U+FFFD, and one scalar value of the cut.
pub(super) fn console_line(bytes: &[u8]) -> String {
    let mut chars = bytes.utf8_chunks().flat_map(|chunk| {
        let lead = chunk.invalid().first().filter(|byte| *byte & 0xC0 != 0x80);
        let lone = lead.map(|_| char::REPLACEMENT_CHARACTER);
        chunk.valid().chars().chain(lone)
    });
    let mut line: String = chars.by_ref().take(MAX_LOG_LINE).collect();
    if chars.next().is_some() {
        line.push('…');
    }
    line
}

fn emit_notification(setup: &Setup, title: String, subtitle: String, body: String, url: String) {
    tracing::info!(
        "[MITM] {} notifies {title:?} {subtitle:?} {body:?}",
        setup.name
    );
    if let Some(console) = &setup.console {
        let parts: Vec<&str> = [title.as_str(), subtitle.as_str(), body.as_str()]
            .into_iter()
            .filter(|part| !part.is_empty())
            .collect();
        console(&parts.join("\n"));
    }
    if let Some(sink) = &setup.notify {
        sink(ScriptNotification {
            script: setup.name.clone(),
            title,
            subtitle,
            body,
            url,
            at: std::time::SystemTime::now(),
            connection: None,
            exchange: None,
        });
    }
}

fn ungzip(data: &[u8], limit: i64) -> Option<Vec<u8>> {
    let cap = u64::try_from(limit).ok()?;
    let mut out = Vec::new();
    flate2::read::MultiGzDecoder::new(data)
        .take(cap + 1)
        .read_to_end(&mut out)
        .ok()?;
    (out.len() as u64 <= cap).then_some(out)
}

fn call(ctx: &Ctx<'_>, name: &str, id: u32, reply: Option<CallbackArgs>) -> Result<(), String> {
    let function: Function<'_> = ctx.globals().get(name).map_err(|err| err.to_string())?;
    let result = match reply {
        Some(reply) => function.call::<_, Value<'_>>((id, reply.head, reply.body)),
        None => function.call::<_, Value<'_>>((id,)),
    };
    result.catch(ctx).map(|_| ()).map_err(|err| describe(&err))
}

fn run_thread(mut setup: Setup) -> Result<ScriptResult, ScriptError> {
    let fail = |message: String| ScriptError(message);
    let prelude = super::bytecode::prelude(setup.program.quantumult).map_err(|e| fail(e.into()))?;

    let runtime = Runtime::new().map_err(|err| fail(err.to_string()))?;
    // `Program::run` keeps it within a script slot, which is a `usize`.
    runtime.set_memory_limit(setup.memory_limit as usize);
    let flag = setup.cancel.clone();
    runtime.set_interrupt_handler(Some(Box::new(move || flag.load(Ordering::Relaxed))));
    let context = Context::full(&runtime).map_err(|err| fail(err.to_string()))?;
    let state = Rc::new(State {
        timers: RefCell::default(),
        http: Cell::new(0),
        done: RefCell::new(None),
    });
    let input = std::mem::take(&mut setup.input);
    let body = setup.body.take();
    let setup = Rc::new(setup);

    let started = context.with(|ctx| -> Result<(), String> {
        install(&ctx, &state, &setup, input, body).map_err(|err| err.to_string())?;
        super::bytecode::run(&ctx, prelude)?;
        match super::bytecode::run(&ctx, &setup.program.bytecode) {
            Err(thrown) if state.done.borrow().is_none() => Err(thrown.into()),
            _ => Ok(()),
        }
    });
    started.map_err(fail)?;

    loop {
        loop {
            match runtime.execute_pending_job() {
                Ok(true) => {}
                Ok(false) => break,
                Err(_) if state.done.borrow().is_some() => break,
                Err(job) => {
                    let message = job.0.with(|ctx| {
                        let value = ctx.catch();
                        value
                            .as_exception()
                            .map_or_else(|| "a job failed".to_string(), describe_exception)
                    });
                    return Err(fail(message));
                }
            }
        }
        if setup.cancel.load(Ordering::Relaxed) {
            return Err(fail(CANCELLED.to_string()));
        }
        if let Some((json, body)) = state.done.borrow_mut().take() {
            return parse_result(&json, body).map_err(fail);
        }
        let next = state.timers.borrow().values().min().copied();
        if next.is_none() && state.http.get() == 0 {
            return Err(fail(NO_DONE.to_string()));
        }
        let message = match next {
            Some(at) => setup
                .inbox
                .recv_timeout(at.saturating_duration_since(Instant::now())),
            None => setup
                .inbox
                .recv()
                .map_err(|_| RecvTimeoutError::Disconnected),
        };
        let step = match message {
            Ok(Msg::Stop) | Err(RecvTimeoutError::Disconnected) => {
                return Err(fail(CANCELLED.to_string()));
            }
            Ok(Msg::Http { id, reply }) => {
                state.http.set(state.http.get().saturating_sub(1));
                context.with(|ctx| call(&ctx, "__httpDone", id, Some(reply)))
            }
            Err(RecvTimeoutError::Timeout) => {
                let now = Instant::now();
                let due = state
                    .timers
                    .borrow()
                    .iter()
                    .filter(|(_, at)| **at <= now)
                    .min_by_key(|(id, at)| (**at, **id))
                    .map(|(id, _)| *id);
                match due {
                    Some(id) => {
                        state.timers.borrow_mut().remove(&id);
                        context.with(|ctx| call(&ctx, "__fire", id, None))
                    }
                    None => Ok(()),
                }
            }
        };
        if let Err(message) = step
            && state.done.borrow().is_none()
        {
            return Err(fail(message));
        }
    }
}

#[derive(Deserialize, Default)]
struct DoneJson {
    url: Option<String>,
    status: Option<i64>,
    header: Option<Vec<(String, Vec<String>)>>,
    trailers: Option<Vec<(String, Vec<String>)>>,
    response: Option<ResponseJson>,
    abort: Option<bool>,
    value: Option<String>,
}

#[derive(Deserialize)]
struct ResponseJson {
    status: Option<i64>,
    header: Option<Vec<(String, Vec<String>)>>,
}

fn to_list(header: Vec<(String, Vec<String>)>) -> HeaderList {
    let mut list = HeaderList::new();
    for (name, values) in header {
        list.entry(canonical_header(&name))
            .or_default()
            .extend(values);
    }
    list
}

/// `body` is the answer's when the result carries one, else the message's.
fn parse_result(json: &str, mut body: Option<Vec<u8>>) -> Result<ScriptResult, String> {
    let done: DoneJson =
        serde_json::from_str(json).map_err(|_| "the script's result is unreadable".to_string())?;
    let status = |value: Option<i64>| value.and_then(|n| u16::try_from(n).ok()).unwrap_or(0);
    let response = done.response.map(|answer| ScriptResponse {
        status: status(answer.status),
        header: answer.header.map(to_list).unwrap_or_default(),
        body: body.take().map(Bytes::from),
        trailers: None,
    });
    Ok(ScriptResult {
        url: done.url.unwrap_or_default(),
        status: status(done.status),
        header: done.header.map(to_list),
        body,
        trailers: done.trailers.map(to_list),
        response,
        abort: done.abort.unwrap_or(false),
        value: done.value.unwrap_or_default().into_bytes(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::quickjs::tests::Loopback;
    use crate::script::ScriptDial;
    use crate::testing::{Reply, start_server};

    const GET: &str = r#"{"method":"GET","url":"http://remote.test/","headers":[],"redirect":true,"binary":false,"insecure":false}"#;

    fn callback_client(addr: std::net::SocketAddr) -> Client {
        let dial = Arc::new(Loopback(Some(addr)));
        Client {
            tasks: dial.tasks(),
            dial,
            trust: TrustStore::new(&[], Vec::new()),
            max_body: 1 << 20,
            pool: BodyPool::new(1 << 16),
        }
    }

    #[test]
    fn a_repaired_text_body_is_charged_its_repaired_length() {
        for bytes in [&b"abc\xff"[..], b"\xffabc", b"a\xe4\xb8"] {
            let pool = BodyPool::new(64);
            let lease = BodyLease::empty(pool.clone());
            let body = Body::new(Bytes::from_static(bytes), false, lease).unwrap();
            let repaired = String::from_utf8_lossy(bytes);
            assert_eq!(body.data, repaired.as_bytes());
            assert_eq!(pool.used(), repaired.len());
        }
    }

    #[tokio::test]
    async fn a_queued_http_result_keeps_its_lease_until_delivery_or_drop() {
        let server = start_server(
            false,
            &[],
            Arc::new(|_| Reply::ok("callback").with("X-Callback", "present")),
        )
        .await;
        let client = callback_client(server.addr);
        for deliver in [true, false] {
            let reply = answer(&client, GET, None).await;
            assert!(reply.head.contains("present"));
            let (send, receive) = mpsc::channel();
            assert!(send.send(Msg::Http { id: 1, reply }).is_ok());
            assert_eq!(client.pool.used(), "callback".len());
            if deliver {
                let Msg::Http { id, reply } = receive.recv().unwrap() else {
                    panic!("expected the queued HTTP result");
                };
                let runtime = Runtime::new().unwrap();
                let context = Context::full(&runtime).unwrap();
                context.with(|ctx| {
                    ctx.eval::<(), _>(
                        "globalThis.accept = (_, head, body) => { globalThis.saved = body; }",
                    )
                    .unwrap();
                    call(&ctx, "accept", id, Some(reply)).unwrap();
                    assert_eq!(client.pool.used(), 0);
                    let saved: String = ctx.globals().get("saved").unwrap();
                    assert_eq!(saved, "callback");
                });
            }
            drop(receive);
            assert_eq!(client.pool.used(), 0);
        }
    }
}
