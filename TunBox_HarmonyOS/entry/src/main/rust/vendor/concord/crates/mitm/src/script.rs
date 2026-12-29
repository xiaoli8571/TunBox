use std::collections::{BTreeMap, HashMap, HashSet};
use std::io;
#[cfg(test)]
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use bytes::Bytes;
use concord_common::sync::lock;
use concord_common::{BoxStream, ScriptNotification, Tasks};
use concord_config::mitm::{IssueKind, LineError, ScriptBodyMode, ScriptDef};

pub use concord_config::mitm::{
    EVENT_ENGINE_STARTED, EVENT_NETWORK_CHANGED, EVENT_PROFILE_RELOADED, ScriptKind,
};

use crate::cron::CronSchedule;
use crate::heads::HeadConditions;
use crate::limits::Limits;
use crate::pattern::Pattern;
#[cfg(test)]
use crate::rules::ResourceDir;
use crate::rules::{FileRecord, PreparedResources};
use crate::view::{LineView, ScriptView, ScriptViewKind};

pub(crate) const DEFAULT_SCRIPT_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_SCRIPT_TIMEOUT: Duration = Duration::from_secs(60);
const MAX_TASK_TIMEOUT: Duration = Duration::from_secs(3600);

/// Header names in their canonical spelling, each with every value it carries.
pub type HeaderList = BTreeMap<String, Vec<String>>;

#[derive(Clone, Debug)]
pub struct ScriptRequest {
    pub id: String,
    pub url: String,
    pub method: String,
    pub header: HeaderList,
    pub body: Option<Bytes>,
}

#[derive(Clone, Debug)]
pub struct ScriptResponse {
    pub status: u16,
    pub header: HeaderList,
    pub body: Option<Bytes>,
    /// What followed a body read whole, as gRPC's `grpc-status`.
    pub trailers: Option<HeaderList>,
}

/// What a script returned; whatever is empty stays as it was.
#[derive(Clone, Debug, Default)]
pub struct ScriptResult {
    pub url: String,
    pub status: u16,
    pub header: Option<HeaderList>,
    pub body: Option<Vec<u8>>,
    pub trailers: Option<HeaderList>,
    pub response: Option<ScriptResponse>,
    pub abort: bool,
    pub value: Vec<u8>,
}

#[derive(Clone, Debug)]
pub struct ScriptEvent {
    pub name: String,
}

#[async_trait]
pub trait ScriptDial: Send + Sync {
    async fn dial(&self, host: &str, port: u16) -> io::Result<BoxStream>;

    /// Where the script's own requests run; the run ends them with itself.
    fn tasks(&self) -> Tasks;
}

pub type ConsoleSink = Arc<dyn Fn(&str) + Send + Sync>;
pub type NotifySink = Arc<dyn Fn(ScriptNotification) + Send + Sync>;

pub struct ScriptInvocation {
    pub name: String,
    pub path: String,
    pub kind: String,
    pub argument: Option<serde_json::Value>,
    pub body_mode: ScriptBodyMode,
    pub full_header: bool,
    pub request: Option<ScriptRequest>,
    pub response: Option<ScriptResponse>,
    /// Opens a connection the rules route like any other and that is never
    /// decrypted, so that a script's own requests do not run scripts.
    pub dial: Arc<dyn ScriptDial>,
    pub max_body_size: i64,
    /// Caps a run below its script slot's memory; zero takes the whole slot.
    pub memory_limit: u64,
    pub cronexp: String,
    pub event: Option<ScriptEvent>,
    pub trigger: String,
    pub console: Option<ConsoleSink>,
    pub notify: Option<NotifySink>,
    /// A `rule` script's `$request`.
    pub rule: Option<serde_json::Value>,
    /// A `dns` script's `$domain`.
    pub domain: Option<String>,
    /// What a notification it posts names: the `connection.watch` id of the upstream
    /// connection, and the captured exchange.
    pub connection: Option<u64>,
    pub exchange: Option<i64>,
    /// Slot permit from the shared script pool; held by the execution thread until its QuickJS
    /// runtime has been dropped and exited.
    pub(crate) permit: Option<Arc<crate::limits::ScriptPermit>>,
    /// What the input's copy of a body is charged to.
    pub(crate) input_pool: Option<std::sync::Arc<crate::body_pool::BodyPool>>,
    /// Trust store snapshot belonging to the `MitmEngine` that dispatched this invocation.
    pub(crate) trust: Option<Arc<concord_tls::TrustStore>>,
}

impl ScriptInvocation {
    pub fn base(dial: Arc<dyn ScriptDial>) -> ScriptInvocation {
        ScriptInvocation {
            name: String::new(),
            path: String::new(),
            kind: String::new(),
            argument: None,
            body_mode: ScriptBodyMode::Text,
            full_header: false,
            request: None,
            response: None,
            dial,
            max_body_size: 0,
            memory_limit: 0,
            cronexp: String::new(),
            event: None,
            trigger: String::new(),
            console: None,
            notify: None,
            rule: None,
            domain: None,
            connection: None,
            exchange: None,
            permit: None,
            input_pool: None,
            trust: None,
        }
    }
}

#[derive(Clone, Debug, thiserror::Error)]
#[error("{0}")]
pub struct ScriptError(pub String);

/// The interpreter's own message for a script it cannot compile.
#[derive(Clone, Debug, thiserror::Error)]
#[error("{0}")]
pub struct CompileError(pub String);

impl From<CompileError> for LineError {
    fn from(err: CompileError) -> LineError {
        LineError::new(IssueKind::Script, err.0)
    }
}

pub trait ScriptRuntime: Send + Sync {
    /// Compiles within `memory_limit`, or the default script slot when it is zero. Each run is
    /// held to its own slot, whatever the compile was given.
    fn compile(
        &self,
        name: &str,
        source: &[u8],
        memory_limit: usize,
    ) -> Result<Arc<dyn ScriptProgram>, CompileError>;

    /// [Self::compile] for each name and source, in their order. A runtime may compile several
    /// at once.
    fn compile_all(
        &self,
        sources: &[(&str, &[u8])],
        memory_limit: usize,
    ) -> Vec<Result<Arc<dyn ScriptProgram>, CompileError>> {
        sources
            .iter()
            .map(|(name, source)| self.compile(name, source, memory_limit))
            .collect()
    }
}

/// What one load compiled, by source hash: the program, or why there is none.
pub(crate) type NewPrograms = Vec<([u8; 32], Result<Arc<dyn ScriptProgram>, CompileError>)>;

/// Compiled once and run concurrently. The future must stop its work when it
/// is dropped, which is how a timeout ends a script.
#[async_trait]
pub trait ScriptProgram: Send + Sync {
    async fn run(&self, invocation: ScriptInvocation) -> Result<ScriptResult, ScriptError>;
}

/// The host's interpreter and the programs compiled so far. A resource is named
/// by a hash of its content by the app, but one written by hand may change
/// under the same name, so a program is cached by its source.
#[derive(Default)]
pub struct ScriptHost {
    runtime: Mutex<Option<Arc<dyn ScriptRuntime>>>,
    programs: Mutex<HashMap<[u8; 32], Arc<dyn ScriptProgram>>>,
    /// Counts the runtimes set, so a section compiled under another one compiles again.
    generation: AtomicU64,
}

impl ScriptHost {
    pub fn new(runtime: Option<Arc<dyn ScriptRuntime>>) -> ScriptHost {
        ScriptHost {
            runtime: Mutex::new(runtime),
            programs: Mutex::default(),
            generation: AtomicU64::new(0),
        }
    }

    pub(crate) fn generation(&self) -> u64 {
        self.generation.load(Ordering::Acquire)
    }

    pub fn set_runtime(&self, runtime: Option<Arc<dyn ScriptRuntime>>) {
        {
            let mut slot = lock(&self.runtime);
            *slot = runtime;
        }
        {
            let mut programs = lock(&self.programs);
            programs.clear();
        }
        self.generation.fetch_add(1, Ordering::AcqRel);
    }

    /// Compiles every source `names` give that has no program yet, once each, into
    /// `newly_compiled`, where [Self::compile] finds it.
    pub(crate) fn compile_ahead<'a>(
        &self,
        names: impl Iterator<Item = &'a str>,
        memory_limit: usize,
        prepared: &PreparedResources,
        newly_compiled: &mut NewPrograms,
    ) {
        let Some(runtime) = lock(&self.runtime).clone() else {
            return;
        };
        let mut seen = HashSet::new();
        let missing: Vec<(&str, Bytes, [u8; 32])> = names
            .filter_map(|name| {
                let (source, key) = prepared
                    .consult_whole("script-path", name, &mut Vec::new())
                    .ok()?;
                (seen.insert(key) && !lock(&self.programs).contains_key(&key))
                    .then_some((name, source, key))
            })
            .collect();
        if missing.is_empty() {
            return;
        }
        let sources: Vec<(&str, &[u8])> = missing
            .iter()
            .map(|(name, source, _)| (*name, source.as_ref()))
            .collect();
        let compiled = runtime.compile_all(&sources, memory_limit);
        newly_compiled.extend(missing.iter().map(|(_, _, key)| *key).zip(compiled));
    }

    fn compile(
        &self,
        name: &str,
        files: &mut Vec<FileRecord>,
        memory_limit: usize,
        prepared: &PreparedResources,
        newly_compiled: &mut NewPrograms,
    ) -> Result<(Arc<dyn ScriptProgram>, [u8; 32]), LineError> {
        let runtime = lock(&self.runtime)
            .clone()
            .ok_or_else(|| LineError::unsupported("this build runs no scripts"))?;
        let (source, key) = prepared.consult_whole("script-path", name, files)?;
        if let Some(program) = lock(&self.programs).get(&key).cloned() {
            return Ok((program, key));
        }
        if let Some((_, compiled)) = newly_compiled.iter().find(|(k, _)| *k == key) {
            return Ok((compiled.clone()?, key));
        }
        let compiled = runtime.compile(name, &source, memory_limit);
        newly_compiled.push((key, compiled.clone()));
        Ok((compiled?, key))
    }

    /// Commits newly compiled programs and prunes stale entries only when a generation wins commit.
    pub(crate) fn commit_programs(&self, newly_compiled: NewPrograms, scripts: &[Arc<Script>]) {
        let keys: HashSet<&[u8; 32]> = scripts.iter().map(|script| &script.key).collect();
        let mut programs = lock(&self.programs);
        for (key, compiled) in newly_compiled {
            if let Ok(program) = compiled
                && keys.contains(&key)
            {
                programs.insert(key, program);
            }
        }
        programs.retain(|key, _| keys.contains(key));
    }

    #[cfg(test)]
    pub(crate) fn cached_count(&self) -> usize {
        lock(&self.programs).len()
    }
}

pub struct Script {
    pub name: String,
    pub path: String,
    pub kind: ScriptKind,
    pattern: Option<Pattern>,
    pub(crate) conditions: HeadConditions,
    pub requires_body: bool,
    pub body_mode: ScriptBodyMode,
    pub full_header: bool,
    pub max_size: i64,
    pub cronexp: String,
    pub(crate) cron: Option<CronSchedule>,
    pub event: String,
    pub timeout: Duration,
    pub argument: Option<serde_json::Value>,
    pub(crate) program: Arc<dyn ScriptProgram>,
    pub(crate) key: [u8; 32],
    /// The module whose line it is; none for the profile's own.
    pub(crate) module: Option<Arc<str>>,
}

impl std::fmt::Debug for Script {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Script")
            .field("name", &self.name)
            .field("kind", &self.kind)
            .finish_non_exhaustive()
    }
}

impl Script {
    pub(crate) fn pattern(&self) -> Option<&Pattern> {
        self.pattern.as_ref()
    }

    pub fn is_task(&self) -> bool {
        self.kind.is_task()
    }

    pub(crate) fn matches_http(&self, url: &str, response: bool) -> bool {
        let kind = if response {
            ScriptKind::HttpResponse
        } else {
            ScriptKind::HttpRequest
        };
        self.kind == kind && self.pattern.as_ref().is_some_and(|p| p.is_match(url))
    }

    /// `name` is the one `run_script` and `script_names` know the script by.
    pub(crate) fn view(&self) -> LineView {
        let (request_head, response_head) = self.conditions.sources();
        let given = |text: &str| (!text.is_empty()).then(|| text.to_string());
        LineView::Script(ScriptView {
            name: self.name.clone(),
            kind: match self.kind {
                ScriptKind::HttpRequest => ScriptViewKind::HttpRequest,
                ScriptKind::HttpResponse => ScriptViewKind::HttpResponse,
                ScriptKind::Cron => ScriptViewKind::Cron,
                ScriptKind::Event => ScriptViewKind::Event,
                ScriptKind::Generic => ScriptViewKind::Generic,
                ScriptKind::Rule => ScriptViewKind::Rule,
                ScriptKind::Dns => ScriptViewKind::Dns,
            },
            path: self.path.clone(),
            pattern: self
                .pattern
                .as_ref()
                .map(|pattern| pattern.source().to_string()),
            request_head,
            response_head,
            cronexp: given(&self.cronexp),
            event: given(&self.event),
            requires_body: self.requires_body,
            binary_body: self.body_mode == ScriptBodyMode::Binary,
            max_size: (self.max_size > 0).then_some(self.max_size),
            timeout_ms: u64::try_from(self.timeout.as_millis()).unwrap_or(u64::MAX),
        })
    }

    /// The engine's limit for one body unless the line sets `max-size`, which may go up to
    /// what all bodies share; -1 takes all of it.
    pub(crate) fn body_limit(&self, limits: &Limits) -> i64 {
        match self.max_size {
            0 => limits.max_body_size,
            -1 => limits.body_buffer,
            size => size.min(limits.body_buffer),
        }
    }
}

/// A script line that nothing but its file can still refuse.
pub(crate) struct CheckedScript<'a> {
    def: &'a ScriptDef,
    cron: Option<CronSchedule>,
    pattern: Option<Pattern>,
    conditions: HeadConditions,
}

impl<'a> CheckedScript<'a> {
    pub(crate) fn new(def: &'a ScriptDef) -> Result<Self, LineError> {
        let cron = match def.kind {
            ScriptKind::Cron => Some(CronSchedule::parse(&def.cronexp)?),
            _ => None,
        };
        let pattern = def.pattern.as_deref().map(Pattern::new).transpose()?;
        let conditions = HeadConditions::compile(&def.conditions)?;
        Ok(CheckedScript {
            def,
            cron,
            pattern,
            conditions,
        })
    }

    pub(crate) fn path(&self) -> &'a str {
        &self.def.path
    }

    /// The line's script, the file it names read from the resources directory and compiled by
    /// `host`.
    pub(crate) fn compile(
        self,
        host: &ScriptHost,
        files: &mut Vec<FileRecord>,
        memory_limit: usize,
        prepared: &PreparedResources,
        newly_compiled: &mut NewPrograms,
    ) -> Result<Script, LineError> {
        let def = self.def;
        let limit = if def.kind.is_task() {
            MAX_TASK_TIMEOUT
        } else {
            MAX_SCRIPT_TIMEOUT
        };
        let timeout = def.timeout.map_or(DEFAULT_SCRIPT_TIMEOUT, |seconds| {
            Duration::from_secs_f64(seconds.min(limit.as_secs_f64()))
        });
        let (program, key) =
            host.compile(&def.path, files, memory_limit, prepared, newly_compiled)?;
        Ok(Script {
            name: def.name.clone(),
            path: def.path.clone(),
            kind: def.kind,
            pattern: self.pattern,
            conditions: self.conditions,
            requires_body: def.requires_body,
            body_mode: def.body_mode,
            full_header: def.full_header,
            max_size: def.max_size,
            cronexp: def.cronexp.clone(),
            cron: self.cron,
            event: def.event.clone(),
            timeout,
            argument: def.argument.clone(),
            program,
            key,
            module: None,
        })
    }
}

#[cfg(test)]
pub(crate) fn parse_script(
    line: &str,
    resources: &Path,
    host: &ScriptHost,
) -> Result<Script, LineError> {
    let def = concord_config::mitm::parse_script(line)?;
    let prepared =
        PreparedResources::read_whole(&ResourceDir::from_dir(resources), "script-path", &def.path);
    let mut newly_compiled = Vec::new();
    let script = CheckedScript::new(&def)?.compile(
        host,
        &mut Vec::new(),
        0,
        &prepared,
        &mut newly_compiled,
    )?;
    if !newly_compiled.is_empty() {
        let mut programs = lock(&host.programs);
        for (key, compiled) in newly_compiled {
            programs.insert(key, compiled.unwrap());
        }
    }
    Ok(script)
}

#[cfg(test)]
pub(crate) mod testkit {
    use std::future::Future;
    use std::pin::Pin;

    use super::*;

    pub type Behavior = Arc<
        dyn Fn(
                ScriptInvocation,
            )
                -> Pin<Box<dyn Future<Output = Result<ScriptResult, ScriptError>> + Send>>
            + Send
            + Sync,
    >;

    pub struct FakeProgram(pub Behavior);

    #[async_trait]
    impl ScriptProgram for FakeProgram {
        async fn run(&self, invocation: ScriptInvocation) -> Result<ScriptResult, ScriptError> {
            (self.0)(invocation).await
        }
    }

    pub fn sync_program(
        f: impl Fn(&ScriptInvocation) -> Result<ScriptResult, ScriptError> + Send + Sync + 'static,
    ) -> Arc<dyn ScriptProgram> {
        Arc::new(FakeProgram(Arc::new(move |invocation| {
            let result = f(&invocation);
            Box::pin(async move { result })
        })))
    }

    /// Compiles a script by looking its source up.
    #[derive(Default)]
    pub struct FakeRuntime(pub HashMap<String, Arc<dyn ScriptProgram>>);

    impl ScriptRuntime for FakeRuntime {
        fn compile(
            &self,
            _name: &str,
            source: &[u8],
            _memory_limit: usize,
        ) -> Result<Arc<dyn ScriptProgram>, CompileError> {
            let key = String::from_utf8_lossy(source).into_owned();
            self.0
                .get(&key)
                .cloned()
                .ok_or_else(|| CompileError(format!("SyntaxError: {key}")))
        }
    }

    /// Writes each script into `resources` under its source and returns a host
    /// that compiles them.
    pub fn host_with(
        resources: &Path,
        scripts: Vec<(&str, Arc<dyn ScriptProgram>)>,
    ) -> Arc<ScriptHost> {
        std::fs::create_dir_all(resources).unwrap();
        let mut runtime = FakeRuntime::default();
        for (source, program) in scripts {
            std::fs::write(resources.join(format!("{source}.js")), source).unwrap();
            runtime.0.insert(source.to_string(), program);
        }
        Arc::new(ScriptHost::new(Some(Arc::new(runtime))))
    }
}

#[cfg(test)]
mod tests {
    use super::testkit::*;
    use super::*;

    fn setup() -> (tempfile::TempDir, std::path::PathBuf, Arc<ScriptHost>) {
        let home = tempfile::tempdir().unwrap();
        let resources = home.path().join("resources");
        let host = host_with(
            &resources,
            vec![("a", sync_program(|_| Ok(ScriptResult::default())))],
        );
        std::fs::write(resources.join("broken.js"), "broken").unwrap();
        (home, resources, host)
    }

    #[test]
    fn a_panicked_holder_leaves_the_runtime_and_its_programs_usable() {
        let (_home, resources, host) = setup();
        let prepared =
            PreparedResources::read_whole(&ResourceDir::from_dir(resources), "script-path", "a.js");
        concord_test_support::poison(&host.runtime);
        concord_test_support::poison(&host.programs);
        let mut newly = Vec::new();
        let (first, key) = host
            .compile("a.js", &mut Vec::new(), 0, &prepared, &mut newly)
            .unwrap();
        let (again, _) = host
            .compile("a.js", &mut Vec::new(), 0, &prepared, &mut newly)
            .unwrap();
        assert!(
            Arc::ptr_eq(&first, &again),
            "the program was reused within batch"
        );
        {
            let mut programs = lock(&host.programs);
            for (k, p) in newly {
                programs.insert(k, p.unwrap());
            }
        }
        let mut newly2 = Vec::new();
        let (cached, cached_key) = host
            .compile("a.js", &mut Vec::new(), 0, &prepared, &mut newly2)
            .unwrap();
        assert_eq!(cached_key, key);
        assert!(Arc::ptr_eq(&first, &cached), "the program was cached");
        host.set_runtime(None);
        assert_eq!(
            host.compile("a.js", &mut Vec::new(), 0, &prepared, &mut Vec::new(),)
                .err(),
            Some(LineError::unsupported("this build runs no scripts"))
        );
    }

    struct Want {
        name: &'static str,
        kind: ScriptKind,
        requires_body: bool,
        body_mode: ScriptBodyMode,
        max_size: i64,
        timeout: Duration,
        cronexp: &'static str,
        event: &'static str,
        argument: Option<serde_json::Value>,
    }

    impl Default for Want {
        fn default() -> Self {
            Want {
                name: "",
                kind: ScriptKind::Generic,
                requires_body: false,
                body_mode: ScriptBodyMode::Text,
                max_size: 0,
                timeout: DEFAULT_SCRIPT_TIMEOUT,
                cronexp: "",
                event: "",
                argument: None,
            }
        }
    }

    #[test]
    fn script_lines_read_surge_and_loon() {
        let (_home, resources, host) = setup();
        let s = |text: &str| Some(serde_json::Value::String(text.to_string()));
        let cases = vec![
            (
                r#"Sample = type=http-response,pattern=^https://a\.test/(x|y),requires-body=1,max-size=1024,timeout=10,script-path=a.js,argument="k=v,w""#,
                Want {
                    name: "Sample",
                    kind: ScriptKind::HttpResponse,
                    requires_body: true,
                    max_size: 1024,
                    timeout: Duration::from_secs(10),
                    argument: s("k=v,w"),
                    ..Want::default()
                },
            ),
            (
                r"Req = type=http-request,pattern=^https://a\.test/\d{1,3},script-path=a.js,binary-body-mode=true,timeout=600",
                Want {
                    name: "Req",
                    kind: ScriptKind::HttpRequest,
                    body_mode: ScriptBodyMode::Binary,
                    timeout: MAX_SCRIPT_TIMEOUT,
                    ..Want::default()
                },
            ),
            (
                r#"http-response ^https:\/\/a\.test\/x script-path=a.js, requires-body=true, max-size=-1, tag=Loon, argument-json="{\"on\":true}""#,
                Want {
                    name: "Loon",
                    kind: ScriptKind::HttpResponse,
                    requires_body: true,
                    max_size: -1,
                    argument: Some(serde_json::json!({"on": true})),
                    ..Want::default()
                },
            ),
            (
                r"http-request ^https://a\.test script-path=a.js",
                Want {
                    name: "a.js",
                    kind: ScriptKind::HttpRequest,
                    ..Want::default()
                },
            ),
            (
                r#"Sign = type=cron,cronexp="0 8 * * *",timeout=3600,wake-system=1,script-path=a.js"#,
                Want {
                    name: "Sign",
                    kind: ScriptKind::Cron,
                    cronexp: "0 8 * * *",
                    timeout: Duration::from_secs(3600),
                    ..Want::default()
                },
            ),
            (
                r#"cron "0 8 * * *" script-path=a.js, tag=Loon sign, timeout=7200"#,
                Want {
                    name: "Loon sign",
                    kind: ScriptKind::Cron,
                    cronexp: "0 8 * * *",
                    timeout: MAX_TASK_TIMEOUT,
                    ..Want::default()
                },
            ),
            (
                "Net = type=event,event-name=network-changed,script-path=a.js",
                Want {
                    name: "Net",
                    kind: ScriptKind::Event,
                    event: EVENT_NETWORK_CHANGED,
                    ..Want::default()
                },
            ),
            (
                "network-changed script-path=a.js, tag=Loon net",
                Want {
                    name: "Loon net",
                    kind: ScriptKind::Event,
                    event: EVENT_NETWORK_CHANGED,
                    ..Want::default()
                },
            ),
            (
                "event engine-started script-path=a.js",
                Want {
                    name: "a.js",
                    kind: ScriptKind::Event,
                    event: EVENT_ENGINE_STARTED,
                    ..Want::default()
                },
            ),
            (
                "Tool = script-path=a.js,timeout=30",
                Want {
                    name: "Tool",
                    kind: ScriptKind::Generic,
                    timeout: Duration::from_secs(30),
                    ..Want::default()
                },
            ),
            (
                "generic script-path=a.js, tag=Node info, img-url=x.png",
                Want {
                    name: "Node info",
                    kind: ScriptKind::Generic,
                    ..Want::default()
                },
            ),
        ];
        for (line, want) in cases {
            let got =
                parse_script(line, &resources, &host).unwrap_or_else(|e| panic!("{line}: {e}"));
            assert_eq!(
                (
                    got.name.as_str(),
                    got.kind,
                    got.requires_body,
                    got.body_mode,
                    got.max_size,
                    got.timeout
                ),
                (
                    want.name,
                    want.kind,
                    want.requires_body,
                    want.body_mode,
                    want.max_size,
                    want.timeout
                ),
                "{line}"
            );
            assert_eq!(
                (got.cronexp.as_str(), got.event.as_str()),
                (want.cronexp, want.event),
                "{line}"
            );
            assert_eq!(got.argument, want.argument, "{line}");
            assert_eq!(got.path, "a.js");
        }
        let req = parse_script(
            r"Req = type=http-request,pattern=^https://a\.test/\d{1,3},script-path=a.js",
            &resources,
            &host,
        )
        .unwrap();
        assert!(req.matches_http("https://a.test/12", false));
    }

    #[test]
    fn max_size_reaches_past_one_body_up_to_what_all_bodies_share() {
        let (_home, resources, host) = setup();
        let limits = Limits {
            max_body_size: 4 << 20,
            body_buffer: 32 << 20,
            ..Limits::defaults()
        };
        let limit = |size: &str| {
            let line =
                format!("S = type=http-response,pattern=a,requires-body=1,{size}script-path=a.js");
            parse_script(&line, &resources, &host)
                .unwrap()
                .body_limit(&limits)
        };
        assert_eq!(limit(""), 4 << 20);
        assert_eq!(limit("max-size=1024,"), 1024);
        assert_eq!(limit("max-size=20000000,"), 20_000_000);
        assert_eq!(limit("max-size=99999999,"), 32 << 20);
        assert_eq!(limit("max-size=-1,"), 32 << 20);
    }

    #[test]
    fn script_lines_read_head_conditions() {
        let (_home, resources, host) = setup();
        let script = parse_script(
            r#"Sample = type=http-response,pattern=^https://a\.test/,request-head="^(?=POST )",response-head=" 200\r\n",script-path=a.js"#,
            &resources,
            &host,
        )
        .unwrap();
        assert!(script.conditions.request.is_some() && script.conditions.response.is_some());
        let plain = parse_script(
            r"Sample = type=http-response,pattern=^https://a\.test/,script-path=a.js",
            &resources,
            &host,
        )
        .unwrap();
        assert!(plain.conditions.request.is_none() && plain.conditions.response.is_none());
    }

    #[test]
    fn script_lines_reject_what_they_cannot_run() {
        let (_home, resources, host) = setup();
        let cases = [
            (
                "X = type=network-changed,script-path=a.js",
                "network-changed scripts are not supported",
            ),
            ("Cron = type=cron,script-path=a.js", "cronexp is missing"),
            (
                r#"Cron = type=cron,cronexp="0 9 * *",script-path=a.js"#,
                "has 4 fields",
            ),
            (
                "Event = type=event,script-path=a.js",
                "event-name is missing",
            ),
            (
                "Event = type=event,event-name=notification,script-path=a.js",
                "the notification event is not supported",
            ),
            (
                "X = type=quantum,pattern=a,script-path=a.js",
                r#"unknown type "quantum""#,
            ),
            ("X = type=http-request,pattern=a", "script-path is missing"),
            (
                "X = type=http-request,script-path=a.js",
                "pattern is missing",
            ),
            (
                "X = type=http-request,pattern=a,script-path=a.js,full-header-mode=maybe",
                "invalid full-header-mode",
            ),
            (
                "X = type=http-request,pattern=a,script-path=a.js,max-size=-2",
                "invalid max-size",
            ),
            (
                "X = type=http-request,pattern=a,script-path=missing.js",
                "missing.js",
            ),
            (
                "X = type=http-request,pattern=a,script-path=../a.js",
                "not a file in the resources directory",
            ),
            (
                "X = type=http-request,pattern=a,script-path=https://user:secret@cdn.test/a.js?key=value#fragment",
                r#"script-path "https://user:secret@cdn.test/a.js?key=value#fragment" has not been downloaded"#,
            ),
            (
                "X = type=http-request,pattern=a,script-path=broken.js",
                "SyntaxError",
            ),
            (
                r#"X = type=http-request,pattern=a,script-path=a.js,argument-json="{""#,
                "argument-json",
            ),
            (
                r#"X = type=http-request,pattern="a,script-path=a.js"#,
                "unclosed quote",
            ),
            ("no parameters", "expected name = parameters"),
            (
                "X = type=http-request,pattern=a,script-path=a.js,requires-body=sometimes",
                "invalid requires-body",
            ),
            (
                "X = type=http-request,pattern=a,script-path=a.js,response-head=200",
                "response-head needs an http-response rule",
            ),
            (
                r#"X = type=http-response,pattern=a,script-path=a.js,request-head="(""#,
                "parenthesis",
            ),
        ];
        for (line, want) in cases {
            let err = parse_script(line, &resources, &host).expect_err(line);
            assert!(err.message.contains(want), "{line}: {err}, want {want}");
        }
        host.set_runtime(None);
        assert!(
            parse_script(
                "X = type=http-request,pattern=a,script-path=a.js",
                &resources,
                &host
            )
            .is_err()
        );
    }
}
