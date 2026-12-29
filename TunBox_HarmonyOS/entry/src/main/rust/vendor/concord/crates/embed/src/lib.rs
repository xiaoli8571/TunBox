//! Concord as a library inside a host's process. A binary that exports a C ABI supplies its
//! [`Platform`], its [`HostProfile`] and where its own log lines go; the runtime, the engine, the
//! control surface and the sessions of `concord-ffi` are assembled here.

use std::io;
use std::num::NonZeroUsize;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::{Arc, OnceLock};

use concord_api::{Control, ControlOptions, EventBus, LogBridge};
use concord_engine::{Engine, EngineConfig, HostProfile};
use concord_ffi::Hub;
use concord_platform::Platform;
use concord_rpc::Server;
use tokio::runtime::{Builder, Runtime};
use tokio_util::sync::CancellationToken;
use tracing_subscriber::layer::SubscriberExt;

pub type ThreadHook = Arc<dyn Fn() + Send + Sync>;

pub struct EmbedOptions {
    pub host: HostProfile,
    /// What the host provides, as `core.hello` reports it.
    pub capabilities: &'static [&'static str],
    /// Runtime worker threads; none is one per CPU the process may run on.
    pub workers: Option<NonZeroUsize>,
    /// Whether the embedded core reads its own controller and profile reload settings.
    /// Host-owned HarmonyOS profiles opt in to Concord's native Clash controller.
    pub profile_controller: bool,
}

/// The runtime that carries the flows, the control surface on it, and the hub through which the
/// host opens sessions. Building one touches no process-wide state; [`Process`] does that.
pub struct Core {
    _runtime: Runtime,
    control: Arc<Control>,
    hub: Arc<Hub>,
}

impl Core {
    /// `on_thread_start` runs on every runtime thread before it does any work. `platform` is called
    /// once the runtime holds its descriptors: a platform may keep one that it can do without,
    /// which must not be what leaves the runtime short. `bind` runs on the new engine before the
    /// control surface exists, for a platform that reads from the engine.
    pub fn new<P: Platform + 'static>(
        options: EmbedOptions,
        on_thread_start: Option<ThreadHook>,
        platform: impl FnOnce() -> P,
        bind: impl FnOnce(&Arc<P>, &Arc<Engine>),
    ) -> io::Result<(Self, Arc<P>)> {
        let workers = options
            .workers
            .or_else(|| concord_platform::assignable_cpus().ok())
            .map_or(1, NonZeroUsize::get);
        let mut builder = Builder::new_multi_thread();
        builder
            .worker_threads(workers)
            .thread_name("concord")
            .enable_all();
        if let Some(hook) = on_thread_start {
            builder.on_thread_start(move || hook());
        }
        let runtime = builder.build()?;
        let entered = runtime.enter();

        let bus = EventBus::with_capacities(options.host.resources.events.unwrap_or_default());
        let platform = Arc::new(platform());
        let engine = Engine::new(EngineConfig {
            sink: bus.clone(),
            host: options.host,
            platform: platform.clone(),
        });
        bind(&platform, &engine);
        let control = Control::new(
            engine,
            bus,
            ControlOptions {
                privileged: false,
                capabilities: options
                    .capabilities
                    .iter()
                    .map(ToString::to_string)
                    .collect(),
                build: concord_engine::VERSION.to_owned(),
                profile_controller: options.profile_controller,
            },
        );
        let server = Arc::new(Server::new(control.clone()));
        runtime.spawn(concord_controller::serve(
            control.clone(),
            CancellationToken::new(),
        ));
        drop(entered);
        let hub = Hub::new(runtime.handle().clone(), server);
        let core = Core {
            _runtime: runtime,
            control,
            hub,
        };
        Ok((core, platform))
    }

    pub fn hub(&self) -> &Arc<Hub> {
        &self.hub
    }

    /// TunBox HarmonyOS host bridge: direct in-process access to the control surface.
    pub fn control(&self) -> &Arc<concord_api::Control> {
        &self.control
    }

}

/// Where the lines go that cannot reach a session's `log.watch`: logcat, hilog, `os_log`.
#[derive(Clone, Copy)]
pub struct Log {
    pub info: fn(&str),
    pub error: fn(&str),
}

/// The one core of a host's process, with whatever the host keeps beside it.
pub struct Process<T>(OnceLock<Option<T>>);

impl<T: AsRef<Core>> Process<T> {
    #[allow(
        clippy::new_without_default,
        reason = "it is the initialiser of a `static`, which cannot call `default`"
    )]
    pub const fn new() -> Self {
        Process(OnceLock::new())
    }

    /// Builds the core and makes it the process's: panics are logged, SIGPIPE is ignored (a
    /// library gets no Rust runtime to do it), the descriptor limit is raised, `tracing` reaches
    /// `log.watch` and the C sessions reach this core. Only the first call builds; every call
    /// returns whether the core runs, and a failed start is not retried.
    pub fn start(&self, log: Log, build: impl FnOnce() -> io::Result<T>) -> bool {
        let started = catch_unwind(AssertUnwindSafe(|| {
            self.0.get_or_init(move || launch(log, build)).is_some()
        }));
        started.unwrap_or(false)
    }

    pub fn get(&self) -> Option<&T> {
        self.0.get()?.as_ref()
    }
}

fn launch<T: AsRef<Core>>(log: Log, build: impl FnOnce() -> io::Result<T>) -> Option<T> {
    let error = log.error;
    std::panic::set_hook(Box::new(move |info| error(&format!("panic: {info}"))));
    #[cfg(unix)]
    concord_platform::ignore_sigpipe();
    concord_platform::raise_fd_limit();
    match build() {
        Ok(host) => {
            let core = host.as_ref();
            let bus = core.control.bus();
            let bridge = LogBridge::new(bus.gate().clone(), bus.clone(), false);
            let _ = tracing::subscriber::set_global_default(
                tracing_subscriber::registry().with(bridge),
            );
            concord_ffi::set_notice(log.info);
            concord_ffi::install(core.hub.clone());
            Some(host)
        }
        Err(err) => {
            error(&format!("runtime: {err}"));
            None
        }
    }
}
