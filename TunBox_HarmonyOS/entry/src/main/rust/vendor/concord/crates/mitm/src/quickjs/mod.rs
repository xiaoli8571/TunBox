mod bytecode;
mod fetch;
pub(crate) mod profile;
mod run;
mod store;

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use arc_swap::ArcSwap;
use async_trait::async_trait;
use concord_common::sync::lock;
use concord_platform::HomeDir;
use concord_tls::TrustStore;

use crate::body_pool::BodyPool;
use crate::limits::{Limits, script_slot_bytes};
use crate::script::{
    CompileError, ScriptError, ScriptInvocation, ScriptProgram, ScriptResult, ScriptRuntime,
};
use store::Store;

/// Held by the one load compiling user scripts, which runs at most [COMPILE_THREADS] compile
/// runtimes, so loading a config takes at most that many script slots' memory beside the runs in
/// the live `ScriptPool`.
static COMPILING: Mutex<()> = Mutex::new(());

const COMPILE_THREADS: usize = 2;

const QUANTUMULT_APIS: [&str; 3] = ["$task.fetch", "$prefs.", "$notify("];
const SURGE_APIS: [&str; 3] = ["$httpClient", "$persistentStore", "$notification"];

/// Scripts written for both clients tell them apart by whether `$task` exists, and the Surge side is the one that works here.
fn quantumult_only(source: &str) -> bool {
    let uses = |names: &[&str]| names.iter().any(|name| source.contains(name));
    uses(&QUANTUMULT_APIS) && !uses(&SURGE_APIS)
}

pub struct QuickJs {
    store: Arc<Store>,
    trust: Arc<ArcSwap<TrustStore>>,
    default_memory_limit: u64,
    /// The pool of a run whose caller brings none.
    inputs: Arc<BodyPool>,
}

impl QuickJs {
    pub fn new(home: Arc<HomeDir>, trust: Arc<ArcSwap<TrustStore>>) -> Arc<QuickJs> {
        let defaults = Limits::defaults();
        Arc::new(QuickJs {
            store: Store::new(home),
            trust,
            default_memory_limit: script_slot_bytes(
                defaults.script_memory as usize,
                defaults.script_concurrency,
            ) as u64,
            inputs: BodyPool::new(usize::try_from(defaults.body_buffer).unwrap_or(1)),
        })
    }

    pub fn flush(&self) {
        self.store.flush();
    }

    /// The caller holds [COMPILING].
    fn program(
        &self,
        source: &[u8],
        memory_limit: usize,
    ) -> Result<Arc<dyn ScriptProgram>, CompileError> {
        let text = std::str::from_utf8(source).map_err(|err| CompileError(err.to_string()))?;
        let memory_limit = match memory_limit {
            0 => self.default_memory_limit as usize,
            own => own,
        };
        let bytecode =
            bytecode::compile_script(text, memory_limit).map_err(|err| CompileError(err.into()))?;
        Ok(Arc::new(Program {
            compiled: Arc::new(run::Compiled {
                bytecode,
                quantumult: quantumult_only(text),
            }),
            store: self.store.clone(),
            trust: self.trust.clone(),
            default_memory_limit: self.default_memory_limit,
            inputs: self.inputs.clone(),
        }))
    }
}

fn compile_on_threads<S: Sync, R: Send>(sources: &[S], compile: impl Fn(&S) -> R + Sync) -> Vec<R> {
    let _one_load = lock(&COMPILING);
    let next = AtomicUsize::new(0);
    let work = || {
        std::iter::from_fn(|| {
            let at = next.fetch_add(1, Ordering::Relaxed);
            sources.get(at).map(|source| (at, compile(source)))
        })
        .collect::<Vec<_>>()
    };
    let mut done = std::thread::scope(|scope| {
        let helpers: Vec<_> = (1..COMPILE_THREADS.min(sources.len()))
            .filter_map(|_| {
                std::thread::Builder::new()
                    .name("mitm-compile".into())
                    .spawn_scoped(scope, work)
                    .ok()
            })
            .collect();
        let mut done = work();
        for helper in helpers {
            match helper.join() {
                Ok(more) => done.extend(more),
                Err(panic) => std::panic::resume_unwind(panic),
            }
        }
        done
    });
    done.sort_unstable_by_key(|&(at, _)| at);
    done.into_iter().map(|(_, compiled)| compiled).collect()
}

impl ScriptRuntime for QuickJs {
    fn compile(
        &self,
        _name: &str,
        source: &[u8],
        memory_limit: usize,
    ) -> Result<Arc<dyn ScriptProgram>, CompileError> {
        let _one_load = lock(&COMPILING);
        self.program(source, memory_limit)
    }

    fn compile_all(
        &self,
        sources: &[(&str, &[u8])],
        memory_limit: usize,
    ) -> Vec<Result<Arc<dyn ScriptProgram>, CompileError>> {
        compile_on_threads(sources, |(_, source)| self.program(source, memory_limit))
    }
}

struct Program {
    compiled: Arc<run::Compiled>,
    store: Arc<Store>,
    trust: Arc<ArcSwap<TrustStore>>,
    default_memory_limit: u64,
    inputs: Arc<BodyPool>,
}

#[async_trait]
impl ScriptProgram for Program {
    async fn run(&self, mut invocation: ScriptInvocation) -> Result<ScriptResult, ScriptError> {
        let pool = invocation.input_pool.take();
        let pool = pool.unwrap_or_else(|| self.inputs.clone());
        let slot = invocation.permit.as_ref().map(|slot| slot.memory_limit());
        let slot = slot.unwrap_or(self.default_memory_limit);
        invocation.memory_limit = match invocation.memory_limit {
            0 => slot,
            own => own.min(slot),
        };
        let trust = invocation
            .trust
            .clone()
            .unwrap_or_else(|| self.trust.load_full());
        run::execute(
            self.compiled.clone(),
            self.store.clone(),
            trust,
            &pool,
            invocation,
        )
        .await
    }
}

#[cfg(test)]
pub(crate) mod tests;
