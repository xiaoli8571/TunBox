use std::future::Future;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use base64::Engine as _;
use base64::prelude::BASE64_STANDARD;
use concord_common::mesh::{MeshClaims, TAILSCALE};
use concord_common::sync::lock;
use concord_common::{DialEnv, Outbound, SockOpts, Tasks};
use concord_config::mesh::TailscaleMesh;
use concord_platform::Platform;
use concord_tsnet::Library;
use serde_json::json;
use tokio_util::sync::CancellationToken;

use crate::launch::{Attempt, AttemptExit, Launch};
use crate::service::NodeStarter;
use crate::slot::{DirReceipts, ExitReason, GenerationEnv, SlotEvent, StagedGuard, TailnetSlot};
use crate::slot_view::{AdmitResult, NodeIdentity};
use crate::tunnel::Start;

/// Opaque capability token binding a staged candidate to its owning `Mesh` controller, epoch,
/// pre-computed identity, pre-canonicalized directory, startup payload, `TailnetSlot`, and RAII
/// stage lease. Cannot be constructed or reassembled with a mismatched config outside `Mesh::stage`.
#[derive(Clone)]
pub struct StagedToken {
    pub(crate) owner_id: u64,
    pub(crate) epoch: u64,
    pub(crate) identity: NodeIdentity,
    pub(crate) state_dir: PathBuf,
    pub(crate) slot: TailnetSlot,
    pub(crate) guard: Arc<StagedGuard>,
}

impl StagedToken {
    /// Original (un-canonicalized) state directory path for `HomeDir::create_dir_all`.
    pub fn state_dir(&self) -> &Path {
        &self.state_dir
    }

    /// Binds runtime dial environment and socket options to this prepared staged candidate.
    pub fn into_spec(self, env: DialEnv, sock_opts: SockOpts) -> TailscaleSpec {
        TailscaleSpec {
            token: self,
            env,
            sock_opts,
        }
    }
}

/// Staged handles for one profile, bound to one controller-owned `StagedToken`.
pub struct Staged {
    pub token: StagedToken,
    pub claims: Arc<dyn MeshClaims>,
    pub outbound: Arc<dyn Outbound>,
}

/// Complete prepared Tailscale startup specification produced exclusively from `StagedToken::into_spec`.
#[derive(Clone)]
pub struct TailscaleSpec {
    pub(crate) token: StagedToken,
    pub(crate) env: DialEnv,
    pub(crate) sock_opts: SockOpts,
}

impl TailscaleSpec {
    pub(crate) fn identity(&self) -> &NodeIdentity {
        &self.token.identity
    }

    pub(crate) fn slot(&self) -> &TailnetSlot {
        &self.token.slot
    }

    pub(crate) fn mesh_config(&self) -> &TailscaleMesh {
        &self.token.identity.config
    }

    pub(crate) fn state_dir(&self) -> &Path {
        &self.token.state_dir
    }

    pub(crate) fn custom_root_cas(&self) -> &[Vec<u8>] {
        &self.token.identity.root_cas
    }

    pub(crate) fn canonical_dir(&self) -> &Path {
        &self.token.identity.dir
    }

    pub(crate) fn via_proxy(&self) -> Option<Arc<str>> {
        let via = &self.mesh_config().dialer_proxy;
        (!via.is_empty()).then(|| Arc::from(via.as_str()))
    }

    pub(crate) fn same_slot(&self, other: &TailscaleSpec) -> bool {
        self.token.slot.same_slot(&other.token.slot)
    }

    pub(crate) fn lease_flag(&self) -> &std::sync::atomic::AtomicBool {
        self.token.guard.active_flag()
    }

    pub(crate) fn disarm_stage(&self) {
        self.token.guard.disarm();
    }

    /// A later `config.apply` carrying the persisted exit-node change then reuses the running node.
    pub(crate) fn update_exit_node(&mut self, exit_node: &str) {
        self.token.identity.config.exit_node = exit_node.to_string();
    }
}

/// Target state submitted to `Mesh::reconcile`.
pub enum ReconcileGoal {
    /// Remove the tailscale node, clear in-memory suffixes, and publish an empty stopped slot.
    Clear,
    /// Install a staged candidate in stopped state without starting a node.
    ConfigureStopped(TailscaleSpec),
    /// Install (or keep alive) a staged candidate and ensure its node is running.
    EnsureRunning(TailscaleSpec),
    /// Start the already-installed current spec (used by `Engine::start_listeners`).
    StartCurrent,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReconcileOutcome {
    Applied,
    /// The candidate is current but its slot refused the transition; `StartCurrent` retries it.
    AppliedWithFault(&'static str),
    StaleCandidate,
}

/// What an admitted plan did. The plan holds the commit right, so its goal is never stale.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Committed {
    Applied,
    /// The goal is in force but its slot refused the transition; `Mesh::error` reports why
    /// until a later start clears it.
    AppliedWithFault(&'static str),
}

impl From<Committed> for ReconcileOutcome {
    fn from(committed: Committed) -> Self {
        match committed {
            Committed::Applied => ReconcileOutcome::Applied,
            Committed::AppliedWithFault(reason) => ReconcileOutcome::AppliedWithFault(reason),
        }
    }
}

pub(crate) struct StartTask {
    pub(crate) attempt: Attempt,
    pub(crate) spec: TailscaleSpec,
    pub(crate) gen_env: GenerationEnv,
    pub(crate) exit: AttemptExit,
    pub(crate) canonical_dir: PathBuf,
    pub(crate) platform: Arc<dyn Platform>,
    pub(crate) node_tasks: Tasks,
    pub(crate) starter: NodeStarter,
    pub(crate) receipts: DirReceipts,
}

struct RunStartExit(Arc<Mutex<Option<AttemptExit>>>);

impl Drop for RunStartExit {
    fn drop(&mut self) {
        if let Some(exit) = lock(&self.0).take() {
            drop(exit);
        }
    }
}

pub(crate) async fn run_start(task: StartTask) {
    let cancel = task.attempt.stop.clone();
    let exit_guard = RunStartExit(Arc::new(Mutex::new(Some(task.exit))));
    let exit_slot = exit_guard.0.clone();
    match task.receipts.admit(&task.canonical_dir, &cancel).await {
        AdmitResult::Ready => {}
        AdmitResult::Cancelled => return,
        AdmitResult::StopTimedOut => {
            tracing::error!(
                "[Tailscale] start aborted: previous node stop timed out for {}",
                task.canonical_dir.display()
            );
            if let Some(exit) = lock(&exit_slot).take() {
                exit.finish(ExitReason::StopTimedOut);
            }
            return;
        }
    }
    let start = Start {
        name: Arc::from(TAILSCALE),
        config: node_config(&task.spec),
        gen_env: task.gen_env,
        slot: task.spec.slot().clone(),
        attempt: task.attempt.clone(),
        exit: exit_slot.clone(),
        platform: task.platform,
    };
    let launched = (task.starter)(start, task.node_tasks.clone(), cancel.clone()).await;
    match launched {
        Ok(launch) => {
            let _ = task.spec.slot().apply(SlotEvent::RegisterLaunch {
                id: task.attempt.id,
                generation: task.attempt.generation,
                launch,
            });
        }
        Err(err) => {
            let reason = if cancel.is_cancelled() {
                ExitReason::StartCancelled
            } else {
                let why = err.to_string();
                tracing::warn!("[Tailscale] start failed: {why}");
                ExitReason::StartFailed(why)
            };
            if let Some(exit) = lock(&exit_slot).take() {
                exit.finish(reason);
            }
        }
    }
}

pub(crate) async fn load_library_with<T, E, F>(
    tasks: &Tasks,
    cancel: &CancellationToken,
    loader: F,
) -> io::Result<T>
where
    T: Send + 'static,
    E: std::fmt::Display + Send + 'static,
    F: FnOnce() -> Result<T, E> + Send + 'static,
{
    if cancel.is_cancelled() {
        return Err(io::Error::from(io::ErrorKind::Interrupted));
    }
    let check = cancel.clone();
    let handle = tasks.spawn_blocking(move || {
        if check.is_cancelled() {
            return Err(io::Error::from(io::ErrorKind::Interrupted));
        }
        loader().map_err(|err| io::Error::other(err.to_string()))
    });
    tokio::select! {
        biased;
        () = cancel.cancelled() => Err(io::Error::from(io::ErrorKind::Interrupted)),
        res = handle => res.map_err(io::Error::other)?,
    }
}

async fn load_library(tasks: &Tasks, cancel: &CancellationToken) -> io::Result<&'static Library> {
    if let Some(loaded) = Library::loaded() {
        return loaded.map_err(io::Error::other);
    }
    load_library_with(tasks, cancel, Library::get).await
}

pub(crate) fn tsnet_starter() -> NodeStarter {
    Arc::new(|start, tasks, cancel| {
        Box::pin(async move {
            let lib = load_library(&tasks, &cancel).await?;
            if cancel.is_cancelled() {
                return Err(io::Error::from(io::ErrorKind::Interrupted));
            }
            Launch::spawn(start, lib, &tasks)
        })
    })
}

pub(crate) fn node_config(spec: &TailscaleSpec) -> String {
    let ts = spec.mesh_config();
    json!({
        "hostname": ts.hostname,
        "auth_key": ts.auth_key,
        "control_url": ts.control_url,
        "state_dir": spec.state_dir().display().to_string(),
        "ephemeral": ts.ephemeral,
        "state_in_memory": ts.ephemeral,
        "accept_routes": ts.accept_routes,
        "exit_node": ts.exit_node,
        "exit_node_allow_lan_access": ts.exit_node_allow_lan_access,
        "via": !ts.dialer_proxy.is_empty(),
        "extra_root_cas": spec
            .custom_root_cas()
            .iter()
            .map(|der| BASE64_STANDARD.encode(der))
            .collect::<Vec<_>>(),
    })
    .to_string()
}

/// Runs `work` on the node's tasks and waits for it on the calling Go thread, which is off the
/// runtime; `None` when the owner stops first.
pub(crate) fn wait_on<F>(tasks: &Tasks, work: F) -> Option<F::Output>
where
    F: Future + Send + 'static,
    F::Output: Send + 'static,
{
    let (done, outcome) = std::sync::mpsc::sync_channel(1);
    tasks.spawn(async move {
        let _ = done.send(work.await);
    });
    outcome.recv().ok()
}
