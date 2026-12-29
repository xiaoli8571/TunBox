use std::sync::Arc;
use std::sync::atomic::Ordering;

use concord_common::sync::lock;
use concord_platform::HomeDir;
use concord_tunnel::TunnelStatus;

use super::commit::{Claim, Teardown};
use super::{Engine, SHUTDOWN_GRACE};
use crate::error::Failure;

impl Engine {
    fn home_for(&self, home_dir: &str) -> HomeDir {
        #[cfg(windows)]
        if self.profile_controller.load(Ordering::Relaxed) {
            return HomeDir::unprivileged(home_dir);
        }
        HomeDir::new(home_dir)
    }
    /// Initializes (or switches) the engine's home directory, once the config commit in
    /// progress, if any, has finished. A caller that goes away before then leaves the home as it
    /// was.
    ///
    /// Requires the engine's Tokio runtime to stay alive until initialization finishes; runtime
    /// shutdown mid-switch is a process-exit path and surfaces as an `init switch task aborted`
    /// error without guaranteeing restoration of the previous active home.
    pub async fn init_async(
        self: &Arc<Self>,
        home_dir: &str,
        sdk_version: i32,
    ) -> Result<(), Failure> {
        self.init_with_home(self.home_for(home_dir), sdk_version)
            .await
    }

    /// `init_async` for a home whose access policy the caller chose.
    pub async fn init_with_home(
        self: &Arc<Self>,
        home: HomeDir,
        sdk_version: i32,
    ) -> Result<(), Failure> {
        self.lifetime.reopen_once_ended().await?;
        let state = self.state.clone().lock_owned().await;
        self.lifetime.reopen_queued()?;
        let engine = Arc::clone(self);
        self.own
            .spawn_independent(engine.run_init_switch(state, home, sdk_version))
            .await
            .map_err(|_| Failure::core("init switch task aborted"))?
    }

    pub(super) fn set_running(&self, running: bool) {
        self.running.store(running, Ordering::SeqCst);
        self.mitm.set_running(running);
    }

    /// Called by the work that applies a config, starts, stops or tears the engine down, once it
    /// has, so a host hears of it even when the request that asked for it has gone.
    pub fn observe_lifecycle(&self, observer: impl Fn() + Send + Sync + 'static) {
        *lock(&self.lifecycle_observer) = Some(Arc::new(observer));
    }

    pub(super) fn lifecycle_changed(&self) {
        let observer = lock(&self.lifecycle_observer).clone();
        if let Some(observer) = observer {
            observer();
        }
    }

    /// Ends the lifetime from the first poll: its tickets are refused and its pressure is
    /// cleared there. The teardown runs on a task of its own, so a caller that stops waiting,
    /// such as one bounded by a timeout at exit, leaves it to finish.
    pub async fn shutdown(self: &Arc<Self>) {
        match self.pressure.seal() {
            None => {}
            Some(Claim::Ours(teardown)) => {
                let engine = Arc::clone(self);
                let task = self
                    .own
                    .spawn_independent(async move { engine.teardown(teardown).await });
                if let Err(err) = task.await {
                    tracing::error!("[Engine] shutdown ended before its teardown finished: {err}");
                }
            }
            Some(Claim::Theirs) => {
                let owed = self.lifetime.left_owed().await;
                if owed {
                    tracing::error!("[Engine] the teardown this shutdown joined is still owed");
                }
            }
        }
    }

    pub(super) async fn teardown(&self, teardown: Teardown) {
        let mut state = self.state.lock().await;
        // Rebound to drop before the lock does: an unfinished teardown is owed before an init
        // can take the config.
        let teardown = teardown;
        self.watchdog.stop();
        self.shared.mesh.halt();
        self.set_running(false);
        self.mitm.shutdown().await;
        self.route.watch(false);
        self.listeners.stop_all(&self.own).await;
        self.tun.lock().await.close().await;
        if let Some(stopped) = self.dns_server.lock().await.take() {
            stopped.stop().await;
        }
        self.shared.mesh.drained().await;
        self.shared.geo.close();
        self.shared.rule_providers.store(None);
        if let Some(applied) = state.as_ref() {
            applied.stop.cancel();
        }
        self.set_applied(&mut state, None);
        *self.accepted.lock().await = None;
        self.warnings.store(Arc::default());
        self.shared.proxy_tasks.stop();
        self.table.close_all();
        self.shared.tunnel.set_status(TunnelStatus::Suspended);
        {
            let _seq = self.intent.lock().await;
            self.shared.tunnel.clear();
        }
        self.selected_file.close().await;
        self.tasks.close();
        if tokio::time::timeout(SHUTDOWN_GRACE, self.tasks.wait())
            .await
            .is_err()
        {
            tracing::warn!(
                "[Engine] {} background tasks still running {SHUTDOWN_GRACE:?} into shutdown",
                self.tasks.len()
            );
        }
        self.tasks.reopen();
        self.initialized.store(false, Ordering::SeqCst);
        self.lifecycle_changed();
        teardown.finish();
    }
}
