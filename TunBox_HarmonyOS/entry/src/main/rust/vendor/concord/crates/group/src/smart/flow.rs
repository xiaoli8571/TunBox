use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use super::{Actions, SmartState, Stamp};

#[derive(Clone, Copy, Debug)]
pub struct FlowEnd {
    pub download: u64,
    /// The remote side reached EOF or an error first; `None` when unknown.
    pub remote_first: Option<bool>,
    pub cancelled: bool,
    /// The flow ended on an error from the outbound's stream while the client's side was open, after being
    /// relayed this long.
    pub remote_failed: Option<Duration>,
}

/// One TCP flow through a smart group. After its first call each of `on_upload` and `on_download` is one
/// relaxed atomic load.
pub struct FlowTap {
    state: Arc<SmartState>,
    id: u64,
    node: Arc<str>,
    site: Arc<str>,
    pub(super) tls: bool,
    uploaded: AtomicBool,
    answered: AtomicBool,
    upload_at: OnceLock<Stamp>,
    done: bool,
}

pub(crate) struct FlowRef<'a> {
    pub id: u64,
    pub node: &'a Arc<str>,
    pub site: &'a Arc<str>,
    pub tls: bool,
    pub upload_at: Option<Stamp>,
}

impl FlowTap {
    pub(super) fn new(
        state: Arc<SmartState>,
        id: u64,
        node: Arc<str>,
        site: Arc<str>,
        tls: bool,
    ) -> FlowTap {
        FlowTap {
            state,
            id,
            node,
            site,
            tls,
            uploaded: AtomicBool::new(false),
            answered: AtomicBool::new(false),
            upload_at: OnceLock::new(),
            done: false,
        }
    }

    pub(super) fn dial_succeeded(&self, now: Stamp, elapsed: Duration) -> bool {
        self.state
            .dial_succeeded(now, &self.node, Some((&self.site, self.id)), elapsed)
    }

    pub fn on_upload(&self) {
        if self.uploaded.load(Ordering::Relaxed) {
            return;
        }
        self.first_upload();
    }

    /// What the first call of a flow asks the group to do; `None` after it.
    pub fn on_download(&self) -> Option<Actions> {
        if self.answered.load(Ordering::Relaxed) {
            return None;
        }
        self.first_download(self.upload_at.get())
    }

    pub(super) fn on_reported_download(&self) -> Option<Actions> {
        if self.answered.load(Ordering::Relaxed) {
            return None;
        }
        self.first_download(None)
    }

    #[cold]
    fn first_upload(&self) {
        if self.uploaded.swap(true, Ordering::Relaxed) {
            return;
        }
        let now = Stamp::now();
        let _ = self.upload_at.set(now);
        if self.tls {
            self.state.flow_uploaded(&self.flow(), now);
        }
    }

    #[cold]
    fn first_download(&self, uploaded: Option<&Stamp>) -> Option<Actions> {
        if self.answered.swap(true, Ordering::Relaxed) {
            return None;
        }
        let now = Stamp::now();
        let elapsed = uploaded.map(|at| now.since(at));
        Some(self.state.flow_answered(&self.flow(), now, elapsed))
    }

    pub fn finish(mut self, end: FlowEnd) -> Actions {
        self.done = true;
        self.end(&end)
    }

    fn end(&self, end: &FlowEnd) -> Actions {
        let answered = self.answered.load(Ordering::Relaxed);
        self.state
            .flow_ended(&self.flow(), Stamp::now(), answered, end)
    }

    fn flow(&self) -> FlowRef<'_> {
        FlowRef {
            id: self.id,
            node: &self.node,
            site: &self.site,
            tls: self.tls,
            upload_at: self.upload_at.get().copied(),
        }
    }
}

impl Drop for FlowTap {
    fn drop(&mut self) {
        if self.done || !*self.uploaded.get_mut() {
            return;
        }
        let actions = self.end(&FlowEnd {
            download: 0,
            remote_first: None,
            cancelled: true,
            remote_failed: None,
        });
        self.state.stash(actions);
    }
}
