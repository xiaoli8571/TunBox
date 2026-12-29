use std::sync::Arc;

use concord_common::pressure::MemoryPressure;
use concord_common::stream_buffer::StreamBuffer;
use concord_common::{PacketBuf, Tasks};
use concord_tunnel::{ConnTable, Tunnel};

use super::arbiter::PressureArbiter;
use super::{TickOutcome, TriggerAction};
use crate::engine::Engine;

pub(crate) fn release_shared_pools() {
    PacketBuf::release_shared();
    StreamBuffer::release_shared();
    concord_tun::trim_pools();
}

pub(super) struct EngineWatchdogHost {
    pub(super) table: Arc<ConnTable>,
    pub(super) tunnel: Tunnel,
    pub(super) pressure: Arc<PressureArbiter>,
    pub(super) tasks: Tasks,
}

impl EngineWatchdogHost {
    pub(super) fn apply_outcome(&self, outcome: TickOutcome) {
        if matches!(outcome.trigger, Some(TriggerAction::Enforce(_))) {
            self.table.close_all();
            if let Some(runtime) = self.tunnel.runtime() {
                runtime.outbounds.reset_sessions();
                runtime.dns.reset_connections_and_clear_cache();
            }
        }

        let purge = outcome.trigger.is_some() || outcome.idle_release;
        let armed = outcome.pressure == MemoryPressure::Warning
            && outcome.prev_pressure != outcome.pressure;
        if purge || armed {
            release_shared_pools();
        }
        if purge {
            self.tasks
                .spawn_blocking(concord_platform::release_free_memory);
        }
    }
}

impl Drop for Engine {
    fn drop(&mut self) {
        self.watchdog.stop();
        self.pressure.clear();
    }
}

impl Engine {
    pub fn release_memory(&self) {
        release_shared_pools();
        concord_platform::release_free_memory();
    }

    pub fn set_pressure(&self, level: i32) {
        self.pressure.set_host_with_actions(level, || {
            release_shared_pools();
            self.own
                .spawn_blocking(concord_platform::release_free_memory);
            self.watchdog.notify_external_pressure();
        });
    }
}
