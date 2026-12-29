use std::io;
use std::sync::{Arc, Mutex};

use concord_common::sync::lock;
use concord_inbound::{ListenerId, ListenerKind};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Service {
    Mixed,
    Http,
    Socks,
    Redir,
    TProxy,
    Tun,
    Dns,
    Mesh,
    /// A profile's listener, by its name or the top-level key that opens it; a tunnel has
    /// neither, and the name is empty.
    Listener(Arc<str>),
}

/// A service that failed to start or stopped unexpectedly.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServiceFault {
    pub service: Service,
    pub address: String,
    pub kind: io::ErrorKind,
    pub message: String,
}

impl ServiceFault {
    /// mihomo only logs a profile listener that does not start (`listener/listener.go:640`
    /// at `3c0d10a5`); the host is told of it too, since its user sees faults and not the log.
    pub(crate) fn listener(
        id: &ListenerId,
        address: String,
        kind: io::ErrorKind,
        message: String,
    ) -> Self {
        let service = match id {
            ListenerId::Global(ListenerKind::Mixed) => Service::Mixed,
            ListenerId::Global(ListenerKind::Http) => Service::Http,
            ListenerId::Global(ListenerKind::Socks) => Service::Socks,
            ListenerId::Global(ListenerKind::Redir) => Service::Redir,
            ListenerId::Global(ListenerKind::TProxy) => Service::TProxy,
            ListenerId::Named(name) => Service::Listener(name.clone()),
            ListenerId::Default(key) => Service::Listener(Arc::from(*key)),
            ListenerId::Tunnel(_) => Service::Listener(Arc::from("")),
        };
        ServiceFault {
            service,
            address,
            kind,
            message,
        }
    }

    pub(crate) fn mesh(reason: String) -> Self {
        ServiceFault {
            service: Service::Mesh,
            address: String::new(),
            kind: io::ErrorKind::Other,
            message: reason,
        }
    }
}

#[derive(Default)]
struct Slots {
    listeners: Vec<ServiceFault>,
    tun: Option<ServiceFault>,
    dns: Option<ServiceFault>,
}

/// Each slot holds the outcome of the last attempt, so a later success clears it.
#[derive(Default)]
pub(crate) struct Faults(Mutex<Slots>);

impl Faults {
    fn with<T>(&self, f: impl FnOnce(&mut Slots) -> T) -> T {
        f(&mut lock(&self.0))
    }

    pub fn set_listeners(&self, faults: Vec<ServiceFault>) {
        self.with(|slots| slots.listeners = faults);
    }

    pub fn set_tun(&self, fault: Option<ServiceFault>) {
        self.with(|slots| slots.tun = fault);
    }

    pub fn set_dns(&self, fault: Option<ServiceFault>) {
        self.with(|slots| slots.dns = fault);
    }

    pub fn tun(&self) -> Option<ServiceFault> {
        self.with(|slots| slots.tun.clone())
    }

    pub fn list(&self) -> Vec<ServiceFault> {
        self.with(|slots| {
            slots
                .listeners
                .iter()
                .chain(&slots.tun)
                .chain(&slots.dns)
                .cloned()
                .collect()
        })
    }
}
