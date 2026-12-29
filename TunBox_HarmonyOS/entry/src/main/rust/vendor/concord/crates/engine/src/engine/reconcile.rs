use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use concord_common::BoxStream;
use concord_common::sync::lock;
use concord_group::Outbounds;
use concord_inbound::{ListenSpec, TlsDialer, TlsFuture};
use concord_tls::{TlsConnector, TlsOptions, TrustStore};

use super::Engine;
use crate::LifeTicket;
use crate::TunOwner;
use crate::apply::{Applied, listen_spec};
use crate::dns_server::DnsServer;
use crate::error::Failure;
use crate::faults::{Service, ServiceFault};
use crate::ntp::{self, NtpSettings};

/// HTTP/1.1 client TLS dialer bound to one installed configuration's `TrustStore`.
pub(super) struct InboundTls(Arc<TlsConnector>);

impl InboundTls {
    pub(super) fn from_trust(trust: Arc<TrustStore>) -> Option<Arc<dyn TlsDialer>> {
        match TlsConnector::new(TlsOptions::default(), trust) {
            Ok(connector) => Some(Arc::new(Self(Arc::new(connector)))),
            Err(err) => {
                tracing::error!(
                    "inbound TLS connector unavailable for installed trust store: {err}"
                );
                None
            }
        }
    }
}

impl TlsDialer for InboundTls {
    fn connect(&self, stream: BoxStream, server_name: String) -> TlsFuture {
        let connector = self.0.clone();
        Box::pin(async move {
            Ok(Box::new(connector.connect(stream, &server_name).await?) as BoxStream)
        })
    }
}

impl Engine {
    /// `dns.listen` follows the applied config, not the run: it is open before the first health
    /// check or provider load, which may resolve through it.
    pub(super) async fn sync_dns_server(
        &self,
        applied: &Applied,
        runtime: &Arc<concord_tunnel::Runtime>,
    ) {
        let mut server = self.dns_server.lock().await;
        let (address, mark) = (applied.dns_listen.as_str(), applied.dns_listen_mark);
        if let Some(running) = server.as_ref() {
            if running.address() == address && running.mark() == mark {
                running.set_config(runtime.clone());
                return;
            }
            if let Some(stopped) = server.take() {
                stopped.stop().await;
            }
        }
        self.faults.set_dns(None);
        if address.is_empty() {
            return;
        }
        match DnsServer::start(
            address,
            mark,
            runtime.clone(),
            &self.own,
            self.shared.dns_endpoint.clone(),
        ) {
            Ok(started) => {
                tracing::info!("DNS server listening at: {address}");
                *server = Some(started);
            }
            Err(err) => {
                let message = format!("Start DNS server error: {err}");
                tracing::error!("{message}");
                self.faults.set_dns(Some(ServiceFault {
                    service: Service::Dns,
                    address: address.to_string(),
                    kind: err.kind(),
                    message,
                }));
            }
        }
    }

    /// What the listeners take of `applied`, with the host's loopback credential.
    fn listen_spec_of(&self, applied: &Applied) -> ListenSpec {
        ListenSpec {
            host_credential: lock(&self.host_credential).clone(),
            ..listen_spec(&applied.general)
        }
    }

    /// `updateListeners`: nothing happens until the host has asked the core to run.
    pub(super) async fn reconcile_listeners(&self, applied: &Applied) {
        self.hand_over_listeners(applied).await;
        if self.running.load(Ordering::SeqCst) && self.shared.host.tun == TunOwner::Core {
            self.reconcile_tun(applied).await;
        }
    }

    /// Moves the proxy listeners to what `applied` asks for, once the host has asked the core to
    /// run: the ports it drops stop admitting before what it admits is in force on the rest.
    pub(super) async fn hand_over_listeners(&self, applied: &Applied) {
        if !self.running.load(Ordering::SeqCst) {
            return;
        }
        let spec = self.listen_spec_of(applied);
        let handler = Arc::new(self.shared.tunnel.clone());
        let errors = self
            .listeners
            .reconcile_with(
                &spec,
                applied.inbounds.listeners.clone(),
                handler,
                applied.inbound_tls.clone(),
                self.shared.proxy_tasks.tasks(),
            )
            .await;
        for error in &errors {
            tracing::error!("{error}");
        }
        let failed = errors.iter().map(|error| {
            ServiceFault::listener(
                &error.id,
                error.addr.clone(),
                error.source.kind(),
                error.to_string(),
            )
        });
        self.faults.set_listeners(
            failed
                .chain(applied.inbounds.unbuilt.iter().cloned())
                .collect(),
        );
    }

    pub(super) async fn plan_mesh_for_setup(
        &self,
        applied: &Applied,
    ) -> Result<concord_mesh::MeshPlan, concord_mesh::Stale> {
        let goal = match applied.mesh.clone() {
            None => concord_mesh::ReconcileGoal::Clear,
            Some(spec) if self.is_running() => concord_mesh::ReconcileGoal::EnsureRunning(spec),
            Some(spec) => concord_mesh::ReconcileGoal::ConfigureStopped(spec),
        };
        let plan = self.shared.mesh.prepare(goal).await?;
        Ok(plan.with_inbound(concord_mesh::Inbound {
            ports: applied.peer_ports.clone(),
            handler: self.shared.peer_handler.clone(),
        }))
    }

    pub(super) fn apply_mesh(plan: concord_mesh::MeshPlan) {
        if let concord_mesh::Committed::AppliedWithFault(reason) = plan.apply() {
            tracing::error!("[Tailscale] mesh config committed, its node did not: {reason}");
        }
    }

    /// Refused, with a warning, when the engine is not in a lifetime that admits it.
    pub async fn start_listeners(self: &Arc<Self>) {
        let started = match self.life_ticket() {
            Ok(ticket) => self.start_listeners_with(ticket).await,
            Err(err) => Err(err),
        };
        if let Err(err) = started {
            tracing::warn!("start listeners: {err}");
        }
    }

    pub async fn start_listeners_with(self: &Arc<Self>, ticket: LifeTicket) -> Result<(), Failure> {
        let state = self.admitted(ticket).await?;
        let engine = Arc::clone(self);
        self.hand_over(async move {
            engine.start_admitted(&state).await;
            Ok(())
        })
        .await
    }

    pub(super) async fn start_admitted(&self, state: &Option<Applied>) {
        self.set_running(true);
        if let Some(applied) = state.as_ref() {
            if applied.mesh.is_some() {
                let _ = self
                    .shared
                    .mesh
                    .reconcile(concord_mesh::ReconcileGoal::StartCurrent)
                    .await;
            } else {
                let _ = self
                    .shared
                    .mesh
                    .reconcile(concord_mesh::ReconcileGoal::Clear)
                    .await;
            }
            self.reconcile_listeners(applied).await;
            self.sync_watchdog(applied);
        }
        self.reset_resolver_connections();
        self.route.reset(self.is_running());
        self.lifecycle_changed();
    }

    pub async fn stop_listeners_with(self: &Arc<Self>, ticket: LifeTicket) -> Result<(), Failure> {
        let state = self.admitted(ticket).await?;
        let engine = Arc::clone(self);
        self.hand_over(async move {
            engine.stop_admitted().await;
            drop(state);
            Ok(())
        })
        .await
    }

    /// The caller holds `state`.
    pub(super) async fn stop_admitted(&self) {
        self.watchdog.stop();
        self.shared.mesh.halt();
        self.set_running(false);
        self.listeners.stop_all(&self.own).await;
        self.faults.set_listeners(Vec::new());
        if self.shared.host.tun == TunOwner::Core {
            self.tun.lock().await.close().await;
            self.faults.set_tun(None);
        }
        self.reset_resolver_connections();
        self.route.reset(self.is_running());
        self.shared.mesh.drained().await;
        self.lifecycle_changed();
    }

    pub(super) fn start_ntp(&self, applied: &Applied, outbounds: &Outbounds) {
        let ntp = &applied.ntp;
        if !ntp.enable || ntp.server.is_empty() || ntp.interval == 0 {
            return;
        }
        let mut write_to_system = ntp.write_to_system;
        if write_to_system && !self.shared.host.can_set_clock {
            tracing::warn!(
                "ntp write-to-system ignored: {} does not let apps set the system time",
                self.shared.host.platform.name()
            );
            write_to_system = false;
        }
        ntp::start(
            &self.own,
            NtpSettings {
                server: ntp.server.clone(),
                port: ntp.port,
                interval: Duration::from_secs(u64::from(ntp.interval) * 60),
                dialer_proxy: ntp.dialer_proxy.clone(),
                write_to_system,
            },
            outbounds.env(),
            self.shared.clock.clone(),
            applied.stop.clone(),
        );
    }
}
