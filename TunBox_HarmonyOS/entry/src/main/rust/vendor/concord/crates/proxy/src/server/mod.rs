//! The protocol servers behind a profile's `listeners`, `ss-config` and `vmess-config`.

mod anytls;
mod certs;
mod flows;
mod front;
#[cfg(any(test, feature = "fuzzing"))]
pub mod fuzzing;
mod hysteria2;
mod inner;
mod jls;
mod mieru;
mod mux;
mod muxcool;
mod packets;
mod quic;
#[cfg(test)]
mod quic_testing;
mod reality;
mod realm;
#[cfg(test)]
mod replay_tests;
mod salt;
mod shadowquic;
mod shadowtls;
mod snell;
mod ss;
mod trojan;
mod tuic;
mod vless;
mod vmess;

use std::collections::HashMap;
use std::sync::Arc;

use concord_common::serve::{HANDSHAKE_TIMEOUT, OnUdp, Protocol, StreamService};
use concord_common::{BoxStream, ClockOffset, HostResolver, InboundKind, Tasks};
use concord_config::listener::{ListenerKind, SimpleObfsMode};
use concord_platform::HomeDir;
use concord_tls::TrustStore;
use concord_tls::server::{JlsReplays, RealityReplays, ServerTlsError};
use concord_transport::ObfsMode;
use tokio::io::BufReader;

use self::certs::TlsSetup;
use self::front::{AuthFront, Front, Fronted};
use self::mux::MuxServe;
use crate::BuildError;

/// Why a listener's server could not be built; the listener stays closed.
#[derive(Debug, thiserror::Error)]
pub enum ServerError {
    #[error("{0}")]
    Invalid(String),
    #[error(transparent)]
    Build(#[from] BuildError),
    #[error("{diagnostic_name}: {source}")]
    File {
        diagnostic_name: String,
        source: std::io::Error,
    },
    #[error(transparent)]
    Tls(#[from] ServerTlsError),
}

/// What a server needs beyond its definition: where relative certificate paths start, where
/// the watch on its certificate files runs, and what the listener of this name kept from
/// the servers it ran before.
pub struct ServerEnv<'a> {
    pub home: &'a Arc<HomeDir>,
    pub tasks: &'a Tasks,
    pub keep: &'a Keep,
    /// The table of the config in force, only read.
    pub installed: &'a Carried,
    /// The table of the config being built.
    pub carried: &'a mut Carried,
    /// The engine's clock, NTP corrected, as mihomo hands `ntp.Now` to its services.
    pub clock: &'a Arc<ClockOffset>,
    pub resolver: Option<&'a Arc<dyn HostResolver>>,
    pub trust: Option<&'a Arc<TrustStore>>,
}

impl ServerEnv<'_> {
    fn kept(&mut self) -> Arc<Kept> {
        self.carried.slot(self.keep).kept.clone()
    }
}

/// What a listener is kept under across reloads: its name, or the top-level key of a
/// default listener, which a listener named alike must not take.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Keep {
    Named(Arc<str>),
    Default(&'static str),
}

/// What each listener's server hands on to the one a reload builds in its place: the
/// requests and datagrams it has seen, so a reload reopens no replay, and a realm's sessions.
/// A config builds into a table of its own, which counts only once the config is installed.
#[derive(Default)]
pub struct Carried(HashMap<Keep, Slot>);

#[derive(Default)]
struct Slot {
    kept: Arc<Kept>,
    realm: realm::Kept,
}

#[derive(Default)]
struct Kept {
    vmess: Arc<vmess::AuthIds>,
    ss: Arc<ss::Kept>,
    snell_salts: Arc<salt::SaltFilter>,
    trojan_salts: Arc<salt::SaltFilter>,
    mieru: Arc<mieru::Replays>,
    self_signed: certs::SelfSigned,
    reality: Arc<RealityReplays>,
    jls: Arc<JlsReplays>,
}

impl Carried {
    fn slot(&mut self, keep: &Keep) -> &mut Slot {
        self.0.entry(keep.clone()).or_default()
    }

    /// Brings in the replays `installed` holds for a listener the config declares, which
    /// outlive a server that cannot be built for it.
    pub fn declare(&mut self, installed: &Carried, keep: &Keep) {
        if let Some(slot) = installed.0.get(keep) {
            self.slot(keep).kept = slot.kept.clone();
        }
    }

    /// A slot that may take over the realm core `keep` serves here.
    fn realm(&self, keep: &Keep) -> realm::Kept {
        self.0
            .get(keep)
            .map(|slot| slot.realm.clone())
            .unwrap_or_default()
    }

    /// Ends the realm sessions held here that `next`, the table replacing this one, does not
    /// take over.
    pub fn retire_untaken(&self, next: &Carried) {
        for (keep, old) in &self.0 {
            old.realm
                .retire_unless(next.0.get(keep).map(|slot| &slot.realm));
        }
    }

    #[cfg(any(test, feature = "testing"))]
    pub fn replays(&self, keep: &Keep) -> Option<Arc<dyn std::any::Any + Send + Sync>> {
        Some(self.0.get(keep)?.kept.clone())
    }

    #[cfg(test)]
    fn of(&mut self, keep: &Keep) -> Arc<Kept> {
        self.slot(keep).kept.clone()
    }
}

/// The server for a listener this crate serves, `None` for one it does not.
pub fn build(
    kind: &ListenerKind,
    env: &mut ServerEnv<'_>,
) -> Result<Option<Protocol>, ServerError> {
    let (kind, stream) = match kind {
        ListenerKind::Trojan(server) => {
            let front = Front::build(&server.security, &server.carriers, env)?;
            let kept = env.kept();
            let conn = trojan::Trojan::new(&server.users)
                .with_ss(server.ss.as_ref(), &kept.trojan_salts)?
                .with_mux(MuxServe::new(&server.mux));
            (InboundKind::Trojan, Fronted::service(front, conn))
        }
        ListenerKind::Vless(server) => {
            let front = Front::build(&server.security, &server.carriers, env)?;
            let conn = vless::Vless::new(&server.users)
                .with_decryption(server.decryption.as_deref())?
                .with_mux(MuxServe::new(&server.mux));
            (InboundKind::Vless, Fronted::service(front, conn))
        }
        ListenerKind::AnyTls(server) => {
            let front = Front::build(&server.security, &Default::default(), env)?;
            (
                InboundKind::AnyTls,
                Fronted::service(front, anytls::AnyTls::new(server)?),
            )
        }
        ListenerKind::Vmess(server) => {
            let front = Front::build(&server.security, &server.carriers, env)?;
            let conn =
                vmess::Vmess::new(&server.users, env.kept().vmess.clone(), env.clock.clone())
                    .with_mux(MuxServe::new(&server.mux));
            (InboundKind::Vmess, Fronted::service(front, conn))
        }
        ListenerKind::Shadowsocks(server) => {
            let kept = env.kept();
            let service = ss::build(server, &kept.ss, env.clock)?;
            let udp = server
                .udp
                .then(|| OnUdp::Datagram(Arc::new(ss::SsDatagrams(service.clone()))));
            let stream: Arc<dyn StreamService> = match server
                .security
                .as_ref()
                .map(|def| AuthFront::new(def, env))
                .transpose()?
            {
                Some(front) => Arc::new(ss::Shadowed(front, service)),
                None => service,
            };
            return Ok(Some(Protocol {
                kind: InboundKind::Shadowsocks,
                stream: Some(stream),
                udp,
            }));
        }
        ListenerKind::Snell(server) => {
            let kept = env.kept();
            let front = server
                .security
                .as_ref()
                .map(|def| AuthFront::new(def, env))
                .transpose()?;
            let service: Arc<dyn StreamService> = snell::build(server, &kept.snell_salts, front)?;
            (InboundKind::Snell, service)
        }
        ListenerKind::Tuic(server) => {
            let kept = env.kept();
            let tls = TlsSetup::new(&server.tls, &kept.self_signed, env)?;
            return Ok(Some(quic_protocol(
                InboundKind::Tuic,
                tuic::Tuic::new(server, tls)?,
            )));
        }
        ListenerKind::Hysteria2(server) => {
            let kept = env.kept();
            let tls = TlsSetup::new(&server.tls, &kept.self_signed, env)?;
            return Ok(Some(quic_protocol(
                InboundKind::Hysteria2,
                hysteria2::Hysteria2::new(server, tls, env)?,
            )));
        }
        ListenerKind::Hysteria2Realm(server) => {
            let mut realm = env.installed.realm(env.keep);
            let service: Arc<dyn StreamService> = realm::Realm::new(server, &mut realm, env)?;
            env.carried.slot(env.keep).realm = realm;
            (InboundKind::Hysteria2Realm, service)
        }
        ListenerKind::Mieru(server) => {
            let kept = env.kept();
            return Ok(Some(mieru::build(server, &kept.mieru)?));
        }
        ListenerKind::ShadowQuic(server) => {
            let kept = env.kept();
            let service = shadowquic::ShadowQuic::new(server, kept.jls.clone())?;
            return Ok(Some(quic_protocol(InboundKind::ShadowQuic, service)));
        }
        _ => return Ok(None),
    };
    Ok(Some(Protocol {
        kind,
        stream: Some(stream),
        udp: None,
    }))
}

fn quic_protocol<S: quic::QuicServer>(kind: InboundKind, service: S) -> Protocol {
    Protocol {
        kind,
        stream: None,
        udp: Some(OnUdp::Endpoint(quic::endpoint(service))),
    }
}

/// What a request header read through a buffer left unread, put back in front of the
/// stream.
fn unread(buffered: BufReader<BoxStream>) -> BoxStream {
    let ahead = buffered.buffer().to_vec();
    let stream = buffered.into_inner();
    if ahead.is_empty() {
        stream
    } else {
        Box::new(concord_common::PeekedStream::new(ahead, stream))
    }
}

/// A request's user as `IN-USER` matches it; a nameless one matches none.
fn user(name: &str) -> Option<Arc<str>> {
    (!name.is_empty()).then(|| Arc::from(name))
}

fn obfs_mode(mode: SimpleObfsMode) -> ObfsMode {
    match mode {
        SimpleObfsMode::Http => ObfsMode::Http,
        SimpleObfsMode::Tls => ObfsMode::Tls,
    }
}

/// Bounds reading a request header, as the listener bounds the front.
async fn bounded<T>(work: impl std::future::Future<Output = Option<T>>) -> Option<T> {
    tokio::time::timeout(HANDSHAKE_TIMEOUT, work)
        .await
        .ok()
        .flatten()
}

#[cfg(test)]
fn spawn_udp(
    serve: concord_common::serve::UdpServe,
    tasks: &Tasks,
) -> concord_common::serve::ServeFuture {
    let (run, released) = serve.into_parts();
    let task = tasks.spawn(run);
    Box::pin(async move {
        let _ = task.await;
        if let Some(released) = released {
            let _ = released.await;
        }
    })
}

#[cfg(test)]
mod carried_tests {
    use super::*;

    #[test]
    fn only_an_installed_config_adds_or_drops_a_listener_name() {
        let named = |name: &str| Keep::Named(name.into());
        let mut installed = Carried::default();
        let mut first = Carried::default();
        first.of(&named("a"));
        let replays = first.of(&named("b"));
        installed.retire_untaken(&first);
        installed = first;

        let mut dropped = Carried::default();
        dropped.of(&named("c"));
        drop(dropped);
        assert!(installed.replays(&named("c")).is_none());
        assert!(installed.replays(&named("a")).is_some());

        let mut renamed = Carried::default();
        renamed.declare(&installed, &named("b"));
        renamed.declare(&installed, &named("d"));
        installed.retire_untaken(&renamed);
        installed = renamed;

        assert!(installed.replays(&named("a")).is_none());
        assert!(installed.replays(&named("d")).is_none());
        assert!(Arc::ptr_eq(&installed.of(&named("b")), &replays));
    }
}
