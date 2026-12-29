use std::io;
use std::sync::Arc;
use std::time::Duration;

use concord_common::mesh::{CONTROL_TIMEOUT, MeshControl, timeout_ms};
use concord_proto::types::*;
use concord_proto::{ApiError, ErrorData};

use super::Control;
use crate::convert;
use crate::stream::Subscription;
use crate::watch as streams;

fn map_control_err(target: impl Into<String>, after: Option<u64>, err: io::Error) -> ApiError {
    match err.kind() {
        io::ErrorKind::TimedOut => ApiError::new(ErrorData::Timeout { after }, err.to_string()),
        _ => ApiError::unavailable(target, err.to_string()),
    }
}

/// One network's controller, bound to its protocol identity and the target its errors name.
pub(crate) struct MeshBinding {
    network: MeshNetwork,
    pub(crate) control: Arc<dyn MeshControl>,
    target: &'static str,
}

impl MeshBinding {
    pub(crate) async fn status(&self) -> MeshStatus {
        convert::mesh_status(self.network, self.control.status().await)
    }
}

impl Control {
    fn mesh(&self, network: MeshNetwork) -> MeshBinding {
        let (control, target) = match network {
            MeshNetwork::Tailscale => (self.mesh.clone(), "mesh.tailscale"),
        };
        MeshBinding {
            network,
            control,
            target,
        }
    }

    pub(super) async fn mesh_status(&self, params: MeshParams) -> Result<MeshStatus, ApiError> {
        Ok(self.mesh(params.network).status().await)
    }

    pub(super) async fn mesh_watch(
        &self,
        params: MeshWatchParams,
    ) -> Result<Subscription<MeshStatus, MeshStatus>, ApiError> {
        Ok(streams::mesh(self.mesh(params.network)).await)
    }

    pub(super) async fn mesh_set_exit_node(
        &self,
        params: MeshExitNodeParams,
    ) -> Result<Empty, ApiError> {
        if self.host_owned() {
            return Err(ApiError::unsupported_capability(
                "exit_node_live",
                "the host sets the exit node with the config it applies",
            ));
        }
        let mesh = self.mesh(params.network);
        mesh.control
            .set_exit_node(&params.exit_node)
            .await
            .map_err(|err| map_control_err(mesh.target, None, err))?;
        Ok(Empty {})
    }

    pub(super) async fn mesh_logout(&self, params: MeshParams) -> Result<Empty, ApiError> {
        let mesh = self.mesh(params.network);
        mesh.control
            .logout()
            .await
            .map_err(|err| map_control_err(mesh.target, None, err))?;
        Ok(Empty {})
    }

    pub(super) async fn mesh_login(&self, params: MeshParams) -> Result<Empty, ApiError> {
        let mesh = self.mesh(params.network);
        mesh.control.login().await.map_err(|err| match err.kind() {
            io::ErrorKind::Unsupported => {
                ApiError::unsupported_capability(mesh.target, err.to_string())
            }
            _ => map_control_err(mesh.target, None, err),
        })?;
        Ok(Empty {})
    }

    pub(super) async fn mesh_ping(
        &self,
        params: MeshPingParams,
    ) -> Result<MeshPingResult, ApiError> {
        let peer = params
            .addr
            .parse()
            .map_err(|_| ApiError::invalid_field("addr", "not an IP address"))?;
        if params.timeout_ms == 0 {
            return Err(ApiError::invalid_field("timeoutMs", "must be positive"));
        }
        let patience = Duration::from_millis(u64::from(params.timeout_ms)).min(CONTROL_TIMEOUT);
        let deadline = tokio::time::Instant::now() + patience;
        self.mesh(params.network)
            .control
            .ping(peer, deadline)
            .await
            .map(convert::mesh_ping)
            .map_err(|err| map_control_err(params.addr, Some(timeout_ms(patience)), err))
    }
}

#[cfg(test)]
mod tests {
    use std::io;
    use std::net::IpAddr;
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use async_trait::async_trait;
    use concord_common::mesh::{self as core, MeshControl};
    use concord_common::sync::lock;
    use concord_engine::{Engine, EngineConfig};
    use concord_platform::NativePlatform;
    use concord_proto::ErrorData;
    use concord_proto::types::*;
    use futures_util::{FutureExt, StreamExt};
    use tokio::sync::watch;
    use tokio::time::timeout;

    use crate::{Control, ControlOptions, Delivery, EventBus};

    const TAILSCALE: MeshParams = MeshParams {
        network: MeshNetwork::Tailscale,
    };

    fn watching() -> MeshWatchParams {
        MeshWatchParams {
            network: MeshNetwork::Tailscale,
            watch: WatchOptions::default(),
        }
    }

    struct Tailnet {
        status: Mutex<core::MeshStatus>,
        changes: watch::Sender<u64>,
        asked: Mutex<Vec<String>>,
    }

    impl Tailnet {
        fn waiting_for_login() -> Arc<Tailnet> {
            Arc::new(Tailnet {
                status: Mutex::new(core::MeshStatus {
                    state: core::MeshState::NeedsLogin,
                    login: core::MeshLogin::Ready("https://login.example/a".into()),
                    ..Default::default()
                }),
                changes: watch::Sender::new(0),
                asked: Mutex::default(),
            })
        }

        fn logged_in(&self) {
            *lock(&self.status) = core::MeshStatus {
                state: core::MeshState::Running,
                network: "example.com".into(),
                exit_node: "b".into(),
                peers: vec![core::MeshPeer {
                    id: "b".into(),
                    name: "router".into(),
                    addrs: vec!["100.64.0.3".parse().unwrap()],
                    exit_option: true,
                    last_seen: 1_796_212_800_000,
                    rx: 7,
                    tx: 9,
                    ..Default::default()
                }],
                ..Default::default()
            };
            self.changes.send_modify(|version| *version += 1);
        }

        fn stopped(&self) {
            *lock(&self.status) = core::MeshStatus {
                state: core::MeshState::Stopped,
                ..Default::default()
            };
            self.changes.send_modify(|version| *version += 1);
        }

        fn bump_without_change(&self) {
            self.changes.send_modify(|version| *version += 1);
        }
    }

    #[async_trait]
    impl MeshControl for Tailnet {
        async fn status(&self) -> core::MeshStatus {
            lock(&self.status).clone()
        }

        fn changes(&self) -> watch::Receiver<u64> {
            self.changes.subscribe()
        }

        async fn set_exit_node(&self, exit_node: &str) -> io::Result<()> {
            if exit_node == "timeout" {
                return Err(io::Error::from(io::ErrorKind::TimedOut));
            }
            lock(&self.asked).push(format!("exit {exit_node}"));
            Ok(())
        }

        async fn logout(&self) -> io::Result<()> {
            Err(io::Error::other("the node is gone"))
        }

        async fn login(&self) -> io::Result<()> {
            if lock(&self.status).state != core::MeshState::NeedsLogin {
                return Err(io::Error::from(io::ErrorKind::NotConnected));
            }
            lock(&self.asked).push("login".into());
            Ok(())
        }

        async fn ping(
            &self,
            peer: IpAddr,
            deadline: tokio::time::Instant,
        ) -> io::Result<core::MeshPing> {
            let left = deadline.saturating_duration_since(tokio::time::Instant::now());
            assert!(
                left <= core::CONTROL_TIMEOUT + Duration::from_secs(1),
                "ping deadline must already be clamped at API boundary, got {left:?}"
            );
            if peer == "100.64.0.99".parse::<IpAddr>().unwrap() {
                return Err(io::Error::from(io::ErrorKind::TimedOut));
            }
            lock(&self.asked).push(format!("ping {peer} {}ms", left.as_millis() > 0));
            Ok(core::MeshPing {
                latency: Duration::from_micros(1500),
                path: core::MeshPath::Relay("fra".into()),
            })
        }
    }

    fn control_with(tailnet: Arc<dyn MeshControl>) -> Arc<Control> {
        control_owning(tailnet, false)
    }

    fn control_owning(tailnet: Arc<dyn MeshControl>, profile_controller: bool) -> Arc<Control> {
        let bus = EventBus::new();
        let engine = Engine::new(EngineConfig {
            sink: bus.clone(),
            host: concord_engine::HostProfile::native(),
            platform: Arc::new(NativePlatform::new()),
        });
        let options = ControlOptions {
            profile_controller,
            ..ControlOptions::default()
        };
        Control::with_mesh(engine, tailnet, bus, options)
    }

    #[tokio::test]
    async fn a_watch_starts_with_the_login_link_and_streams_running_and_stopped() {
        let tailnet = Tailnet::waiting_for_login();
        let control = control_with(tailnet.clone());

        let mut sub = control.mesh_watch(watching()).await.unwrap();
        let initial = sub.snapshot.unwrap();
        assert_eq!(initial.state, MeshState::NeedsLogin);
        assert_eq!(
            initial.login,
            MeshLogin::Ready {
                url: "https://login.example/a".into()
            }
        );

        tailnet.logged_in();
        let Delivery::Event { data: next, .. } = timeout(Duration::from_secs(2), sub.events.next())
            .await
            .unwrap()
            .unwrap()
        else {
            panic!("expected mesh status event");
        };
        assert_eq!(next.state, MeshState::Running);
        assert_eq!(next.name, "example.com");
        assert_eq!(next.exit_node, "b");
        assert_eq!(next.peers.len(), 1);
        assert_eq!(next.peers[0].last_seen, 1_796_212_800_000);
        assert_eq!((next.peers[0].rx, next.peers[0].tx), (7, 9));

        tailnet.bump_without_change();
        assert!(
            sub.events.next().now_or_never().is_none(),
            "duplicate mesh status bump must be suppressed"
        );
        tailnet.bump_without_change();
        assert!(
            sub.events.next().now_or_never().is_none(),
            "repeated duplicate mesh status bump must be suppressed"
        );
        tailnet.stopped();
        let Delivery::Event { data: stopped, .. } =
            timeout(Duration::from_secs(2), sub.events.next())
                .await
                .unwrap()
                .unwrap()
        else {
            panic!("expected stopped mesh status event");
        };
        assert_eq!(stopped.state, MeshState::Stopped);
    }

    /// A network that joins with a key and has nothing to log in to.
    struct Keyed;

    #[async_trait]
    impl MeshControl for Keyed {
        async fn status(&self) -> core::MeshStatus {
            core::MeshStatus::default()
        }

        fn changes(&self) -> watch::Receiver<u64> {
            watch::Sender::new(0).subscribe()
        }

        async fn set_exit_node(&self, _: &str) -> io::Result<()> {
            Err(io::ErrorKind::Unsupported.into())
        }

        async fn logout(&self) -> io::Result<()> {
            Err(io::ErrorKind::Unsupported.into())
        }

        async fn ping(&self, _: IpAddr, _: tokio::time::Instant) -> io::Result<core::MeshPing> {
            Err(io::ErrorKind::Unsupported.into())
        }
    }

    #[tokio::test]
    async fn a_failed_ping_names_the_peer_as_an_unavailable_target() {
        let err = control_with(Arc::new(Keyed))
            .mesh_ping(MeshPingParams {
                network: MeshNetwork::Tailscale,
                addr: "100.64.0.3".into(),
                timeout_ms: 2500,
            })
            .await
            .unwrap_err();
        assert!(
            matches!(err.data, ErrorData::Unavailable { target } if target.as_deref() == Some("100.64.0.3"))
        );
    }

    #[tokio::test]
    async fn under_a_host_the_exit_node_changes_only_with_an_apply() {
        let tailnet = Tailnet::waiting_for_login();
        let err = control_with(tailnet.clone())
            .mesh_set_exit_node(MeshExitNodeParams {
                network: MeshNetwork::Tailscale,
                exit_node: "b".into(),
            })
            .await
            .unwrap_err();
        assert!(
            matches!(&err.data, ErrorData::Unsupported { capability: Some(capability), .. } if capability == "exit_node_live"),
            "{err:?}"
        );
        assert!(lock(&tailnet.asked).is_empty());
    }

    #[tokio::test]
    async fn a_failed_exit_change_reports_the_network_unavailable() {
        let err = control_owning(Arc::new(Keyed), true)
            .mesh_set_exit_node(MeshExitNodeParams {
                network: MeshNetwork::Tailscale,
                exit_node: "auto:any".into(),
            })
            .await
            .unwrap_err();
        assert!(
            matches!(err.data, ErrorData::Unavailable { target } if target.as_deref() == Some("mesh.tailscale"))
        );
    }

    #[tokio::test]
    async fn a_failed_logout_reports_the_network_unavailable() {
        let err = control_with(Arc::new(Keyed))
            .mesh_logout(TAILSCALE)
            .await
            .unwrap_err();
        assert!(
            matches!(err.data, ErrorData::Unavailable { target } if target.as_deref() == Some("mesh.tailscale"))
        );
    }

    #[tokio::test]
    async fn login_asks_the_network_and_says_when_it_cannot() {
        let tailnet = Tailnet::waiting_for_login();
        let control = control_with(tailnet.clone());
        control.mesh_login(TAILSCALE).await.unwrap();
        assert_eq!(*lock(&tailnet.asked), ["login"]);

        tailnet.stopped();
        let refused = control.mesh_login(TAILSCALE).await.unwrap_err();
        assert!(
            matches!(&refused.data, ErrorData::Unavailable { target } if target.as_deref() == Some("mesh.tailscale"))
        );

        let unsupported = control_with(Arc::new(Keyed))
            .mesh_login(TAILSCALE)
            .await
            .unwrap_err();
        assert!(
            matches!(&unsupported.data, ErrorData::Unsupported { capability, .. } if capability.as_deref() == Some("mesh.tailscale"))
        );
    }

    #[tokio::test]
    async fn controls_validate_inputs_and_map_timeouts() {
        let tailnet = Tailnet::waiting_for_login();
        let control = control_owning(tailnet.clone(), true);

        control
            .mesh_set_exit_node(MeshExitNodeParams {
                network: MeshNetwork::Tailscale,
                exit_node: "auto:any".into(),
            })
            .await
            .unwrap();

        let exit_timeout = control
            .mesh_set_exit_node(MeshExitNodeParams {
                network: MeshNetwork::Tailscale,
                exit_node: "timeout".into(),
            })
            .await
            .unwrap_err();
        assert!(matches!(
            &exit_timeout.data,
            ErrorData::Timeout { after: None }
        ));

        let pong = control
            .mesh_ping(MeshPingParams {
                network: MeshNetwork::Tailscale,
                addr: "100.64.0.3".into(),
                timeout_ms: 2500,
            })
            .await
            .unwrap();
        assert_eq!(pong.latency_us, 1500);
        assert_eq!(pong.path, MeshPath::Relay);
        assert_eq!(pong.via, "fra");

        let ping_timeout = control
            .mesh_ping(MeshPingParams {
                network: MeshNetwork::Tailscale,
                addr: "100.64.0.99".into(),
                timeout_ms: 2500,
            })
            .await
            .unwrap_err();
        assert!(matches!(
            &ping_timeout.data,
            ErrorData::Timeout { after: Some(2500) }
        ));

        let capped_timeout = control
            .mesh_ping(MeshPingParams {
                network: MeshNetwork::Tailscale,
                addr: "100.64.0.99".into(),
                timeout_ms: 60_000,
            })
            .await
            .unwrap_err();
        assert!(matches!(
            &capped_timeout.data,
            ErrorData::Timeout {
                after: Some(30_000)
            }
        ));

        let bad_ip = control
            .mesh_ping(MeshPingParams {
                network: MeshNetwork::Tailscale,
                addr: "not-an-ip".into(),
                timeout_ms: 1000,
            })
            .await
            .unwrap_err();
        assert!(
            matches!(&bad_ip.data, ErrorData::InvalidParams { path } if path.as_deref() == Some("addr"))
        );

        let zero_timeout = control
            .mesh_ping(MeshPingParams {
                network: MeshNetwork::Tailscale,
                addr: "100.64.0.3".into(),
                timeout_ms: 0,
            })
            .await
            .unwrap_err();
        assert!(
            matches!(&zero_timeout.data, ErrorData::InvalidParams { path } if path.as_deref() == Some("timeoutMs"))
        );

        let logout_err = control.mesh_logout(TAILSCALE).await.unwrap_err();
        assert!(
            matches!(&logout_err.data, ErrorData::Unavailable { target } if target.as_deref() == Some("mesh.tailscale"))
        );
        assert_eq!(
            *lock(&tailnet.asked),
            ["exit auto:any", "ping 100.64.0.3 truems"]
        );
    }
}
