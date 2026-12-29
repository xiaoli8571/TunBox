use std::io;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use concord_common::dial::MUX_DIALS;
use concord_common::{
    Address, BoxStream, CoreError, DialCx, Network, Outbound, OutboundInfo, PacketSession, Tasks,
};
use concord_config::proxy::SmuxOpts;
use concord_transport::{
    Brutal, DialScope, MuxDialFn, MuxProtocol, SingMuxClient, SingMuxOptions, current_dial_scope,
};

use crate::addr_codec::SOCKS;
use crate::ctx::BuildError;
use crate::dgram::StreamSession;
use crate::lazy::Kick;
use crate::uot::AddrFrames;
use crate::util::parse_bps;

const TCP_TIMEOUT: Duration = Duration::from_secs(5);

struct Muxed {
    info: OutboundInfo,
    inner: Arc<dyn Outbound>,
    client: Arc<SingMuxClient>,
    only_tcp: bool,
    tasks: Tasks,
}

#[async_trait]
impl Outbound for Muxed {
    fn info(&self) -> &OutboundInfo {
        &self.info
    }

    fn underlay(&self) -> concord_common::Underlay<'_> {
        self.inner.underlay()
    }

    async fn connect(&self, cx: &DialCx<'_>, dst: &Address) -> io::Result<BoxStream> {
        let scope = DialScope::from_cx(cx);
        let stream = self.client.connect_tcp(dst, &scope).await?;
        Ok(Box::new(Kick::new(stream)))
    }

    async fn associate(
        &self,
        cx: &DialCx<'_>,
        hint: &Address,
    ) -> io::Result<Arc<dyn PacketSession>> {
        if self.only_tcp {
            return self.inner.associate(cx, hint).await;
        }
        let scope = DialScope::from_cx(cx);
        let stream = self.client.listen_packet(Some(hint), &scope).await?;
        Ok(Arc::new(StreamSession::new(
            stream,
            AddrFrames(SOCKS),
            AddrFrames(SOCKS),
            hint.clone(),
            &self.tasks,
        )))
    }

    fn multi_destination_udp(&self) -> bool {
        !self.only_tcp || self.inner.multi_destination_udp()
    }

    fn dials_here(&self, network: Network) -> bool {
        network == Network::Udp && self.only_tcp && self.inner.dials_here(network)
    }

    fn reset_sessions(&self) {
        self.inner.reset_sessions();
        self.client.reset();
    }

    fn link_changed(&self) {
        self.inner.link_changed();
    }
}

fn dial_through(inner: Arc<dyn Outbound>) -> MuxDialFn {
    Arc::new(move |target: Address| {
        let inner = inner.clone();
        Box::pin(async move {
            let node = &inner.info().name;
            let mut dialing = MUX_DIALS.try_with(Clone::clone).unwrap_or_default();
            // By instance: two nodes of different providers may share a name.
            if dialing.iter().any(|seen| Arc::ptr_eq(seen, node)) {
                return Err(CoreError::DialerLoop(node.to_string()).into());
            }
            dialing.push(node.clone());
            let scope = current_dial_scope().unwrap_or_default();
            let cx = scope.cx()?;
            MUX_DIALS.scope(dialing, inner.connect(&cx, &target)).await
        })
    })
}

pub(crate) fn wrap(
    inner: Arc<dyn Outbound>,
    opts: &SmuxOpts,
    tasks: &Tasks,
    h2_windows: Option<concord_common::H2WindowLimit>,
) -> Result<Arc<dyn Outbound>, BuildError> {
    let brutal = opts
        .brutal
        .as_ref()
        .filter(|brutal| brutal.enabled)
        .map(|brutal| Brutal {
            send_bps: parse_bps(&brutal.up),
            receive_bps: parse_bps(&brutal.down),
        });
    let protocol =
        MuxProtocol::parse(&opts.protocol).map_err(|err| BuildError::invalid(err.to_string()))?;
    let client = SingMuxClient::with_windows(
        SingMuxOptions {
            protocol,
            max_connections: opts.max_connections as usize,
            min_streams: opts.min_streams as usize,
            max_streams: opts.max_streams as usize,
            padding: opts.padding,
            tcp_timeout: TCP_TIMEOUT,
            brutal,
        },
        dial_through(inner.clone()),
        tasks.clone(),
        h2_windows,
    );
    let mut info = inner.info().clone();
    info.udp = info.udp || !opts.only_tcp;
    Ok(Arc::new(Muxed {
        info,
        inner,
        client,
        only_tcp: opts.only_tcp,
        tasks: tasks.clone(),
    }))
}

#[cfg(test)]
mod tests {
    use std::sync::OnceLock;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use concord_common::{Initiator, OutboundKind};

    use super::*;
    use crate::reject::Reject;

    struct Heard {
        closed: Reject,
        links: AtomicUsize,
    }

    #[async_trait]
    impl Outbound for Heard {
        fn info(&self) -> &OutboundInfo {
            self.closed.info()
        }

        async fn connect(&self, cx: &DialCx<'_>, dst: &Address) -> io::Result<BoxStream> {
            self.closed.connect(cx, dst).await
        }

        async fn associate(
            &self,
            cx: &DialCx<'_>,
            hint: &Address,
        ) -> io::Result<Arc<dyn PacketSession>> {
            self.closed.associate(cx, hint).await
        }

        fn link_changed(&self) {
            self.links.fetch_add(1, Ordering::SeqCst);
        }
    }

    #[tokio::test]
    async fn a_link_change_reaches_the_node_under_the_mux() {
        let tracked = crate::testing::Tracked::new();
        let inner = Arc::new(Heard {
            closed: Reject::new("inner", OutboundKind::Reject),
            links: AtomicUsize::new(0),
        });
        let muxed = wrap(inner.clone(), &SmuxOpts::default(), &tracked.tasks, None).unwrap();
        muxed.link_changed();
        assert_eq!(inner.links.load(Ordering::SeqCst), 1);
    }

    struct MeshInner {
        info: OutboundInfo,
        tasks: Tasks,
        dials: Arc<AtomicUsize>,
        streams_accepted: Arc<AtomicUsize>,
    }

    #[async_trait]
    impl Outbound for MeshInner {
        fn info(&self) -> &OutboundInfo {
            &self.info
        }

        async fn connect(&self, cx: &DialCx<'_>, _dst: &Address) -> io::Result<BoxStream> {
            use concord_common::mesh::TAILSCALE;
            use tokio::io::{AsyncReadExt, AsyncWriteExt};

            cx.admits(TAILSCALE)?;
            self.dials.fetch_add(1, Ordering::SeqCst);
            let (near, far) = tokio::io::duplex(64 * 1024);
            let tasks = self.tasks.clone();
            let accepted = self.streams_accepted.clone();
            self.tasks.spawn(async move {
                let on_stream: concord_transport::OnMuxStream = Arc::new(move |_, mut s| {
                    accepted.fetch_add(1, Ordering::SeqCst);
                    Box::pin(async move {
                        let mut buf = [0u8; 64];
                        let _ = s.read(&mut buf).await;
                        let _ = s.write_all(b"ok").await;
                        let _ = s.shutdown().await;
                    })
                });
                let _ =
                    concord_transport::serve_mux_session(Box::new(far), false, &tasks, on_stream)
                        .await;
            });
            Ok(Box::new(near))
        }

        async fn associate(
            &self,
            _cx: &DialCx<'_>,
            _hint: &Address,
        ) -> io::Result<Arc<dyn PacketSession>> {
            Err(io::Error::from(io::ErrorKind::Unsupported))
        }
    }

    struct Through {
        info: OutboundInfo,
        next: OnceLock<Arc<dyn Outbound>>,
    }

    #[async_trait]
    impl Outbound for Through {
        fn info(&self) -> &OutboundInfo {
            &self.info
        }

        async fn connect(&self, cx: &DialCx<'_>, dst: &Address) -> io::Result<BoxStream> {
            tokio::task::yield_now().await;
            let Some(next) = self.next.get() else {
                return Err(io::ErrorKind::ConnectionRefused.into());
            };
            next.connect(cx, dst).await
        }

        async fn associate(
            &self,
            _cx: &DialCx<'_>,
            _hint: &Address,
        ) -> io::Result<Arc<dyn PacketSession>> {
            Err(io::Error::from(io::ErrorKind::Unsupported))
        }
    }

    fn through(name: &str) -> Arc<Through> {
        Arc::new(Through {
            info: crate::node::info(name, OutboundKind::Direct, "127.0.0.1", 443, false),
            next: OnceLock::new(),
        })
    }

    #[tokio::test]
    async fn two_muxed_nodes_that_share_a_name_are_not_a_dialer_loop() {
        let tracked = crate::testing::Tracked::new();
        let env = crate::testing::test_env();
        let cx = DialCx::new(&env, Initiator::Proxy, None);
        let (outer, inner) = (through("same"), through("same"));
        let muxed_inner = wrap(inner, &SmuxOpts::default(), &tracked.tasks, None).unwrap();
        assert!(outer.next.set(muxed_inner).is_ok());
        let muxed = wrap(outer, &SmuxOpts::default(), &tracked.tasks, None).unwrap();

        let dst = Address::new("10.0.0.1", 80);
        let err = muxed.connect(&cx, &dst).await.err().unwrap();
        assert_eq!(err.kind(), io::ErrorKind::ConnectionRefused, "{err}");
    }

    #[tokio::test]
    async fn two_muxed_nodes_that_dial_through_each_other_are_a_dialer_loop() {
        let tracked = crate::testing::Tracked::new();
        let env = crate::testing::test_env();
        let cx = DialCx::new(&env, Initiator::Proxy, None);
        let dst = Address::new("10.0.0.1", 80);
        for max_connections in [0, 1] {
            let opts = SmuxOpts {
                max_connections,
                ..SmuxOpts::default()
            };
            let (a, b) = (through("a"), through("b"));
            let muxed_a = wrap(a.clone(), &opts, &tracked.tasks, None).unwrap();
            let muxed_b = wrap(b.clone(), &opts, &tracked.tasks, None).unwrap();
            assert!(a.next.set(muxed_b.clone()).is_ok());
            assert!(b.next.set(muxed_a.clone()).is_ok());

            // Both at once, so that each finds the other's session already being dialed.
            let (from_a, from_b) =
                tokio::join!(muxed_a.connect(&cx, &dst), muxed_b.connect(&cx, &dst));
            for stream in [from_a, from_b] {
                let err = stream.err().unwrap();
                assert!(
                    matches!(CoreError::of(&err), Some(CoreError::DialerLoop(_))),
                    "{max_connections}: {err}"
                );
            }
        }
    }

    #[tokio::test]
    async fn mesh_backed_smux_session_refuses_barred_flow_and_closes_reset_window() {
        use concord_common::mesh::TAILSCALE;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let tracked = crate::testing::Tracked::new();
        let dials = Arc::new(AtomicUsize::new(0));
        let streams_accepted = Arc::new(AtomicUsize::new(0));
        let inner = Arc::new(MeshInner {
            info: crate::node::info("mesh-inner", OutboundKind::Direct, "127.0.0.1", 443, false),
            tasks: tracked.tasks.clone(),
            dials: dials.clone(),
            streams_accepted: streams_accepted.clone(),
        });
        let muxed = wrap(inner, &SmuxOpts::default(), &tracked.tasks, None).unwrap();
        let env = crate::testing::test_env();
        let dst = Address::new("10.0.0.1", 80);

        let unbarred = DialCx::new(&env, Initiator::Proxy, None);
        let mut s = muxed.connect(&unbarred, &dst).await.unwrap();
        s.write_all(b"x").await.unwrap();
        let mut back = [0u8; 2];
        s.read_exact(&mut back).await.unwrap();
        assert_eq!(&back, b"ok");
        drop(s);
        assert_eq!(dials.load(Ordering::SeqCst), 1);
        assert_eq!(streams_accepted.load(Ordering::SeqCst), 1);

        let barred = DialCx::new(&env, Initiator::Proxy, None).barring(TAILSCALE);
        let err = muxed.connect(&barred, &dst).await.err().unwrap();
        assert!(
            matches!(CoreError::of(&err), Some(CoreError::BarredNode(n)) if n == TAILSCALE),
            "{err}"
        );
        assert_eq!(dials.load(Ordering::SeqCst), 1);
        assert_eq!(streams_accepted.load(Ordering::SeqCst), 1);

        for round in 0..8 {
            if round > 0 {
                let mut warm = muxed.connect(&unbarred, &dst).await.unwrap();
                warm.write_all(b"y").await.unwrap();
                warm.read_exact(&mut back).await.unwrap();
                assert_eq!(&back, b"ok");
                drop(warm);
            }
            let accepted_before = streams_accepted.load(Ordering::SeqCst);
            let dials_before = dials.load(Ordering::SeqCst);
            muxed.reset_sessions();
            let err = muxed.connect(&barred, &dst).await.err().unwrap();
            assert!(
                matches!(CoreError::of(&err), Some(CoreError::BarredNode(n)) if n == TAILSCALE),
                "round {round}: {err}"
            );
            tokio::task::yield_now().await;
            assert_eq!(streams_accepted.load(Ordering::SeqCst), accepted_before);
            assert_eq!(dials.load(Ordering::SeqCst), dials_before);
        }
    }
}
