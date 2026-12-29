use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use concord_config::proxy::MasqueOpts;
use concord_netstack::Congestion;
use concord_quic::ObfsSpec;
use ipnetwork::IpNetwork;

use crate::ctx::{BuildCtx, BuildError};
use crate::node::Egress;
use crate::quic::{Crypto, LinkTransport, QuicLink};
use crate::wireguard::config::{DnsServer, dns_server};

const INITIAL_PACKET_SIZE: u16 = 1242;
const INITIAL_WINDOW: u64 = 32 * INITIAL_PACKET_SIZE as u64;
const KEEP_ALIVE: Duration = Duration::from_secs(30);
const DATAGRAM_FRAME: u64 = 16_383;

pub(super) struct Config {
    pub(super) link: QuicLink,
    pub(super) tls: Arc<rustls::ClientConfig>,
    pub(super) sni: String,
    pub(super) uri: http::Uri,
    pub(super) network: String,
    pub(super) addrs: Vec<IpAddr>,
    pub(super) mtu: usize,
    pub(super) congestion: Congestion,
    pub(super) dns: Vec<DnsServer>,
    pub(super) timeout: Option<Duration>,
    pub(super) tcp_buffers: Option<crate::stack::TcpBufferCeilings>,
    pub(super) h2_windows: Option<concord_common::H2WindowLimit>,
}

impl Config {
    pub(super) fn new(
        opts: &MasqueOpts,
        egress: Egress,
        ctx: &BuildCtx,
    ) -> Result<Self, BuildError> {
        let tls = super::tls::config(opts, ctx)?;
        let l4 = opts.network == "h3-l4proxy";
        let sni = if opts.sni.is_empty() {
            if l4 {
                "consumer-masque-proxy.cloudflareclient.com"
            } else {
                "consumer-masque.cloudflareclient.com"
            }
        } else {
            &opts.sni
        }
        .to_string();
        let raw_uri = if opts.uri.is_empty() {
            "https://cloudflareaccess.com"
        } else {
            &opts.uri
        };
        let uri: http::Uri = raw_uri
            .parse()
            .map_err(|e| BuildError::invalid(format!("masque URI: {e}")))?;
        if raw_uri.contains(['{', '}'])
            || !matches!(uri.scheme_str(), Some("https" | "http"))
            || uri.authority().is_none()
        {
            return Err(BuildError::invalid("masque requires a fixed HTTP URI"));
        }
        let addrs = local_addrs(opts, l4)?;
        let mtu = if opts.mtu == 0 {
            1280
        } else {
            opts.mtu as usize
        };
        if !(40..=65535).contains(&mtu) {
            return Err(BuildError::invalid("masque MTU must fit an IP packet"));
        }
        let congestion = stack_congestion(opts)?;
        let dns = remote_dns(opts, l4)?;
        let mut transport = transport(opts);
        concord_quic::limit_windows(&mut transport, ctx.quic_windows);
        let timeout =
            (opts.handshake_timeout != 0).then(|| Duration::from_secs(opts.handshake_timeout));
        Ok(Self {
            tcp_buffers: ctx.tcp_buffers,
            h2_windows: ctx.h2_windows,
            link: QuicLink {
                egress,
                server: concord_common::Address::new(&opts.server, opts.port),
                server_name: Some(sni.clone()),
                crypto: Crypto::Rustls(tls.clone()),
                transport: LinkTransport::Fixed(Arc::new(transport)),
                obfs: ObfsSpec::None,
                hop: None,
                tasks: ctx.tasks.clone(),
            },
            tls,
            sni,
            uri,
            network: opts.network.clone(),
            addrs,
            mtu,
            congestion,
            dns,
            timeout,
        })
    }
}

fn local_addrs(opts: &MasqueOpts, l4: bool) -> Result<Vec<IpAddr>, BuildError> {
    let addrs = if l4 {
        Vec::new()
    } else {
        [&opts.ip, &opts.ipv6]
            .into_iter()
            .filter(|s| !s.is_empty())
            .map(|s| {
                s.parse::<IpAddr>()
                    .or_else(|_| s.parse::<IpNetwork>().map(|net| net.ip()).map_err(|_| ()))
                    .map_err(|_| BuildError::invalid(format!("masque invalid local address {s:?}")))
            })
            .collect::<Result<Vec<_>, _>>()?
    };
    if !l4 && addrs.is_empty() {
        return Err(BuildError::invalid("masque missing local address"));
    }
    Ok(addrs)
}

fn stack_congestion(opts: &MasqueOpts) -> Result<Congestion, BuildError> {
    let name = opts.ip_stack_congestion_controller.to_ascii_lowercase();
    let (congestion, implemented) = Congestion::parse(&name);
    if !implemented {
        if name != "bbr3" {
            return Err(BuildError::invalid(
                "invalid MASQUE IP stack congestion controller",
            ));
        }
        tracing::warn!("MASQUE IP stack bbr3 is unavailable; using cubic");
    }
    Ok(congestion)
}

fn remote_dns(opts: &MasqueOpts, l4: bool) -> Result<Vec<DnsServer>, BuildError> {
    let dns = if opts.remote_dns_resolve {
        opts.dns
            .iter()
            .map(|s| {
                dns_server(s).ok_or_else(|| {
                    BuildError::unsupported(format!(
                        "MASQUE remote DNS requires a literal UDP/TCP server: {s}"
                    ))
                })
            })
            .collect::<Result<Vec<_>, _>>()?
    } else {
        Vec::new()
    };
    if l4
        && dns
            .iter()
            .any(|server| server.transport != crate::wireguard::config::DnsTransport::Tcp)
    {
        return Err(BuildError::unsupported(
            "MASQUE L4 remote DNS requires tcp:// servers",
        ));
    }
    Ok(dns)
}

fn transport(opts: &MasqueOpts) -> quinn::TransportConfig {
    let mut transport = concord_quic::transport_config();
    let mut cubic = quinn::congestion::CubicConfig::default();
    cubic.initial_window(INITIAL_WINDOW);
    transport.congestion_controller_factory(Arc::new(cubic));
    transport
        .initial_mtu(INITIAL_PACKET_SIZE)
        .keep_alive_interval(Some(KEEP_ALIVE));
    concord_quic::configure_datagrams(&mut transport, DATAGRAM_FRAME);
    let cwnd = concord_quic::or_default(opts.cwnd, concord_quic::DEFAULT_CWND);
    match opts.congestion_controller.as_str() {
        "new_reno" => {
            let mut reno = quinn::congestion::NewRenoConfig::default();
            reno.initial_window(INITIAL_WINDOW);
            transport.congestion_controller_factory(Arc::new(reno));
        }
        "bbr" | "bbr_meta_v1" | "bbr_meta_v2" => {
            transport.congestion_controller_factory(concord_quic::bbr_factory(
                concord_quic::BbrProfile::parse(&opts.bbr_profile),
                cwnd * if opts.congestion_controller == "bbr_meta_v1" {
                    concord_quic::INITIAL_PACKET_SIZE
                } else {
                    u64::from(INITIAL_PACKET_SIZE)
                },
            ));
        }
        _ => {}
    }
    transport
}
