use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::num::NonZeroUsize;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::time::Duration;

use async_trait::async_trait;
use concord_common::addr::unmap_socket;
use concord_common::{
    BoxStream, CoreError, RawSocket, SockOpts, SocketFactory, io_error, ip4p_target,
};
use concord_platform::{
    IcmpSocket, KEEP_ALIVE_IDLE, KEEP_ALIVE_INTERVAL, Platform, Protection, UDP_BUFFER,
    bind_to_interface, enable_tfo, grow_udp_buffers, icmp_echo_socket, is_global_unicast,
    mptcp_protocol, prepare_udp_socket, raw_socket_of, set_routing_mark, with_foreign_socket,
};
use socket2::{Domain, Protocol, Socket, TcpKeepalive, Type};
use tokio::net::{TcpListener, TcpSocket, TcpStream, UdpSocket};

use crate::fast_open::{self, Start};
use crate::held::Held;

/// Stand-ins for "any peer" when a socket is bound for many: what routes a global address.
const ANY_GLOBAL_V4: IpAddr = IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1));
const ANY_GLOBAL_V6: IpAddr = IpAddr::V6(Ipv6Addr::new(0x2606, 0x4700, 0, 0, 0, 0, 0, 0x1111));

const LISTEN_BACKLOG: i32 = i32::MAX;

/// A socket with no one peer is routed as for a global address of its family, unless the address
/// it binds already says otherwise.
fn route_as(local: SocketAddr) -> IpAddr {
    match local.ip() {
        IpAddr::V4(ip) if ip.is_unspecified() => ANY_GLOBAL_V4,
        IpAddr::V6(ip) if ip.is_unspecified() => ANY_GLOBAL_V6,
        ip => ip,
    }
}

/// Duplicates the underlying TCP socket handle so a caller can inspect or configure the
/// live socket independently of `stream`'s ownership.
pub fn duplicate_tcp_std(stream: &TcpStream) -> io::Result<std::net::TcpStream> {
    Ok(socket2::SockRef::from(stream).try_clone()?.into())
}

/// The one place an outbound socket is created, so no path can skip the
/// descriptor-pressure gate, `protect`, or the interface binding. A socket the platform refuses
/// is not used, and one whose protection it defers is held until `protect_held`.
pub struct Sockets {
    platform: Arc<dyn Platform>,
    held: Arc<Held>,
    auto_detect_interface: AtomicBool,
    forced_mark: AtomicU32,
    ip4p: AtomicBool,
    udp_buffer: usize,
}

fn domain_of(ip: IpAddr) -> Domain {
    match ip {
        IpAddr::V4(_) => Domain::IPV4,
        IpAddr::V6(_) => Domain::IPV6,
    }
}

fn keep_alive(secs: u32, default: Duration) -> Duration {
    if secs == 0 {
        default
    } else {
        Duration::from_secs(u64::from(secs))
    }
}

impl Sockets {
    pub fn new(platform: Arc<dyn Platform>) -> Self {
        Sockets {
            platform,
            held: Arc::default(),
            auto_detect_interface: AtomicBool::new(false),
            forced_mark: AtomicU32::new(0),
            ip4p: AtomicBool::new(false),
            udp_buffer: UDP_BUFFER,
        }
    }

    /// The send and receive buffer asked for on a socket that carries a tunnel, where the host
    /// names one.
    pub fn with_udp_buffer(mut self, bytes: Option<NonZeroUsize>) -> Self {
        self.udp_buffer = bytes.map_or(UDP_BUFFER, NonZeroUsize::get);
        self
    }

    pub fn platform(&self) -> &Arc<dyn Platform> {
        &self.platform
    }

    pub fn set_auto_detect_interface(&self, enabled: bool) {
        self.auto_detect_interface.store(enabled, Ordering::Relaxed);
    }

    pub fn auto_detect_interface(&self) -> bool {
        self.auto_detect_interface.load(Ordering::Relaxed)
    }

    /// Puts `mark` on every socket to anywhere but loopback, in place of the mark its options
    /// ask for; zero takes it off again. `auto-redirect` tells the core's own connections
    /// apart by it.
    pub fn set_forced_mark(&self, mark: u32) {
        self.forced_mark.store(mark, Ordering::Relaxed);
    }

    fn mark_for(&self, opts: &SockOpts, dest: IpAddr) -> Option<u32> {
        match self.forced_mark.load(Ordering::Relaxed) {
            0 => opts
                .routing_mark
                .filter(|mark| *mark != 0 && is_global_unicast(dest)),
            mark => (!concord_common::addr::unmap(dest).is_loopback()).then_some(mark),
        }
    }

    pub fn set_ip4p(&self, enabled: bool) {
        self.ip4p.store(enabled, Ordering::Relaxed);
    }

    /// Protects every socket created while the host's VPN was not established, or refused, and
    /// still open. Called once the VPN is.
    pub async fn protect_held(&self) {
        let (held, platform) = (Arc::clone(&self.held), Arc::clone(&self.platform));
        if let Err(err) = tokio::task::spawn_blocking(move || held.activate(&*platform)).await {
            tracing::warn!("protect: held sockets task failed: {err}");
        }
    }

    /// Sends one ICMP echo request to `dst` from a direct socket and waits for its reply. The
    /// request is `message`: an ICMP echo request without its IP header.
    pub async fn ping(
        &self,
        dst: IpAddr,
        message: &[u8],
        opts: &SockOpts,
        wait: Duration,
    ) -> io::Result<()> {
        let echo = EchoRequest::parse(message, dst.is_ipv6())
            .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidInput))?;
        self.check_pressure()?;
        let protocol = if dst.is_ipv6() {
            Protocol::ICMPV6
        } else {
            Protocol::ICMPV4
        };
        let IcmpSocket {
            socket,
            keeps_identifier,
        } = icmp_echo_socket(domain_of(dst), protocol)?;
        self.route(&socket, opts, dst)?;
        let any = match dst {
            IpAddr::V4(_) => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
            IpAddr::V6(_) => SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
        };
        socket.bind(&any.into())?;
        socket.connect(&SocketAddr::new(dst, 0).into())?;
        socket.set_nonblocking(true)?;
        let socket = UdpSocket::from_std(socket.into())?;
        socket.send(message).await?;
        let mut buf = [0u8; 2048];
        tokio::time::timeout(wait, async {
            loop {
                let len = socket.recv(&mut buf).await?;
                if buf
                    .get(..len)
                    .is_some_and(|reply| echo.is_answered_by(reply, keeps_identifier))
                {
                    return Ok(());
                }
            }
        })
        .await
        .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))?
    }

    fn check_pressure(&self) -> io::Result<()> {
        if self.platform.fd_pressure() {
            return Err(CoreError::FdPressure.into());
        }
        Ok(())
    }

    fn resolve_interface(
        &self,
        opts: &SockOpts,
        dest: IpAddr,
    ) -> io::Result<Option<(Arc<str>, u32)>> {
        if !is_global_unicast(dest) {
            return Ok(None);
        }
        match opts.interface.as_ref().filter(|name| !name.is_empty()) {
            Some(name) => {
                let info = self
                    .platform
                    .interface_by_name(name)
                    .ok_or_else(|| io_error(format!("interface {name} not found")))?;
                Ok(Some((Arc::clone(name), info.index)))
            }
            // mihomo fails the dial too: an unbound socket would follow the TUN's routes.
            None if self.auto_detect_interface() => self
                .platform
                .interface_for(dest)
                .map(|info| Some((info.name, info.index)))
                .ok_or_else(|| io_error(format!("no interface outside TUN reaches {dest}"))),
            None => Ok(None),
        }
    }

    fn route(&self, socket: &Socket, opts: &SockOpts, dest: IpAddr) -> io::Result<()> {
        if self.held.guard(&*self.platform, raw_socket_of(socket)) == Protection::Refused {
            return Err(io_error("the host did not keep the socket out of its VPN"));
        }
        if let Some((name, index)) = self.resolve_interface(opts, dest)? {
            bind_to_interface(socket, &name, index, dest.is_ipv6())?;
        }
        if let Some(mark) = self.mark_for(opts, dest) {
            set_routing_mark(socket, mark)?;
        }
        Ok(())
    }

    fn new_tcp_socket(opts: &SockOpts, domain: Domain) -> io::Result<Socket> {
        if opts.mptcp
            && let Some(protocol) = mptcp_protocol()
            && let Ok(socket) = Socket::new(domain, Type::STREAM, Some(protocol))
        {
            return Ok(socket);
        }
        Socket::new(domain, Type::STREAM, Some(Protocol::TCP))
    }

    fn configure_tcp(socket: &Socket, opts: &SockOpts) -> io::Result<()> {
        socket.set_tcp_nodelay(true)?;
        if opts.disable_keep_alive {
            socket.set_keepalive(false)?;
        } else {
            let params = TcpKeepalive::new()
                .with_time(keep_alive(opts.keep_alive_idle_secs, KEEP_ALIVE_IDLE))
                .with_interval(keep_alive(
                    opts.keep_alive_interval_secs,
                    KEEP_ALIVE_INTERVAL,
                ));
            socket.set_tcp_keepalive(&params)?;
        }
        if opts.tfo
            && let Err(err) = enable_tfo(socket)
        {
            tracing::debug!("TCP Fast Open is not available: {err}");
        }
        Ok(())
    }

    fn open_tcp(&self, endpoint: SocketAddr, opts: &SockOpts) -> io::Result<Socket> {
        self.check_pressure()?;
        let socket = Self::new_tcp_socket(opts, domain_of(endpoint.ip()))?;
        self.route(&socket, opts, endpoint.ip())?;
        Self::configure_tcp(&socket, opts)?;
        socket.set_nonblocking(true)?;
        Ok(socket)
    }
}

struct EchoRequest {
    v6: bool,
    identifier: u16,
    sequence: u16,
}

impl EchoRequest {
    fn parse(message: &[u8], v6: bool) -> Option<Self> {
        let [kind, 0, _, _, id0, id1, seq0, seq1, ..] = *message else {
            return None;
        };
        (kind == if v6 { 128 } else { 8 }).then_some(EchoRequest {
            v6,
            identifier: u16::from_be_bytes([id0, id1]),
            sequence: u16::from_be_bytes([seq0, seq1]),
        })
    }

    /// An IPv4 reply may arrive with its IP header, as on macOS or from a raw socket.
    fn is_answered_by(&self, reply: &[u8], identifier_kept: bool) -> bool {
        let message = match reply.first() {
            Some(first) if !self.v6 && first >> 4 == 4 => {
                reply.get(usize::from(first & 0x0f) * 4..)
            }
            _ => Some(reply),
        };
        let Some(&[kind, 0, _, _, id0, id1, seq0, seq1, ..]) = message else {
            return false;
        };
        kind == if self.v6 { 129 } else { 0 }
            && u16::from_be_bytes([seq0, seq1]) == self.sequence
            && (!identifier_kept || u16::from_be_bytes([id0, id1]) == self.identifier)
    }
}

fn bind_within_family(socket: &Socket, local: SocketAddr) -> io::Result<()> {
    if local.is_ipv6() {
        socket.set_only_v6(true)?;
    }
    socket.bind(&local.into())
}

#[async_trait]
impl SocketFactory for Sockets {
    fn prepare_foreign(
        &self,
        socket: RawSocket,
        ipv6: bool,
        dest: Option<IpAddr>,
        opts: &SockOpts,
    ) -> io::Result<()> {
        let dest = dest.unwrap_or(if ipv6 { ANY_GLOBAL_V6 } else { ANY_GLOBAL_V4 });
        with_foreign_socket(socket, |socket| self.route(socket, opts, dest))?
    }

    async fn connect_tcp(&self, target: SocketAddr, opts: &SockOpts) -> io::Result<TcpStream> {
        let endpoint = self.ip4p(target);
        let socket = self.open_tcp(endpoint, opts)?;
        TcpSocket::from_std_stream(socket.into())
            .connect(endpoint)
            .await
    }

    async fn connect_stream(&self, target: SocketAddr, opts: &SockOpts) -> io::Result<BoxStream> {
        self.connect_endpoint(self.ip4p(target), opts).await
    }

    async fn connect_endpoint(
        &self,
        endpoint: SocketAddr,
        opts: &SockOpts,
    ) -> io::Result<BoxStream> {
        let mut socket = self.open_tcp(endpoint, opts)?;
        if opts.tfo {
            match fast_open::start(socket, endpoint, || self.open_tcp(endpoint, opts))? {
                Start::FastOpen(stream) => return Ok(Box::new(stream)),
                Start::Connect(plain) => socket = plain,
            }
        }
        let stream = TcpSocket::from_std_stream(socket.into())
            .connect(endpoint)
            .await?;
        Ok(Box::new(stream))
    }

    fn bind_udp(&self, peer: IpAddr, opts: &SockOpts) -> io::Result<UdpSocket> {
        self.check_pressure()?;
        let socket = Socket::new(domain_of(peer), Type::DGRAM, Some(Protocol::UDP))?;
        self.route(&socket, opts, peer)?;
        prepare_udp_socket(&socket)?;
        if opts.tunnel_udp_buffers {
            grow_udp_buffers(&socket, self.udp_buffer);
        }
        let any = match peer {
            IpAddr::V4(_) => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
            IpAddr::V6(_) => SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
        };
        socket.bind(&any.into())?;
        socket.set_nonblocking(true)?;
        UdpSocket::from_std(socket.into())
    }

    fn bind_udp_at(&self, local: SocketAddr, opts: &SockOpts) -> io::Result<UdpSocket> {
        let local = unmap_socket(local);
        self.check_pressure()?;
        let socket = Socket::new(domain_of(local.ip()), Type::DGRAM, Some(Protocol::UDP))?;
        self.route(&socket, opts, route_as(local))?;
        prepare_udp_socket(&socket)?;
        if opts.tunnel_udp_buffers {
            grow_udp_buffers(&socket, self.udp_buffer);
        }
        bind_within_family(&socket, local)?;
        socket.set_nonblocking(true)?;
        UdpSocket::from_std(socket.into())
    }

    fn listen_tcp(
        &self,
        local: SocketAddr,
        shared: bool,
        opts: &SockOpts,
    ) -> io::Result<TcpListener> {
        let local = unmap_socket(local);
        self.check_pressure()?;
        let socket = Socket::new(domain_of(local.ip()), Type::STREAM, Some(Protocol::TCP))?;
        self.route(&socket, opts, route_as(local))?;
        // On Windows SO_REUSEADDR lets another socket take a port that is in use.
        #[cfg(unix)]
        {
            socket.set_reuse_address(true)?;
            if shared {
                socket.set_reuse_port(true)?;
            }
        }
        #[cfg(windows)]
        if shared {
            socket.set_reuse_address(true)?;
        }
        bind_within_family(&socket, local)?;
        socket.listen(LISTEN_BACKLOG)?;
        socket.set_nonblocking(true)?;
        TcpListener::from_std(socket.into())
    }

    fn ip4p(&self, addr: SocketAddr) -> SocketAddr {
        if !self.ip4p.load(Ordering::Relaxed) {
            return addr;
        }
        match ip4p_target(addr) {
            Some(converted) => {
                tracing::debug!("Convert IP4P address {} to {converted}", addr.ip());
                converted
            }
            None => addr,
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_forced_mark_replaces_the_requested_one_everywhere_but_loopback() {
        let sockets = super::Sockets::new(std::sync::Arc::new(
            crate::test_support::FakePlatform::default(),
        ));
        let asked = concord_common::SockOpts {
            routing_mark: Some(5),
            ..Default::default()
        };
        let mark = |dest: &str| sockets.mark_for(&asked, dest.parse().unwrap());
        assert_eq!(mark("8.8.8.8"), Some(5));
        assert_eq!(mark("169.254.3.4"), None);
        sockets.set_forced_mark(9);
        for dest in ["8.8.8.8", "169.254.3.4", "224.0.0.9", "fe80::1"] {
            assert_eq!(mark(dest), Some(9), "{dest}");
        }
        for dest in ["127.0.0.1", "::1", "::ffff:127.0.0.1"] {
            assert_eq!(mark(dest), None, "{dest}");
        }
        sockets.set_forced_mark(0);
        assert_eq!(mark("8.8.8.8"), Some(5));
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    #[ignore = "needs root in a network namespace of its own, and ip"]
    async fn outbound_tcp_and_udp_sockets_carry_the_forced_mark() {
        use concord_common::SocketFactory as _;

        let netns = |pid: &str| std::fs::read_link(format!("/proc/{pid}/ns/net")).unwrap();
        assert_ne!(netns("self"), netns("1"), "run under `unshare -n`");
        for command in ["link set lo up", "addr add 192.0.2.1/32 dev lo"] {
            let ip = std::process::Command::new("ip")
                .args(command.split(' '))
                .status();
            assert!(ip.unwrap().success(), "ip {command}");
        }
        let listener = tokio::net::TcpListener::bind("192.0.2.1:0").await.unwrap();
        let target = listener.local_addr().unwrap();
        let sockets = super::Sockets::new(std::sync::Arc::new(
            crate::test_support::FakePlatform::default(),
        ));
        let opts = concord_common::SockOpts::default();
        for mark in [0x2024, 0] {
            sockets.set_forced_mark(mark);
            let tcp = sockets.connect_tcp(target, &opts).await.unwrap();
            assert_eq!(socket2::SockRef::from(&tcp).mark().unwrap(), mark);
            let udp = sockets.bind_udp(target.ip(), &opts).unwrap();
            assert_eq!(socket2::SockRef::from(&udp).mark().unwrap(), mark);
        }
    }

    use std::sync::atomic::Ordering;
    use std::time::Duration;

    use super::*;

    use crate::test_support::{FakePlatform, loopback_listener, loopback_udp};
    use concord_common::sync::lock;

    fn sockets(platform: &Arc<FakePlatform>) -> Sockets {
        Sockets::new(Arc::clone(platform) as Arc<dyn Platform>)
    }

    #[tokio::test]
    async fn a_chosen_udp_port_is_bound_and_protected_before_any_packet() {
        let platform = Arc::new(FakePlatform::default());
        let socket = sockets(&platform)
            .bind_udp_at("0.0.0.0:0".parse().unwrap(), &SockOpts::default())
            .unwrap();
        assert_ne!(socket.local_addr().unwrap().port(), 0);
        assert_eq!(lock(&platform.protected).len(), 1);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_tunnel_socket_asks_for_the_buffer_it_was_given() {
        let factory = sockets(&Arc::new(FakePlatform::default()))
            .with_udp_buffer(std::num::NonZeroUsize::new(32 << 10));
        let opts = SockOpts {
            tunnel_udp_buffers: true,
            ..SockOpts::default()
        };
        let dialed = factory
            .bind_udp("127.0.0.1".parse().unwrap(), &opts)
            .unwrap();
        let bound = factory
            .bind_udp_at("127.0.0.1:0".parse().unwrap(), &opts)
            .unwrap();
        for socket in [&dialed, &bound] {
            let socket = socket2::SockRef::from(socket);
            // Linux reports twice what was asked for.
            assert!(socket.recv_buffer_size().unwrap() <= 64 << 10);
            assert!(socket.send_buffer_size().unwrap() <= 64 << 10);
        }
    }

    #[tokio::test]
    async fn a_node_socket_on_an_ipv6_address_takes_no_ipv4() {
        let factory = sockets(&Arc::new(FakePlatform::default()));
        let opts = SockOpts::default();
        let any: SocketAddr = "[::]:0".parse().unwrap();
        let udp = factory.bind_udp_at(any, &opts).unwrap();
        assert!(socket2::SockRef::from(&udp).only_v6().unwrap());
        for shared in [false, true] {
            let tcp = factory.listen_tcp(any, shared, &opts).unwrap();
            assert!(
                socket2::SockRef::from(&tcp).only_v6().unwrap(),
                "shared: {shared}"
            );
        }
    }

    #[tokio::test]
    async fn a_node_socket_on_an_ipv4_mapped_address_is_an_ipv4_socket() {
        let factory = sockets(&Arc::new(FakePlatform::default()));
        let opts = SockOpts::default();
        let mapped: SocketAddr = "[::ffff:127.0.0.1]:0".parse().unwrap();
        let udp = factory.bind_udp_at(mapped, &opts).unwrap();
        assert!(udp.local_addr().unwrap().is_ipv4());
        for shared in [false, true] {
            let tcp = factory.listen_tcp(mapped, shared, &opts).unwrap();
            let addr = tcp.local_addr().unwrap();
            assert!(addr.is_ipv4(), "shared: {shared}");
            let (dialed, accepted) = tokio::join!(factory.connect_tcp(addr, &opts), tcp.accept());
            dialed.unwrap();
            accepted.unwrap();
        }
    }

    #[tokio::test]
    async fn a_node_listener_is_protected_and_shares_its_port_only_when_asked() {
        let platform = Arc::new(FakePlatform::default());
        let factory = sockets(&platform);
        let opts = SockOpts::default();
        let any = "127.0.0.1:0".parse().unwrap();
        let alone = factory.listen_tcp(any, false, &opts).unwrap();
        assert_eq!(lock(&platform.protected).len(), 1);
        assert!(
            factory
                .listen_tcp(alone.local_addr().unwrap(), false, &opts)
                .is_err()
        );
        #[cfg(unix)]
        {
            let first = factory.listen_tcp(any, true, &opts).unwrap();
            factory
                .listen_tcp(first.local_addr().unwrap(), true, &opts)
                .unwrap();
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn protect_runs_once_and_before_the_connection_exists() {
        let platform = Arc::new(FakePlatform::default());
        platform.protect_delay_ms.store(150, Ordering::Relaxed);
        let (listener, addr) = loopback_listener().await;
        let accepted = tokio::spawn({
            let platform = Arc::clone(&platform);
            async move {
                listener.accept().await.unwrap();
                lock(&platform.protected).len()
            }
        });

        let stream = sockets(&platform)
            .connect_tcp(addr, &SockOpts::default())
            .await
            .unwrap();
        assert_eq!(stream.peer_addr().unwrap(), addr);
        assert_eq!(
            accepted.await.unwrap(),
            1,
            "the peer saw the connection before protect finished"
        );
        assert_eq!(lock(&platform.protected).len(), 1);
    }

    fn ip4p_of(addr: SocketAddr) -> SocketAddr {
        let IpAddr::V4(v4) = addr.ip() else {
            unreachable!("loopback listeners are IPv4")
        };
        let [a, b, c, d] = v4.octets();
        let [p0, p1] = addr.port().to_be_bytes();
        let octets = [0x20, 0x01, 0, 0, 0, 0, 0, 0, 0, 0, p0, p1, a, b, c, d];
        SocketAddr::new(IpAddr::V6(Ipv6Addr::from(octets)), 9)
    }

    #[tokio::test]
    async fn an_ip4p_target_is_converted_only_when_enabled() {
        let platform = Arc::new(FakePlatform::default());
        let factory = sockets(&platform);
        let (listener, addr) = loopback_listener().await;
        let record = ip4p_of(addr);

        assert_eq!(factory.ip4p(record), record);
        factory.set_ip4p(true);
        assert_eq!(factory.ip4p(record), addr);
        assert_eq!(
            factory.ip4p("[2001:db8::1]:9".parse().unwrap()),
            "[2001:db8::1]:9".parse().unwrap()
        );

        let opts = SockOpts::default();
        let (stream, accepted) =
            tokio::join!(factory.connect_tcp(record, &opts), listener.accept());
        assert_eq!(stream.unwrap().peer_addr().unwrap(), addr);
        accepted.unwrap();
    }

    #[cfg(any(unix, windows))]
    fn echo_request(kind: u8, id: u16, seq: u16) -> Vec<u8> {
        let mut message = vec![kind, 0, 0, 0];
        message.extend_from_slice(&id.to_be_bytes());
        message.extend_from_slice(&seq.to_be_bytes());
        message.extend_from_slice(b"concord");
        let mut sum: u32 = message
            .chunks(2)
            .map(|pair| u32::from(u16::from_be_bytes([pair[0], *pair.get(1).unwrap_or(&0)])))
            .sum();
        while sum > 0xffff {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        let checksum = (!sum as u16).to_be_bytes();
        if kind == 8 {
            message[2..4].copy_from_slice(&checksum);
        }
        message
    }

    #[cfg(any(unix, windows))]
    #[tokio::test]
    async fn a_loopback_ping_is_answered() {
        let platform = Arc::new(FakePlatform::default());
        let factory = sockets(&platform);
        let wait = Duration::from_secs(5);
        let mut answered = false;
        let kinds = [("127.0.0.1", 8), ("::1", 128)];
        for (host, kind) in kinds {
            let request = echo_request(kind, 0x1234, 7);
            match factory
                .ping(host.parse().unwrap(), &request, &SockOpts::default(), wait)
                .await
            {
                Ok(()) => answered = true,
                Err(err)
                    if matches!(
                        err.kind(),
                        io::ErrorKind::PermissionDenied
                            | io::ErrorKind::AddrNotAvailable
                            | io::ErrorKind::Unsupported
                    ) => {}
                Err(err) => panic!("{host}: {err}"),
            }
        }
        assert!(!answered || !lock(&platform.protected).is_empty());
    }

    #[cfg(any(unix, windows))]
    #[tokio::test]
    async fn a_well_formed_request_to_a_silent_destination_is_not_invalid() {
        let platform = Arc::new(FakePlatform::default());
        // A TUN on the machine running the test may answer for any address.
        let result = sockets(&platform)
            .ping(
                "192.0.2.1".parse().unwrap(),
                &echo_request(8, 0x1234, 7),
                &SockOpts::default(),
                Duration::from_millis(1500),
            )
            .await;
        if let Err(err) = result {
            assert!(!matches!(err.kind(), io::ErrorKind::InvalidInput));
        }
    }

    #[cfg(any(unix, windows))]
    #[test]
    fn a_reply_must_answer_this_request() {
        let v4 = EchoRequest::parse(&echo_request(8, 9, 3), false).unwrap();
        let reply = [0u8, 0, 0, 0, 0, 9, 0, 3, 1];
        assert!(v4.is_answered_by(&reply, true));
        let mut other_seq = reply;
        other_seq[7] = 4;
        assert!(!v4.is_answered_by(&other_seq, true));
        let mut other_id = reply;
        other_id[5] = 8;
        assert!(!v4.is_answered_by(&other_id, true));
        assert!(v4.is_answered_by(&other_id, false));
        let mut with_header = vec![0x45u8, 0, 0, 29, 0, 0, 0, 0, 64, 1, 0, 0, 127, 0, 0, 1];
        with_header.extend_from_slice(&[127, 0, 0, 1]);
        with_header.extend_from_slice(&reply);
        assert!(v4.is_answered_by(&with_header, true));
        let request_itself = echo_request(8, 9, 3);
        assert!(!v4.is_answered_by(&request_itself, true));
        assert!(EchoRequest::parse(&echo_request(128, 9, 3), false).is_none());
        assert!(EchoRequest::parse(&[8, 0, 0], false).is_none());
    }

    #[tokio::test]
    async fn udp_sockets_are_protected_and_family_matched() {
        let platform = Arc::new(FakePlatform::default());
        let factory = sockets(&platform);
        let v4 = factory
            .bind_udp("203.0.113.1".parse().unwrap(), &SockOpts::default())
            .unwrap();
        assert!(v4.local_addr().unwrap().is_ipv4());
        if let Ok(v6) = factory.bind_udp("2001:db8::1".parse().unwrap(), &SockOpts::default()) {
            assert!(v6.local_addr().unwrap().is_ipv6());
        }
        assert!(!lock(&platform.protected).is_empty());
    }

    #[tokio::test]
    async fn a_socket_the_platform_refuses_reaches_no_caller() {
        let platform = Arc::new(FakePlatform::default());
        platform.deny.store(true, Ordering::SeqCst);
        let factory = sockets(&platform);
        let opts = SockOpts::default();
        let fast = SockOpts {
            tfo: true,
            ..SockOpts::default()
        };
        let (listener, addr) = loopback_listener().await;
        let local: SocketAddr = "127.0.0.1:0".parse().unwrap();
        let foreign = loopback_udp().await;
        let answers = [
            ("tcp", factory.connect_tcp(addr, &opts).await.err()),
            ("stream", factory.connect_stream(addr, &opts).await.err()),
            ("fast open", factory.connect_stream(addr, &fast).await.err()),
            ("udp", factory.bind_udp(addr.ip(), &opts).err()),
            ("udp port", factory.bind_udp_at(local, &opts).err()),
            ("listener", factory.listen_tcp(local, false, &opts).err()),
            (
                "foreign",
                factory
                    .prepare_foreign(raw_socket_of(&foreign), false, None, &opts)
                    .err(),
            ),
        ];
        for (entry, err) in answers {
            let err = err.unwrap_or_else(|| panic!("{entry}: the socket was used"));
            assert!(err.to_string().contains("out of its VPN"), "{entry}: {err}");
        }
        #[cfg(target_os = "macos")]
        {
            let request = echo_request(8, 9, 3);
            let ping = factory.ping(addr.ip(), &request, &opts, Duration::from_secs(1));
            let err = ping.await.unwrap_err();
            assert!(err.to_string().contains("out of its VPN"), "ping: {err}");
        }
        let accepted = tokio::time::timeout(Duration::from_millis(200), listener.accept()).await;
        assert!(accepted.is_err(), "a refused dial reached the peer");
    }

    #[tokio::test]
    async fn a_socket_whose_protection_is_deferred_is_used() {
        let platform = Arc::new(FakePlatform::default());
        platform.refuse.store(true, Ordering::SeqCst);
        let factory = sockets(&platform);
        let (listener, addr) = loopback_listener().await;
        let opts = SockOpts::default();
        let (dialed, accepted) = tokio::join!(factory.connect_tcp(addr, &opts), listener.accept());
        dialed.unwrap();
        accepted.unwrap();
        factory.bind_udp(addr.ip(), &opts).unwrap();
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[tokio::test(flavor = "multi_thread")]
    async fn a_socket_refused_before_the_vpn_is_protected_when_it_comes_up() {
        let platform = Arc::new(FakePlatform::default());
        platform.refuse.store(true, Ordering::SeqCst);
        let factory = sockets(&platform);
        let socket = factory
            .bind_udp("203.0.113.1".parse().unwrap(), &SockOpts::default())
            .unwrap();
        assert!(lock(&platform.protected).is_empty());

        platform.refuse.store(false, Ordering::SeqCst);
        factory.protect_held().await;
        let inode = concord_platform::SocketIdentity::Inode.of(raw_socket_of(&socket));
        assert_eq!(*lock(&platform.protected_inodes), [inode]);
        factory.protect_held().await;
        assert_eq!(lock(&platform.protected).len(), 1);
    }

    #[tokio::test]
    async fn fd_pressure_refuses_before_a_socket_exists() {
        let platform = Arc::new(FakePlatform::default());
        platform.pressure.store(true, Ordering::Relaxed);
        let factory = sockets(&platform);
        let (_listener, addr) = loopback_listener().await;

        let err = factory
            .connect_tcp(addr, &SockOpts::default())
            .await
            .unwrap_err();
        assert_eq!(CoreError::of(&err), Some(&CoreError::FdPressure));
        let err = factory
            .bind_udp(addr.ip(), &SockOpts::default())
            .unwrap_err();
        assert_eq!(CoreError::of(&err), Some(&CoreError::FdPressure));
        assert!(lock(&platform.protected).is_empty());

        platform.pressure.store(false, Ordering::Relaxed);
        factory
            .connect_tcp(addr, &SockOpts::default())
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn the_default_interface_is_bound_only_when_auto_detect_is_on() {
        let platform = Arc::new(FakePlatform::default());
        let factory = sockets(&platform);
        let (_listener, addr) = loopback_listener().await;
        assert!(
            factory
                .resolve_interface(&SockOpts::default(), "8.8.8.8".parse().unwrap())
                .unwrap()
                .is_none()
        );

        *lock(&platform.default_if) = Some(concord_platform::InterfaceInfo {
            name: "en9".into(),
            index: 9,
            addrs: vec![],
        });
        assert!(
            factory
                .resolve_interface(&SockOpts::default(), "8.8.8.8".parse().unwrap())
                .unwrap()
                .is_none()
        );
        factory.set_auto_detect_interface(true);
        *lock(&platform.default_if) = None;
        assert!(
            factory
                .resolve_interface(&SockOpts::default(), "8.8.8.8".parse().unwrap())
                .is_err()
        );
        *lock(&platform.default_if) = Some(concord_platform::InterfaceInfo {
            name: "en9".into(),
            index: 9,
            addrs: vec![],
        });
        let found = factory
            .resolve_interface(&SockOpts::default(), "8.8.8.8".parse().unwrap())
            .unwrap();
        assert_eq!(found, Some(("en9".into(), 9)));
        assert!(
            factory
                .resolve_interface(&SockOpts::default(), addr.ip())
                .unwrap()
                .is_none()
        );

        let opts = SockOpts {
            interface: Some("no-such-if0".into()),
            ..SockOpts::default()
        };
        assert!(
            factory
                .resolve_interface(&opts, "8.8.8.8".parse().unwrap())
                .is_err()
        );
        tokio::time::sleep(Duration::from_millis(1)).await;
    }

    #[tokio::test]
    async fn tcp_options_apply_to_a_real_connection() {
        let platform = Arc::new(FakePlatform::default());
        let (_listener, addr) = loopback_listener().await;
        let opts = SockOpts {
            keep_alive_idle_secs: 30,
            keep_alive_interval_secs: 10,
            tfo: true,
            mptcp: true,
            routing_mark: Some(0),
            ..SockOpts::default()
        };
        let stream = sockets(&platform).connect_tcp(addr, &opts).await.unwrap();
        assert!(stream.nodelay().unwrap());
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        {
            let socket = socket2::SockRef::from(&stream);
            assert_eq!(
                socket.tcp_keepalive_time().unwrap(),
                Duration::from_secs(30)
            );
            assert_eq!(
                socket.tcp_keepalive_interval().unwrap(),
                Duration::from_secs(10)
            );
        }
        let quiet = SockOpts {
            disable_keep_alive: true,
            ..SockOpts::default()
        };
        sockets(&platform).connect_tcp(addr, &quiet).await.unwrap();
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[tokio::test]
    async fn keep_alive_unset_or_zero_takes_five_minutes_idle_and_75_s_between_probes() {
        let platform = Arc::new(FakePlatform::default());
        let (_listener, addr) = loopback_listener().await;
        let stream = sockets(&platform)
            .connect_tcp(addr, &SockOpts::default())
            .await
            .unwrap();
        let socket = socket2::SockRef::from(&stream);
        assert!(socket.keepalive().unwrap());
        assert_eq!(
            socket.tcp_keepalive_time().unwrap(),
            Duration::from_secs(300)
        );
        assert_eq!(
            socket.tcp_keepalive_interval().unwrap(),
            Duration::from_secs(75)
        );
    }

    #[tokio::test]
    async fn duplicate_tcp_std_shares_socket_with_independent_handle_lifetime() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let platform = Arc::new(FakePlatform::default());
        let (listener, addr) = loopback_listener().await;
        let accept = tokio::spawn(async move { listener.accept().await.unwrap().0 });
        let mut stream = sockets(&platform)
            .connect_tcp(addr, &SockOpts::default())
            .await
            .unwrap();
        let mut peer = accept.await.unwrap();

        let copy = duplicate_tcp_std(&stream).unwrap();
        assert_eq!(copy.local_addr().unwrap(), stream.local_addr().unwrap());
        assert_eq!(copy.peer_addr().unwrap(), stream.peer_addr().unwrap());

        copy.set_nodelay(false).unwrap();
        assert!(!stream.nodelay().unwrap());
        copy.set_nodelay(true).unwrap();
        assert!(stream.nodelay().unwrap());

        drop(copy);
        stream.write_all(b"ping").await.unwrap();
        let mut buf = [0u8; 4];
        peer.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"ping");
    }
}
