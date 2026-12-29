use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use concord_common::Address;
use concord_common::addr::unmap;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::ctx::dst_address;
use crate::spec::{Asks, Authenticated};

mod answer;

pub(crate) use answer::Answering;

const ATYP_IPV4: u8 = 1;
const ATYP_DOMAIN: u8 = 3;
const ATYP_IPV6: u8 = 4;
const CMD_CONNECT: u8 = 1;
const CMD_UDP_ASSOCIATE: u8 = 3;
const METHOD_PASSWORD: u8 = 2;
const METHOD_NONE_ACCEPTABLE: u8 = 0xff;
pub(crate) const REP_GENERAL_FAILURE: u8 = 1;
pub(crate) const REP_NOT_ALLOWED: u8 = 2;
pub(crate) const REP_COMMAND_NOT_SUPPORTED: u8 = 7;
pub(crate) const REP_ADDRESS_TYPE_NOT_SUPPORTED: u8 = 8;

/// A UDP header is three bytes and an address of at most 1 + 1 + 255 + 2.
pub(crate) const MAX_UDP_HEADER: usize = 3 + 1 + 1 + 255 + 2;

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum UdpBindTarget {
    Socket(SocketAddr),
    UnsupportedAtyp,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Command {
    Connect(Address),
    UdpAssociate(UdpBindTarget),
}

pub(crate) struct Request {
    pub(crate) command: Command,
    pub(crate) auth: Authenticated,
}

fn refused(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

pub(crate) struct Writer<'a> {
    out: &'a mut [u8],
    at: usize,
}

impl<'a> Writer<'a> {
    pub(crate) fn new(out: &'a mut [u8]) -> Self {
        Writer { out, at: 0 }
    }

    pub(crate) fn put(&mut self, bytes: &[u8]) {
        if let Some(slot) = self.out.get_mut(self.at..self.at + bytes.len()) {
            slot.copy_from_slice(bytes);
            self.at += bytes.len();
        }
    }
}

pub(crate) fn addr_len(addr: &Address) -> io::Result<usize> {
    Ok(match addr {
        Address::Socket(SocketAddr::V4(_)) => 1 + 4 + 2,
        Address::Socket(SocketAddr::V6(_)) => 1 + 16 + 2,
        Address::Domain(host, _) if host.len() <= 255 => 1 + 1 + host.len() + 2,
        Address::Domain(..) => return Err(refused("domain name longer than 255 bytes")),
    })
}

/// `out` must be `addr_len(addr)` bytes. An IPv4-mapped address goes out as IPv4.
pub(crate) fn write_addr(out: &mut Writer<'_>, addr: &Address) {
    match addr {
        Address::Socket(sock) => match unmap(sock.ip()) {
            IpAddr::V4(ip) => {
                out.put(&[ATYP_IPV4]);
                out.put(&ip.octets());
            }
            IpAddr::V6(ip) => {
                out.put(&[ATYP_IPV6]);
                out.put(&ip.octets());
            }
        },
        Address::Domain(host, _) => {
            out.put(&[ATYP_DOMAIN, host.len() as u8]);
            out.put(host.as_bytes());
        }
    }
    out.put(&addr.port().to_be_bytes());
}

enum WireAddr {
    Socket(SocketAddr),
    Domain(String, u16),
    UnsupportedAtyp,
}

async fn read_wire_addr<S: AsyncRead + Unpin>(io: &mut S) -> io::Result<WireAddr> {
    match io.read_u8().await? {
        ATYP_IPV4 => {
            let mut octets = [0u8; 4];
            io.read_exact(&mut octets).await?;
            let port = io.read_u16().await?;
            Ok(WireAddr::Socket(SocketAddr::new(
                Ipv4Addr::from(octets).into(),
                port,
            )))
        }
        ATYP_IPV6 => {
            let mut octets = [0u8; 16];
            io.read_exact(&mut octets).await?;
            let port = io.read_u16().await?;
            Ok(WireAddr::Socket(SocketAddr::new(
                Ipv6Addr::from(octets).into(),
                port,
            )))
        }
        ATYP_DOMAIN => {
            let len = usize::from(io.read_u8().await?);
            let mut name = [0u8; 255];
            let name = name
                .get_mut(..len)
                .ok_or_else(|| refused("invalid domain length"))?;
            io.read_exact(name).await?;
            let port = io.read_u16().await?;
            Ok(WireAddr::Domain(
                String::from_utf8_lossy(name).into_owned(),
                port,
            ))
        }
        _ => Ok(WireAddr::UnsupportedAtyp),
    }
}

fn udp_bind_target(addr: WireAddr) -> UdpBindTarget {
    match addr {
        WireAddr::Socket(sock) => UdpBindTarget::Socket(sock),
        WireAddr::Domain(..) | WireAddr::UnsupportedAtyp => UdpBindTarget::UnsupportedAtyp,
    }
}

async fn reject_auth<S: AsyncWrite + Unpin, T>(io: &mut S) -> io::Result<T> {
    io.write_all(&[1, 1]).await?;
    io.flush().await?;
    Err(refused("auth failed"))
}

async fn reject_request<S: AsyncWrite + Unpin, T>(
    io: &mut S,
    rep: u8,
    message: &'static str,
) -> io::Result<T> {
    reply_error(io, rep).await?;
    Err(refused(message))
}

/// `transport/socks5.ServerHandshake`: password auth is selected whenever required or
/// when the client offers only method `0x02`. UDP ASSOCIATE preserves wire ATYP so
/// unsupported types receive `0x08`.
pub(crate) async fn server_handshake<S>(io: &mut S, creds: impl Asks) -> io::Result<Request>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut head = [0u8; 2];
    io.read_exact(&mut head).await?;
    let count = usize::from(head[1]);
    let mut methods = [0u8; 255];
    let methods = methods
        .get_mut(..count)
        .ok_or_else(|| refused("invalid method count"))?;
    io.read_exact(methods).await?;

    if creds.requires() && !methods.contains(&METHOD_PASSWORD) {
        io.write_all(&[5, METHOD_NONE_ACCEPTABLE]).await?;
        io.flush().await?;
        return Err(refused("no acceptable authentication method"));
    }
    let auth = if creds.requires() || methods == [METHOD_PASSWORD] {
        io.write_all(&[5, 2]).await?;
        io.flush().await?;
        let mut header = [0u8; 2];
        io.read_exact(&mut header).await?;
        let user_len = usize::from(header[1]);
        if user_len == 0 {
            return reject_auth(io).await;
        }
        let mut user_buf = [0u8; 255];
        let user = user_buf
            .get_mut(..user_len)
            .ok_or_else(|| refused("invalid user length"))?;
        io.read_exact(user).await?;

        let pass_len = usize::from(io.read_u8().await?);
        if pass_len == 0 {
            return reject_auth(io).await;
        }
        let mut pass_buf = [0u8; 255];
        let pass = pass_buf
            .get_mut(..pass_len)
            .ok_or_else(|| refused("invalid password length"))?;
        io.read_exact(pass).await?;

        let Some(auth) = creds.authenticate(Some((user, pass))) else {
            return reject_auth(io).await;
        };
        io.write_all(&[1, 0]).await?;
        io.flush().await?;
        auth
    } else {
        io.write_all(&[5, 0]).await?;
        io.flush().await?;
        Authenticated::Unverified(None)
    };

    let mut request = [0u8; 3];
    io.read_exact(&mut request).await?;
    let command = match (request[1], read_wire_addr(io).await?) {
        (CMD_CONNECT, WireAddr::Socket(sock)) => Command::Connect(Address::from(sock)),
        (CMD_CONNECT, WireAddr::Domain(name, _)) if name.is_empty() => {
            return Err(refused("empty domain name"));
        }
        (CMD_CONNECT, WireAddr::Domain(name, port)) => Command::Connect(dst_address(&name, port)),
        (CMD_CONNECT, WireAddr::UnsupportedAtyp) => {
            return reject_request(
                io,
                REP_ADDRESS_TYPE_NOT_SUPPORTED,
                "address type not supported",
            )
            .await;
        }
        (CMD_UDP_ASSOCIATE, addr) => Command::UdpAssociate(udp_bind_target(addr)),
        _ => return reject_request(io, REP_COMMAND_NOT_SUPPORTED, "command not supported").await,
    };

    Ok(Request { command, auth })
}

/// A UDP client sends its first datagram as soon as it reads this, so UDP
/// ASSOCIATE binds its relay socket before sending the success reply.
pub(crate) async fn reply_success<S>(io: &mut S, local: SocketAddr) -> io::Result<()>
where
    S: AsyncWrite + Unpin,
{
    let bound = Address::Socket(local);
    let mut reply = [0u8; 3 + 1 + 16 + 2];
    let len = 3 + addr_len(&bound)?;
    {
        let mut out = Writer::new(&mut reply);
        out.put(&[5, 0, 0]);
        write_addr(&mut out, &bound);
    }
    io.write_all(reply.get(..len).unwrap_or_default()).await?;
    io.flush().await
}

pub(crate) async fn reply_error<S>(io: &mut S, rep: u8) -> io::Result<()>
where
    S: AsyncWrite + Unpin,
{
    io.write_all(&[5, rep, 0, ATYP_IPV4, 0, 0, 0, 0, 0, 0])
        .await?;
    io.flush().await
}

/// Splits `RSV RSV FRAG ATYP DST.ADDR DST.PORT` off a datagram. Reserved
/// bytes must be zero and a fragmented datagram is refused, as upstream does.
pub(crate) fn decode_udp(packet: &[u8]) -> Option<(Address, usize)> {
    let [0, 0, 0, atyp, rest @ ..] = packet else {
        return None;
    };
    let (addr, used) = match *atyp {
        ATYP_IPV4 => {
            let (octets, tail) = rest.split_first_chunk::<4>()?;
            let (port, _) = tail.split_first_chunk::<2>()?;
            (
                Address::Socket(SocketAddr::new(
                    Ipv4Addr::from(*octets).into(),
                    u16::from_be_bytes(*port),
                )),
                4 + 2,
            )
        }
        ATYP_IPV6 => {
            let (octets, tail) = rest.split_first_chunk::<16>()?;
            let (port, _) = tail.split_first_chunk::<2>()?;
            (
                Address::from(SocketAddr::new(
                    Ipv6Addr::from(*octets).into(),
                    u16::from_be_bytes(*port),
                )),
                16 + 2,
            )
        }
        ATYP_DOMAIN => {
            let (&len, tail) = rest.split_first()?;
            let len = usize::from(len);
            let name = tail.get(..len)?;
            let (port, _) = tail.get(len..)?.split_first_chunk::<2>()?;
            let host = String::from_utf8_lossy(name);
            if host.trim_end_matches('.').is_empty() {
                return None;
            }
            (dst_address(&host, u16::from_be_bytes(*port)), 1 + len + 2)
        }
        _ => return None,
    };
    Some((addr, 4 + used))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::spec::{CredentialPolicy, ListenSpec, Policy};

    fn policy(user: &str, pass: &str) -> Policy {
        Policy::from_spec(&ListenSpec {
            authentication: vec![(user.into(), pass.into())],
            ..Default::default()
        })
    }

    fn local() -> SocketAddr {
        "127.0.0.1:7890".parse().unwrap()
    }

    async fn run(
        client: &[u8],
        auth: Option<&crate::spec::Authenticator>,
    ) -> (io::Result<Request>, Vec<u8>) {
        run_as(client, auth, None).await
    }

    async fn run_as(
        client: &[u8],
        auth: Option<&crate::spec::Authenticator>,
        host: Option<&crate::spec::HostCredential>,
    ) -> (io::Result<Request>, Vec<u8>) {
        let (mut near, far) = tokio::io::duplex(1024);
        let mut far = far;
        near.write_all(client).await.unwrap();
        near.shutdown().await.unwrap();
        let creds = CredentialPolicy::from_parts(auth, host);
        let result = match server_handshake(&mut far, creds).await {
            Ok(request) => reply_success(&mut far, local()).await.map(|()| request),
            Err(err) => Err(err),
        };
        drop(far);
        let mut reply = Vec::new();
        near.read_to_end(&mut reply).await.unwrap();
        (result, reply)
    }

    #[tokio::test]
    async fn connect_without_auth_replies_with_the_local_address() {
        let (result, reply) = run(
            &[5, 1, 0, 5, 1, 0, 3, 3, b'a', b'.', b'b', 0x01, 0xbb],
            None,
        )
        .await;
        let request = result.unwrap();
        assert_eq!(request.command, Command::Connect(Address::new("a.b", 443)));
        assert_eq!(request.auth, Authenticated::Unverified(None));
        assert_eq!(reply, [5, 0, 5, 0, 0, 1, 127, 0, 0, 1, 0x1e, 0xd2]);
    }

    #[tokio::test]
    async fn a_client_offering_only_password_auth_is_accepted_with_any_credentials() {
        let wire = [5, 1, 2, 1, 1, b'u', 1, b'p', 5, 1, 0, 1, 1, 2, 3, 4, 0, 80];
        let (result, reply) = run(&wire, None).await;
        let request = result.unwrap();
        assert_eq!(
            request.auth,
            Authenticated::Unverified(Some(std::sync::Arc::from("u")))
        );
        assert_eq!(
            request.command,
            Command::Connect(Address::new("1.2.3.4", 80))
        );
        assert_eq!(reply.get(..4), Some(&[5, 2, 1, 0][..]));
    }

    #[tokio::test]
    async fn configured_auth_refuses_a_wrong_password_with_0x01_0x01() {
        let policy = policy("u", "p");
        let auth = policy.authenticator(std::net::Ipv4Addr::LOCALHOST.into());
        let (result, reply) = run(&[5, 1, 2, 1, 1, b'u', 1, b'x'], auth).await;
        assert!(result.is_err());
        assert_eq!(reply, [5, 2, 1, 1]);
        let (result, reply) = run(
            &[5, 1, 2, 1, 1, b'u', 1, b'p', 5, 1, 0, 1, 9, 9, 9, 9, 0, 1],
            auth,
        )
        .await;
        assert_eq!(
            result.unwrap().auth,
            Authenticated::VerifiedUser(Some(std::sync::Arc::from("u")))
        );
        assert_eq!(reply.get(..4), Some(&[5, 2, 1, 0][..]));
    }

    #[tokio::test]
    async fn the_host_credential_passes_configured_auth_and_names_no_user() {
        let policy = Policy::from_spec(&ListenSpec {
            authentication: vec![("u".into(), "p".into())],
            host_credential: Some(("h".into(), "s".into())),
            ..Default::default()
        });
        let loopback = std::net::Ipv4Addr::LOCALHOST.into();
        let (auth, host) = (policy.authenticator(loopback), policy.host(loopback));
        let wire = [5, 1, 2, 1, 1, b'h', 1, b's', 5, 1, 0, 1, 9, 9, 9, 9, 0, 1];
        let (result, reply) = run_as(&wire, auth, host).await;
        assert_eq!(result.unwrap().auth, Authenticated::Host);
        assert_eq!(reply.get(..4), Some(&[5, 2, 1, 0][..]));
        let (result, reply) = run_as(&[5, 1, 2, 1, 1, b'h', 1, b'x'], auth, host).await;
        assert!(result.is_err());
        assert_eq!(reply, [5, 2, 1, 1]);
    }

    #[tokio::test]
    async fn empty_user_or_password_is_refused() {
        let policy = policy("u", "p");
        let auth = policy.authenticator(std::net::Ipv4Addr::LOCALHOST.into());
        let (result, reply) = run(&[5, 1, 2, 1, 0], auth).await;
        assert!(result.is_err());
        assert_eq!(reply, [5, 2, 1, 1]);
        let (result, reply) = run(&[5, 1, 2, 1, 1, b'u', 0], auth).await;
        assert!(result.is_err());
        assert_eq!(reply, [5, 2, 1, 1]);
    }

    #[tokio::test]
    async fn bind_unknown_commands_and_unknown_address_types_get_their_reply_codes() {
        for (request, rep) in [
            (&[5, 2, 0, 1, 1, 2, 3, 4, 0, 80][..], 7),
            (&[5, 9, 0, 9, 1, 2, 3, 4, 0, 80], 7),
            (&[5, 1, 0, 9, 1, 2, 3, 4, 0, 80], 8),
        ] {
            let mut wire = vec![5, 1, 0];
            wire.extend_from_slice(request);
            let (result, reply) = run(&wire, None).await;
            assert!(result.is_err());
            assert_eq!(reply, [5, 0, 5, rep, 0, 1, 0, 0, 0, 0, 0, 0], "{request:?}");
        }
    }

    #[tokio::test]
    async fn required_auth_without_a_password_method_is_answered_0xff() {
        let policy = policy("u", "p");
        let auth = policy.authenticator(std::net::Ipv4Addr::LOCALHOST.into());
        for greeting in [&[5, 1, 0][..], &[5, 2, 0, 1]] {
            let (result, reply) = run(greeting, auth).await;
            assert!(result.is_err());
            assert_eq!(reply, [5, 0xff], "{greeting:?}");
        }
    }

    #[tokio::test]
    async fn an_empty_domain_and_a_truncated_request_are_errors() {
        let (result, _) = run(&[5, 1, 0, 5, 1, 0, 3, 0, 0, 80], None).await;
        assert!(result.is_err());
        let (result, _) = run(&[5, 1, 0, 5, 1], None).await;
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn the_udp_associate_reply_carries_the_ipv6_local_address() {
        let (mut near, mut far) = tokio::io::duplex(1024);
        near.write_all(&[5, 1, 0, 5, 3, 0, 1, 0, 0, 0, 0, 0, 0])
            .await
            .unwrap();
        let v6: SocketAddr = "[::1]:7890".parse().unwrap();
        let request = server_handshake(&mut far, CredentialPolicy::from_parts(None, None))
            .await
            .unwrap();
        assert_eq!(
            request.command,
            Command::UdpAssociate(UdpBindTarget::Socket("0.0.0.0:0".parse().unwrap()))
        );
        reply_success(&mut far, v6).await.unwrap();
        drop(far);
        let mut reply = Vec::new();
        near.read_to_end(&mut reply).await.unwrap();
        assert_eq!(reply.get(2..5), Some(&[5, 0, 0][..]));
        assert_eq!(reply.get(5), Some(&4));
        assert_eq!(reply.len(), 2 + 3 + 1 + 16 + 2);
    }

    #[tokio::test]
    async fn udp_associate_preserves_unsupported_wire_atyp_for_numeric_domain_and_unknown_type() {
        let numeric_domain = [
            5,
            1,
            0,
            5,
            3,
            0,
            ATYP_DOMAIN,
            9,
            b'1',
            b'2',
            b'7',
            b'.',
            b'0',
            b'.',
            b'0',
            b'.',
            b'1',
            0,
            0,
        ];
        let (result, _) = run(&numeric_domain, None).await;
        assert_eq!(
            result.unwrap().command,
            Command::UdpAssociate(UdpBindTarget::UnsupportedAtyp)
        );

        let unknown_atyp = [5, 1, 0, 5, 3, 0, 9, 1, 2, 3, 4, 0, 80];
        let (result, _) = run(&unknown_atyp, None).await;
        assert_eq!(
            result.unwrap().command,
            Command::UdpAssociate(UdpBindTarget::UnsupportedAtyp)
        );
    }

    #[test]
    fn udp_datagrams_decode_for_each_address_type() {
        let mut v4 = vec![0, 0, 0, 1, 8, 8, 4, 4, 0, 53];
        v4.extend_from_slice(b"payload");
        let (addr, used) = decode_udp(&v4).unwrap();
        assert_eq!(addr, Address::new("8.8.4.4", 53));
        assert_eq!(v4.get(used..), Some(&b"payload"[..]));

        let domain = [0, 0, 0, 3, 3, b'a', b'.', b'b', 1, 187, 9];
        let (addr, used) = decode_udp(&domain).unwrap();
        assert_eq!(addr, Address::new("a.b", 443));
        assert_eq!(used, domain.len() - 1);

        let mut v6 = vec![0, 0, 0, 4];
        v6.extend_from_slice(&Ipv6Addr::LOCALHOST.octets());
        v6.extend_from_slice(&[0, 80]);
        assert_eq!(decode_udp(&v6).unwrap().0, Address::new("::1", 80));
    }

    #[test]
    fn fragmented_reserved_and_truncated_datagrams_are_refused() {
        assert!(decode_udp(&[0, 0, 1, 1, 1, 2, 3, 4, 0, 80]).is_none());
        assert!(decode_udp(&[0, 1, 0, 1, 1, 2, 3, 4, 0, 80]).is_none());
        assert!(decode_udp(&[1, 0, 0, 1, 1, 2, 3, 4, 0, 80]).is_none());
        assert!(decode_udp(&[0, 0, 0, 1, 1, 2, 3, 4, 0]).is_none());
        assert!(decode_udp(&[0, 0, 0, 3, 0, 0, 80]).is_none());
        assert!(decode_udp(&[0, 0, 0, 3, 1, b'.', 0, 80]).is_none());
        assert!(decode_udp(&[0, 0, 0, 3, 9, b'a', 0, 80]).is_none());
        assert!(decode_udp(&[0, 0, 0, 7, 1, 2, 3, 4, 0, 80]).is_none());
        assert!(decode_udp(&[0, 0, 0, 1]).is_none());
    }

    #[test]
    fn headers_encode_in_place_and_round_trip() {
        for addr in [
            Address::new("1.2.3.4", 9),
            Address::new("2001:db8::1", 9),
            Address::new("example.com", 9),
        ] {
            let len = 3 + addr_len(&addr).unwrap();
            let mut buf = vec![0u8; len];
            let mut out = Writer::new(&mut buf);
            out.put(&[0, 0, 0]);
            write_addr(&mut out, &addr);
            assert_eq!(decode_udp(&buf), Some((addr, len)));
        }
    }

    #[test]
    fn an_overlong_domain_cannot_be_encoded() {
        assert!(addr_len(&Address::new(&"a".repeat(256), 1)).is_err());
    }

    #[tokio::test]
    async fn invalid_utf8_credentials_do_not_match_replacement_char() {
        let loopback = std::net::Ipv4Addr::LOCALHOST.into();
        let policy = Policy::from_spec(&ListenSpec {
            authentication: vec![("u\u{FFFD}".into(), "p\u{FFFD}".into())],
            host_credential: Some(("h\u{FFFD}".into(), "s\u{FFFD}".into())),
            ..Default::default()
        });
        let (auth, host) = (policy.authenticator(loopback), policy.host(loopback));
        let wire = |user: &[u8], pass: &[u8]| {
            let mut buf = vec![5, 1, 2, 1, user.len() as u8];
            buf.extend_from_slice(user);
            buf.push(pass.len() as u8);
            buf.extend_from_slice(pass);
            buf.extend_from_slice(&[5, 1, 0, 1, 1, 2, 3, 4, 0, 80]);
            buf
        };

        let (ok, _) = run_as(
            &wire("u\u{FFFD}".as_bytes(), "p\u{FFFD}".as_bytes()),
            auth,
            host,
        )
        .await;
        assert_eq!(
            ok.unwrap().auth,
            Authenticated::VerifiedUser(Some(std::sync::Arc::from("u\u{FFFD}")))
        );

        let (ok_host, _) = run_as(
            &wire("h\u{FFFD}".as_bytes(), "s\u{FFFD}".as_bytes()),
            auth,
            host,
        )
        .await;
        assert_eq!(ok_host.unwrap().auth, Authenticated::Host);

        for (user, pass) in [
            (&b"u\xff"[..], &b"p\xff"[..]),
            ("u\u{FFFD}".as_bytes(), &b"p\xff"[..]),
            (&b"u\xfe"[..], "p\u{FFFD}".as_bytes()),
            (&b"h\xff"[..], &b"s\xff"[..]),
        ] {
            let (res, reply) = run_as(&wire(user, pass), auth, host).await;
            assert!(res.is_err(), "{user:?}:{pass:?}");
            assert_eq!(reply, [5, 2, 1, 1]);
        }
    }

    #[tokio::test]
    async fn required_auth_selects_password_even_when_client_offers_no_auth_and_password() {
        let policy = Policy::from_spec(&ListenSpec {
            authentication: vec![("alice".into(), "pw".into())],
            ..Default::default()
        });
        let auth = policy.authenticator(std::net::Ipv4Addr::LOCALHOST.into());

        // Client offers both No-Auth (0x00) and Username/Password (0x02): Required mode must choose 0x02.
        let mut ok_wire = vec![5, 2, 0, 2, 1, 5];
        ok_wire.extend_from_slice(b"alice");
        ok_wire.push(2);
        ok_wire.extend_from_slice(b"pw");
        ok_wire.extend_from_slice(&[5, 1, 0, 1, 1, 2, 3, 4, 0, 80]);
        let (result, reply) = run_as(&ok_wire, auth, None).await;
        let req = result.expect("valid password must succeed when both 0x00 and 0x02 are offered");
        assert_eq!(
            req.auth,
            Authenticated::VerifiedUser(Some(std::sync::Arc::from("alice")))
        );
        assert_eq!(reply, [5, 2, 1, 0, 5, 0, 0, 1, 127, 0, 0, 1, 0x1e, 0xd2]);

        let mut bad_wire = vec![5, 2, 0, 2, 1, 5];
        bad_wire.extend_from_slice(b"alice");
        bad_wire.push(3);
        bad_wire.extend_from_slice(b"bad");
        let (result, reply) = run_as(&bad_wire, auth, None).await;
        assert!(result.is_err());
        assert_eq!(reply, [5, 2, 1, 1]);
    }
}
