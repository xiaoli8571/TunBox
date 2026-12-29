mod body;
mod forward;
#[cfg(any(test, feature = "fuzzing"))]
pub(crate) mod fuzzing;
mod head;
mod target;

use std::io;
use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use base64::alphabet::STANDARD as BASE64_ALPHABET;
use base64::engine::{GeneralPurpose, GeneralPurposeConfig};
use bytes::BytesMut;
use concord_common::linger::linger;
use concord_common::quota::{OwnedQuotaGuard, Quota};
use concord_common::{InboundKind, PeekedStream, Stream};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadHalf, WriteHalf};
use tokio::time::{Instant, timeout_at};

use crate::ctx::{Client, HANDSHAKE_TIMEOUT, ListenCtx, Peer, dst_address};
use crate::spec::{Asks, Authenticated};
use body::MessageFraming;
use forward::Upstreams;
use head::{Headers, RequestHead, read_request_head};
use target::parse_authority;

const KEEP_ALIVE_IDLE: Duration = Duration::from_secs(4);
const BASIC_BASE64: GeneralPurpose = GeneralPurpose::new(
    &BASE64_ALPHABET,
    GeneralPurposeConfig::new().with_decode_allow_trailing_bits(true),
);

pub(crate) struct Session<'a, S> {
    rd: ReadHalf<S>,
    wr: WriteHalf<S>,
    rbuf: BytesMut,
    upstreams: &'a Upstreams,
    auth: ConnAuth,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Next {
    Continue,
    Close,
    /// Close while the client may still be sending the request body.
    Linger,
}

impl<S: AsyncRead + AsyncWrite + Unpin> Session<'_, S> {
    async fn linger(&mut self) {
        linger(&mut tokio::io::join(&mut self.rd, &mut self.wr)).await;
    }
}

pub(crate) fn status_text(status: u16) -> &'static str {
    match status {
        200 => "OK",
        400 => "Bad Request",
        403 => "Forbidden",
        407 => "Proxy Authentication Required",
        502 => "Bad Gateway",
        _ => "Status",
    }
}

#[derive(Clone, Copy)]
pub(super) enum ConnHeader {
    Omit,
    KeepAlive,
    Close,
}

impl ConnHeader {
    pub(super) fn write_into(self, out: &mut Vec<u8>) {
        match self {
            Self::Omit => {}
            Self::Close => out.extend_from_slice(b"Connection: close\r\n"),
            Self::KeepAlive => out.extend_from_slice(
                format!(
                    "Proxy-Connection: keep-alive\r\nConnection: keep-alive\r\nKeep-Alive: timeout={}\r\n",
                    KEEP_ALIVE_IDLE.as_secs()
                )
                .as_bytes(),
            ),
        }
    }
}

fn status_response(minor: u8, status: u16, next: Next) -> Vec<u8> {
    let mut out = format!("HTTP/1.{minor} {status} {}\r\n", status_text(status)).into_bytes();
    if status == 407 {
        out.extend_from_slice(b"Proxy-Authenticate: Basic\r\n");
    }
    out.extend_from_slice(b"Content-Length: 0\r\n");
    match next {
        Next::Continue => ConnHeader::KeepAlive,
        Next::Close | Next::Linger => ConnHeader::Close,
    }
    .write_into(&mut out);
    out.extend_from_slice(b"\r\n");
    out
}

struct Request {
    head: RequestHead,
    framing: MessageFraming,
    reuse: Reuse,
}

/// What a request asks of the connection once it is answered.
struct Reuse {
    /// `Proxy-Connection: keep-alive`, which a forwarded response may honor.
    keep_alive: bool,
    /// What follows an error reply of our own.
    after_error: Next,
}

impl Reuse {
    /// `framing` is `None` for one that does not parse.
    fn of(head: &RequestHead, framing: Option<&MessageFraming>) -> Self {
        let keep_alive = head
            .headers
            .get("Proxy-Connection")
            .is_some_and(|value| value.trim_ascii().eq_ignore_ascii_case(b"keep-alive"));
        let client_close = head.headers.has_token("Connection", "close")
            || head.headers.has_token("Proxy-Connection", "close");
        // Unread request body bytes would desync the next keep-alive request head.
        let no_body = framing.is_some_and(|framing| !framing.has_body());
        let after_error = if !no_body {
            Next::Linger
        } else if keep_alive && !client_close && head.minor >= 1 {
            Next::Continue
        } else {
            Next::Close
        };
        Reuse {
            keep_alive,
            after_error,
        }
    }
}

/// What a request's `Proxy-Authorization` holds.
enum Credential {
    Missing,
    NotBasic,
    Refused,
    Accepted(Authenticated),
}

impl Credential {
    fn read(headers: &Headers, creds: impl Asks) -> Self {
        let Some(value) = headers.get("Proxy-Authorization") else {
            return Self::Missing;
        };
        let Some(encoded) = value
            .split_at_checked(6)
            .and_then(|(s, rest)| s.eq_ignore_ascii_case(b"Basic ").then_some(rest))
            .filter(|cred| !cred.is_empty())
        else {
            return Self::NotBasic;
        };
        BASIC_BASE64
            .decode(encoded)
            .ok()
            .and_then(|plain| {
                let mut parts = plain.splitn(2, |&b| b == b':');
                creds.authenticate(parts.next().zip(parts.next()))
            })
            .map_or(Self::Refused, Self::Accepted)
    }
}

pub(super) enum ConnAuth {
    Open(Client),
    Pending,
    Trusted(Client),
}

impl ConnAuth {
    fn initial(creds: impl Asks) -> Self {
        match creds.requires() {
            false => Self::Open(Client::default()),
            true => Self::Pending,
        }
    }

    pub(super) fn client(&self) -> &Client {
        match self {
            Self::Open(client) | Self::Trusted(client) => client,
            Self::Pending => &Client::ANONYMOUS,
        }
    }

    fn authenticate(&mut self, headers: &Headers, creds: impl Asks) -> Result<bool, u16> {
        let next = match (Credential::read(headers, creds), &*self) {
            (
                Credential::Accepted(auth @ (Authenticated::Host | Authenticated::VerifiedUser(_))),
                _,
            ) => Self::Trusted(auth.into_client()),
            (Credential::Accepted(auth), Self::Open(_)) => Self::Open(auth.into_client()),
            (_, Self::Open(_)) => Self::Open(Client::default()),
            (Credential::Missing | Credential::NotBasic, Self::Pending) => return Err(407),
            (Credential::Accepted(_) | Credential::Refused, Self::Pending) => return Err(403),
            (Credential::Missing, Self::Trusted(_)) => return Ok(false),
            (_, Self::Trusted(_)) => return Err(403),
        };
        let changed = self.client() != next.client();
        *self = next;
        Ok(changed)
    }
}

/// The handshake permit and deadline a connection holds before its first request is handed
/// on: a plain request gives the permit up on entering forward or upgrade, CONNECT once its
/// 200 is written. `idle` is whether the keep-alive idle limit applies to the next head.
struct ConnPhase {
    permit: Option<OwnedQuotaGuard>,
    deadline: Option<Instant>,
    idle: bool,
}

impl ConnPhase {
    fn initial(permit: OwnedQuotaGuard, deadline: Instant) -> Self {
        Self {
            permit: Some(permit),
            deadline: Some(deadline),
            idle: false,
        }
    }

    fn keep_alive() -> Self {
        Self {
            permit: None,
            deadline: None,
            idle: true,
        }
    }

    fn head_deadline(&self, now: Instant) -> Instant {
        self.deadline.unwrap_or(now + HANDSHAKE_TIMEOUT)
    }

    fn idle_until(&self, now: Instant) -> Option<Instant> {
        self.idle.then(|| {
            let until = now + KEEP_ALIVE_IDLE;
            self.deadline.map_or(until, |deadline| until.min(deadline))
        })
    }

    fn into_challenged(mut self, now: Instant) -> Self {
        self.idle = true;
        self.deadline.get_or_insert(now + HANDSHAKE_TIMEOUT);
        self
    }

    fn take_or_acquire_permit(self, quota: &Arc<Quota>) -> Option<OwnedQuotaGuard> {
        self.permit.or_else(|| quota.try_acquire_owned(1))
    }
}

pub(super) async fn write_bounded_until<W: AsyncWrite + Unpin>(
    writer: &mut W,
    bytes: &[u8],
    deadline: Instant,
) -> io::Result<()> {
    timeout_at(deadline, async {
        writer.write_all(bytes).await?;
        writer.flush().await
    })
    .await
    .unwrap_or_else(|_| Err(io::ErrorKind::TimedOut.into()))
}

async fn read_next_request_head<S: Stream>(
    session: &mut Session<'_, S>,
    phase: &ConnPhase,
) -> io::Result<Option<RequestHead>> {
    if let Some(idle_until) = phase.idle_until(Instant::now())
        && session.rbuf.is_empty()
    {
        let read = timeout_at(idle_until, head::fill(&mut session.rd, &mut session.rbuf))
            .await
            .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))??;
        if read == 0 {
            return Ok(None);
        }
    }
    let now = Instant::now();
    let deadline = phase.head_deadline(now);
    if now >= deadline {
        return Err(io::ErrorKind::TimedOut.into());
    }
    timeout_at(
        deadline,
        read_request_head(&mut session.rd, &mut session.rbuf),
    )
    .await
    .unwrap_or_else(|_| Err(io::ErrorKind::TimedOut.into()))
}

pub(crate) async fn serve<S: Stream>(
    ctx: Arc<ListenCtx>,
    stream: S,
    peer: Peer,
    creds: impl Asks,
    permit: OwnedQuotaGuard,
    handshake_quota: Arc<Quota>,
) {
    let upstreams = Upstreams::new(ctx.clone(), peer);
    tokio::select! {
        () = serve_session(ctx, stream, peer, creds, permit, handshake_quota, &upstreams) => {}
        () = upstreams.reap_loop() => {}
    }
}

async fn serve_session<S: Stream>(
    ctx: Arc<ListenCtx>,
    stream: S,
    peer: Peer,
    creds: impl Asks,
    permit: OwnedQuotaGuard,
    handshake_quota: Arc<Quota>,
    upstreams: &Upstreams,
) {
    let (rd, wr) = tokio::io::split(stream);
    let mut session = Session {
        rd,
        wr,
        rbuf: BytesMut::new(),
        upstreams,
        auth: ConnAuth::initial(creds),
    };
    let mut phase = ConnPhase::initial(permit, Instant::now() + HANDSHAKE_TIMEOUT);

    loop {
        let head = match read_next_request_head(&mut session, &phase).await {
            Ok(Some(head)) => head,
            _ => return,
        };
        let framing = body::request_framing(head.minor, &head.method, &head.headers);
        let reuse = Reuse::of(&head, framing.as_ref().ok());
        match session.auth.authenticate(&head.headers, creds) {
            Ok(changed) => {
                if changed {
                    session.upstreams.clear();
                }
            }
            Err(status) => {
                let reply = status_response(head.minor, status, reuse.after_error);
                let now = Instant::now();
                phase = phase.into_challenged(now);
                if write_bounded_until(&mut session.wr, &reply, phase.head_deadline(now))
                    .await
                    .is_err()
                {
                    return;
                }
                match reuse.after_error {
                    Next::Continue => continue,
                    Next::Close => return,
                    Next::Linger => return session.linger().await,
                }
            }
        }
        let Ok(framing) = framing else { return };
        if head.method == "CONNECT" {
            let Some(permit) = phase.take_or_acquire_permit(&handshake_quota) else {
                return;
            };
            connect(&ctx, session, peer, head, permit).await;
            return;
        }
        phase = ConnPhase::keep_alive();
        let request = Request {
            head,
            framing,
            reuse,
        };
        if request.head.headers.has_token("Connection", "upgrade") {
            let _ = session.upgrade(request).await;
            return;
        }
        match session.forward(request).await {
            Ok(Next::Continue) => {}
            Ok(Next::Linger) => return session.linger().await,
            _ => return,
        }
    }
}

async fn connect<S: Stream>(
    ctx: &ListenCtx,
    mut session: Session<'_, S>,
    peer: Peer,
    head: RequestHead,
    permit: OwnedQuotaGuard,
) {
    let Some(authority) = parse_authority(&head.target) else {
        return;
    };
    let reply = format!("HTTP/1.{} 200 Connection established\r\n\r\n", head.minor);
    let deadline = Instant::now() + HANDSHAKE_TIMEOUT;
    if write_bounded_until(&mut session.wr, reply.as_bytes(), deadline)
        .await
        .is_err()
    {
        return;
    }
    drop(permit);
    let Session {
        rd, wr, rbuf, auth, ..
    } = session;
    let stream = rd.unsplit(wr);
    let mut meta = ctx.tcp_meta(
        InboundKind::Https,
        &peer,
        dst_address(&authority.host, authority.dial_port(false)),
        auth.client().clone(),
    );
    meta.inbound.user_agent = head
        .headers
        .get("User-Agent")
        .and_then(|agent| std::str::from_utf8(agent).ok())
        .map(Arc::from);
    if rbuf.is_empty() {
        ctx.hand_off(meta, Box::new(stream));
    } else {
        ctx.hand_off(meta, Box::new(PeekedStream::new(rbuf.to_vec(), stream)));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::spec::CredentialPolicy;

    fn headers(pairs: &[(&str, &str)]) -> Headers {
        let mut headers = Headers::default();
        for (name, value) in pairs {
            headers.push(name, value.as_bytes());
        }
        headers
    }

    fn basic(user: &str, pass: &str) -> String {
        format!("Basic {}", BASIC_BASE64.encode(format!("{user}:{pass}")))
    }

    fn auth_once(headers: &Headers, creds: CredentialPolicy<'_>) -> Result<Client, u16> {
        let mut auth = ConnAuth::initial(creds);
        auth.authenticate(headers, creds)?;
        Ok(auth.client().clone())
    }

    #[test]
    fn credentials_are_decoded_even_without_an_authenticator() {
        let open = CredentialPolicy::from_parts(None, None);
        let h = headers(&[("Proxy-Authorization", &basic("alice", "pw"))]);
        assert_eq!(auth_once(&h, open), Ok(Client::named("alice")));
        assert_eq!(auth_once(&headers(&[]), open), Ok(Client::default()));
    }

    #[test]
    fn missing_malformed_and_wrong_credentials_are_refused() {
        let spec = crate::ListenSpec {
            authentication: vec![("alice".into(), "pw".into())],
            ..Default::default()
        };
        let policy = crate::spec::Policy::from_spec(&spec);
        let creds = CredentialPolicy::from_parts(
            policy.authenticator(std::net::Ipv4Addr::LOCALHOST.into()),
            None,
        );
        assert_eq!(auth_once(&headers(&[]), creds), Err(407));
        assert_eq!(
            auth_once(&headers(&[("Proxy-Authorization", "Basic ")]), creds),
            Err(407)
        );
        assert_eq!(
            auth_once(&headers(&[("Proxy-Authorization", "Bearer tok")]), creds),
            Err(407)
        );
        let h = headers(&[("Proxy-Authorization", &basic("alice", "bad"))]);
        assert_eq!(auth_once(&h, creds), Err(403));
        let h = headers(&[("Proxy-Authorization", "Basic !!!")]);
        assert_eq!(auth_once(&h, creds), Err(403));
        let h = headers(&[(
            "Proxy-Authorization",
            &format!("Basic {}", BASIC_BASE64.encode("nocolon")),
        )]);
        assert_eq!(auth_once(&h, creds), Err(403));
        let h = headers(&[("proxy-authorization", &basic("alice", "pw").to_lowercase())]);
        assert_eq!(auth_once(&h, creds), Err(403));
        let h = headers(&[(
            "Proxy-Authorization",
            &basic("alice", "pw").replace("Basic", "bAsIc"),
        )]);
        assert_eq!(auth_once(&h, creds), Ok(Client::named("alice")));

        // Base64 with non-zero trailing bits before canonical `=` padding.
        // "alice:pw" is 8 bytes -> "YWxpY2U6cHc="; canonical 11th char 'c' (0b011100) with
        // low 2 unused bits set becomes 'f' (0b011111) -> "YWxpY2U6cHf=".
        let trailing_bits = headers(&[("Proxy-Authorization", "Basic YWxpY2U6cHf=")]);
        assert_eq!(auth_once(&trailing_bits, creds), Ok(Client::named("alice")));
    }

    fn host_policy(users: &[(&str, &str)]) -> crate::spec::Policy {
        crate::spec::Policy::from_spec(&crate::ListenSpec {
            authentication: users
                .iter()
                .map(|(user, pass)| ((*user).into(), (*pass).into()))
                .collect(),
            host_credential: Some(("host".into(), "secret".into())),
            ..Default::default()
        })
    }

    #[test]
    fn the_host_credential_passes_with_or_without_authentication_and_names_no_user() {
        let loopback = std::net::Ipv4Addr::LOCALHOST.into();
        let h = headers(&[("Proxy-Authorization", &basic("host", "secret"))]);
        for policy in [host_policy(&[]), host_policy(&[("alice", "pw")])] {
            let creds =
                CredentialPolicy::from_parts(policy.authenticator(loopback), policy.host(loopback));
            let mut state = ConnAuth::initial(creds);
            assert!(state.authenticate(&h, creds).is_ok());
            assert_eq!(state.client(), &Client::host());
            // Subsequent omitted header preserves Host without marking identity changed.
            assert_eq!(state.authenticate(&headers(&[]), creds), Ok(false));
            assert_eq!(state.client(), &Client::host());
            // Subsequent explicit wrong Basic, malformed Basic, or non-Basic on trusted Host -> 403.
            for bad in [
                basic("host", "wrong"),
                basic("alice", "wrong"),
                "Basic !!!".into(),
                "Bearer bad".into(),
            ] {
                assert_eq!(
                    state.authenticate(&headers(&[("Proxy-Authorization", &bad)]), creds),
                    Err(403),
                    "{bad}"
                );
                assert_eq!(state.client(), &Client::host());
            }
        }
    }

    #[test]
    fn a_wrong_or_remote_host_credential_is_an_ordinary_credential() {
        let loopback = std::net::Ipv4Addr::LOCALHOST.into();
        let lan = std::net::Ipv4Addr::new(192, 168, 1, 2).into();
        let wrong = headers(&[("Proxy-Authorization", &basic("host", "guess"))]);
        let right = headers(&[("Proxy-Authorization", &basic("host", "secret"))]);

        let open = host_policy(&[]);
        assert_eq!(
            auth_once(
                &wrong,
                CredentialPolicy::from_parts(None, open.host(loopback))
            ),
            Ok(Client::named("host"))
        );
        assert_eq!(
            auth_once(&right, CredentialPolicy::from_parts(None, open.host(lan))),
            Ok(Client::named("host"))
        );

        let closed = host_policy(&[("alice", "pw")]);
        let loopback_creds =
            CredentialPolicy::from_parts(closed.authenticator(loopback), closed.host(loopback));
        let lan_creds = CredentialPolicy::from_parts(closed.authenticator(lan), closed.host(lan));
        assert_eq!(auth_once(&wrong, loopback_creds), Err(403));
        assert_eq!(auth_once(&right, lan_creds), Err(403));
        assert_eq!(auth_once(&headers(&[]), loopback_creds), Err(407));
    }

    #[test]
    fn invalid_utf8_credentials_do_not_match_replacement_char() {
        let loopback = std::net::Ipv4Addr::LOCALHOST.into();
        let policy = crate::spec::Policy::from_spec(&crate::ListenSpec {
            authentication: vec![("u\u{FFFD}".into(), "p\u{FFFD}".into())],
            host_credential: Some(("h\u{FFFD}".into(), "s\u{FFFD}".into())),
            ..Default::default()
        });
        let creds =
            CredentialPolicy::from_parts(policy.authenticator(loopback), policy.host(loopback));
        let raw_header = |plain: &[u8]| {
            headers(&[(
                "Proxy-Authorization",
                &format!("Basic {}", BASIC_BASE64.encode(plain)),
            )])
        };

        assert_eq!(
            auth_once(&raw_header("u\u{FFFD}:p\u{FFFD}".as_bytes()), creds),
            Ok(Client::named("u\u{FFFD}"))
        );

        for forged in [
            &b"u\xff:p\xff"[..],
            &b"u\xef\xbf\xbd:p\xff"[..],
            &b"u\xfe:p\xef\xbf\xbd"[..],
            &b"h\xff:s\xff"[..],
        ] {
            assert_eq!(
                auth_once(&raw_header(forged), creds),
                Err(403),
                "{forged:?}"
            );
        }

        assert_eq!(
            auth_once(&raw_header("h\u{FFFD}:s\u{FFFD}".as_bytes()), creds),
            Ok(Client::host())
        );
    }

    struct EchoOnce;
    impl concord_common::FlowHandler for EchoOnce {
        fn handle_tcp(
            &self,
            _meta: concord_common::FlowMeta,
            mut stream: concord_common::BoxStream,
        ) {
            use tokio::io::AsyncReadExt as _;

            tokio::spawn(async move {
                let mut buf = [0u8; 256];
                if let Ok(n) = stream.read(&mut buf).await
                    && n > 0
                {
                    let _ = stream
                        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                        .await;
                }
            });
        }
        fn handle_udp(
            &self,
            _flow: concord_common::UdpFlow<'_>,
            _payload: concord_common::UdpPayload<'_>,
            _reply: &Arc<dyn concord_common::UdpReply>,
        ) {
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_reply_before_the_request_body_leaves_the_client_able_to_send_it() {
        use tokio::io::AsyncReadExt as _;

        let required = crate::spec::Policy::from_spec(&crate::ListenSpec {
            authentication: vec![("u".into(), "p".into())],
            ..Default::default()
        });
        let loopback = std::net::Ipv4Addr::LOCALHOST.into();
        let policy = Arc::new(crate::spec::Policy::from_spec(&crate::ListenSpec::default()));
        let snapshot = Arc::new(crate::ctx::Snapshot {
            handler: Arc::new(EchoOnce),
            policy: policy.clone(),
            tls: None,
        });
        let ctx = Arc::new(ListenCtx {
            snapshot: snapshot.clone(),
            name: Arc::from("http"),
            special: None,
        });
        let peer = Peer {
            src: "127.0.0.1:40003".parse().unwrap(),
            local: "127.0.0.1:8080".parse().unwrap(),
        };
        let open = CredentialPolicy::from_parts(None, None);
        let closed =
            CredentialPolicy::from_parts(required.authenticator(loopback), required.host(loopback));

        for (creds, target, status) in [
            (open, "http://a.test/", "200 OK"),
            (open, "ftp://a.test/", "502 Bad Gateway"),
            (
                closed,
                "http://a.test/",
                "407 Proxy Authentication Required",
            ),
        ] {
            let quota = Arc::new(Quota::new(1));
            let permit = quota.try_acquire_owned(1).unwrap();
            let (mut client, server) = tokio::io::duplex(4096);
            let head =
                format!("POST {target} HTTP/1.1\r\nHost: a.test\r\nContent-Length: 4\r\n\r\n");
            let talk = async {
                client.write_all(head.as_bytes()).await.unwrap();
                let mut reply = Vec::new();
                client.read_to_end(&mut reply).await.unwrap();
                let reply = String::from_utf8(reply).unwrap();
                assert!(
                    reply.starts_with(&format!("HTTP/1.1 {status}\r\n")),
                    "{reply}"
                );
                client.write_all(b"body").await.expect(status);
                client.shutdown().await.unwrap();
            };
            tokio::join!(
                serve(ctx.clone(), server, peer, creds, permit, quota.clone()),
                talk
            );
        }
    }

    #[tokio::test]
    async fn connect_holds_handshake_permit_during_reply_write_and_times_out_when_blocked() {
        use std::net::SocketAddr;
        use tokio::io::AsyncReadExt;

        let policy = Arc::new(crate::spec::Policy::from_spec(
            &crate::spec::ListenSpec::default(),
        ));
        let snapshot = Arc::new(crate::ctx::Snapshot {
            handler: Arc::new(EchoOnce),
            policy: policy.clone(),
            tls: None,
        });
        let ctx = Arc::new(ListenCtx {
            snapshot: snapshot.clone(),
            name: Arc::from("http"),
            special: None,
        });
        let peer = Peer {
            src: "127.0.0.1:40000".parse::<SocketAddr>().unwrap(),
            local: "127.0.0.1:8080".parse().unwrap(),
        };

        // 1. Initial CONNECT holds permit while 39-byte reply write is blocked on 8-byte duplex.
        let quota = Arc::new(Quota::new(1));
        let permit = quota.try_acquire_owned(1).unwrap();
        let (mut client, server) = tokio::io::duplex(8);
        let task = tokio::spawn({
            let ctx = ctx.clone();
            let quota = quota.clone();
            async move {
                serve(
                    ctx,
                    server,
                    peer,
                    CredentialPolicy::from_parts(None, None),
                    permit,
                    quota,
                )
                .await;
            }
        });
        client
            .write_all(b"CONNECT a.test:443 HTTP/1.1\r\nHost: a.test:443\r\n\r\n")
            .await
            .unwrap();
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }
        assert!(quota.try_acquire_owned(1).is_none());
        let mut reply = [0u8; 39];
        client.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"HTTP/1.1 200 Connection established\r\n\r\n");
        task.await.unwrap();
        assert!(quota.try_acquire_owned(1).is_some());

        // 2. Post-KeepAlive CONNECT re-acquires permit while 200 reply write is blocked!
        let quota_ka = Arc::new(Quota::new(1));
        let permit_ka = quota_ka.try_acquire_owned(1).unwrap();
        let (mut ka_client, ka_server) = tokio::io::duplex(128);
        let task_ka = tokio::spawn({
            let ctx = ctx.clone();
            let quota_ka = quota_ka.clone();
            async move {
                serve(
                    ctx,
                    ka_server,
                    peer,
                    CredentialPolicy::from_parts(None, None),
                    permit_ka,
                    quota_ka,
                )
                .await;
            }
        });
        // First request enters KeepAlive and releases initial handshake permit.
        ka_client
            .write_all(
                b"GET http://a.test/ HTTP/1.1\r\nHost: a.test\r\nProxy-Connection: keep-alive\r\n\r\n",
            )
            .await
            .unwrap();
        let mut resp = vec![0u8; 128];
        let n = ka_client.read(&mut resp).await.unwrap();
        assert!(std::str::from_utf8(&resp[..n]).unwrap().contains("200 OK"));
        assert!(
            quota_ka.try_acquire_owned(1).is_some(),
            "normal keep-alive must not hold a handshake permit"
        );
        // Hold the sole quota permit from outside so a post-KeepAlive CONNECT is rejected cleanly.
        let external = quota_ka.try_acquire_owned(1).unwrap();
        ka_client
            .write_all(b"CONNECT a.test:443 HTTP/1.1\r\nHost: a.test:443\r\n\r\n")
            .await
            .unwrap();
        tokio::time::timeout(Duration::from_secs(2), task_ka)
            .await
            .expect("post-KeepAlive CONNECT beyond handshake quota must close")
            .unwrap();
        drop(external);

        // 3. Stalled CONNECT reply write times out after HANDSHAKE_TIMEOUT and returns permit.
        let quota2 = Arc::new(Quota::new(1));
        let permit2 = quota2.try_acquire_owned(1).unwrap();
        let (mut stalled_client, stalled_server) = tokio::io::duplex(8);
        let task2 = tokio::spawn({
            let quota2 = quota2.clone();
            async move {
                serve(
                    ctx,
                    stalled_server,
                    peer,
                    CredentialPolicy::from_parts(None, None),
                    permit2,
                    quota2,
                )
                .await;
            }
        });
        stalled_client
            .write_all(b"CONNECT a.test:443 HTTP/1.1\r\nHost: a.test:443\r\n\r\n")
            .await
            .unwrap();
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }
        tokio::time::pause();
        tokio::time::advance(HANDSHAKE_TIMEOUT + Duration::from_secs(1)).await;
        tokio::time::resume();
        tokio::time::timeout(Duration::from_secs(2), task2)
            .await
            .expect("stalled CONNECT reply write must time out")
            .unwrap();
        assert!(quota2.try_acquire_owned(1).is_some());
    }

    #[tokio::test]
    async fn repeated_403_after_keep_alive_shares_single_15s_deadline() {
        use std::net::SocketAddr;
        use tokio::io::AsyncReadExt;

        struct OkOnce;
        impl concord_common::FlowHandler for OkOnce {
            fn handle_tcp(
                &self,
                _meta: concord_common::FlowMeta,
                mut stream: concord_common::BoxStream,
            ) {
                tokio::spawn(async move {
                    let mut buf = [0u8; 256];
                    if let Ok(n) = stream.read(&mut buf).await
                        && n > 0
                    {
                        let _ = stream
                            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                            .await;
                    }
                });
            }
            fn handle_udp(
                &self,
                _flow: concord_common::UdpFlow<'_>,
                _payload: concord_common::UdpPayload<'_>,
                _reply: &Arc<dyn concord_common::UdpReply>,
            ) {
            }
        }

        let spec = crate::spec::ListenSpec {
            authentication: vec![("alice".into(), "secret".into())],
            ..Default::default()
        };
        let policy = Arc::new(crate::spec::Policy::from_spec(&spec));
        let snapshot = Arc::new(crate::ctx::Snapshot {
            handler: Arc::new(OkOnce),
            policy: policy.clone(),
            tls: None,
        });
        let ctx = Arc::new(ListenCtx {
            snapshot: snapshot.clone(),
            name: Arc::from("http"),
            special: None,
        });
        let peer = Peer {
            src: "127.0.0.1:40001".parse::<SocketAddr>().unwrap(),
            local: "127.0.0.1:8080".parse().unwrap(),
        };
        let quota = Arc::new(Quota::new(2));
        let permit = quota.try_acquire_owned(1).unwrap();
        let (mut client, server) = tokio::io::duplex(4096);
        let task = tokio::spawn({
            let quota = quota.clone();
            async move {
                let creds = CredentialPolicy::from_parts(
                    policy.authenticator(peer.src.ip()),
                    policy.host(peer.src.ip()),
                );
                serve(ctx, server, peer, creds, permit, quota).await;
            }
        });

        // 1. Authenticated request enters KeepAlive (trusted).
        let authed = format!(
            "GET http://a.test/ HTTP/1.1\r\nHost: a.test\r\nProxy-Authorization: {}\r\nProxy-Connection: keep-alive\r\n\r\n",
            basic("alice", "secret")
        );
        client.write_all(authed.as_bytes()).await.unwrap();
        let mut buf = [0u8; 256];
        let n = client.read(&mut buf).await.unwrap();
        assert!(std::str::from_utf8(&buf[..n]).unwrap().contains("200 OK"));

        // 2. Repeated 403 rejections on explicit wrong credentials after KeepAlive must share
        //    ONE 15 s deadline (not reset per 403).
        tokio::time::pause();
        let bad = format!(
            "GET http://a.test/ HTTP/1.1\r\nHost: a.test\r\nProxy-Authorization: {}\r\nProxy-Connection: keep-alive\r\n\r\n",
            basic("alice", "wrong")
        );
        for round in 0..5 {
            if round > 0 {
                tokio::time::advance(Duration::from_secs(3)).await;
            }
            client.write_all(bad.as_bytes()).await.unwrap();
            let n = client.read(&mut buf).await.unwrap();
            assert!(
                std::str::from_utf8(&buf[..n]).unwrap().contains("403"),
                "round {round} expected 403"
            );
        }
        // 12 s elapsed across 4 intervals; advancing 3.5 s crosses the single 15 s deadline
        // while still < 4 s since the last 403. Assert closure WITHOUT resuming the clock so a
        // regression resetting the 15 s deadline per rejection cannot pass via the 4 s idle timer!
        tokio::time::advance(Duration::from_millis(3500)).await;
        for _ in 0..16 {
            if task.is_finished() {
                break;
            }
            tokio::task::yield_now().await;
        }
        assert!(
            task.is_finished(),
            "repeated 403 after KeepAlive must close at single 15 s deadline before 4 s idle"
        );
        task.await.unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn keep_alive_honors_four_second_idle_timeout_and_bounds_partial_subsequent_head() {
        use std::future::Future;
        use std::pin::Pin;

        use futures_util::{FutureExt, poll};
        use tokio::io::{AsyncReadExt, DuplexStream};

        async fn request(
            client: &mut DuplexStream,
            server: Pin<&mut impl Future<Output = ()>>,
            host: &str,
        ) {
            let get = format!(
                "GET http://{host}/ HTTP/1.1\r\nHost: {host}\r\nProxy-Connection: keep-alive\r\n\r\n"
            );
            client.write_all(get.as_bytes()).await.unwrap();
            let response = async {
                let mut buffered = BytesMut::new();
                let (reply, _) = head::read_response_head_bounded(
                    client,
                    &mut buffered,
                    head::MAX_RESPONSE_HEAD,
                )
                .await
                .unwrap()
                .expect("expected a complete response");
                assert_eq!(reply.status, 200);
                if buffered.len() < 2 {
                    let mut rest = [0; 2];
                    let n = 2 - buffered.len();
                    client.read_exact(&mut rest[..n]).await.unwrap();
                    buffered.extend_from_slice(&rest[..n]);
                }
                assert_eq!(&buffered[..], b"ok");
            };
            tokio::select! {
                () = server => panic!("proxy closed before the response"),
                result = tokio::time::timeout(Duration::from_secs(1), response) => {
                    result.expect("the in-memory origin did not respond");
                }
            }
        }

        let default_spec = crate::ListenSpec::default();
        let policy = Arc::new(crate::spec::Policy::from_spec(&default_spec));
        let snapshot = Arc::new(crate::ctx::Snapshot {
            handler: Arc::new(EchoOnce),
            policy: policy.clone(),
            tls: None,
        });
        let ctx = Arc::new(ListenCtx {
            snapshot: snapshot.clone(),
            name: Arc::from("http"),
            special: None,
        });
        let peer = Peer {
            src: "127.0.0.1:40002".parse().unwrap(),
            local: "127.0.0.1:8080".parse().unwrap(),
        };
        let connect = || {
            let quota = Arc::new(Quota::new(1));
            let permit = quota.try_acquire_owned(1).unwrap();
            let (client, server) = tokio::io::duplex(4096);
            (
                client,
                serve(
                    ctx.clone(),
                    server,
                    peer,
                    CredentialPolicy::from_parts(None, None),
                    permit,
                    quota,
                ),
            )
        };
        let before_idle = Duration::from_millis(3999);
        let last_ms = Duration::from_millis(1);
        let mut eof = [0u8; 1];

        let (mut client, server) = connect();
        let mut server = std::pin::pin!(server);
        request(&mut client, server.as_mut(), "a.test").await;
        assert!(poll!(server.as_mut()).is_pending());
        tokio::time::advance(before_idle).await;
        assert!(
            poll!(server.as_mut()).is_pending(),
            "closed before four seconds"
        );
        request(&mut client, server.as_mut(), "b.test").await;
        assert!(poll!(server.as_mut()).is_pending());
        tokio::time::advance(before_idle).await;
        assert!(poll!(server.as_mut()).is_pending());
        tokio::time::advance(last_ms).await;
        assert!(
            poll!(server.as_mut()).is_ready(),
            "idle connection must close at four seconds"
        );
        assert_eq!(client.read(&mut eof).now_or_never().unwrap().unwrap(), 0);

        let (mut client, server) = connect();
        let mut server = std::pin::pin!(server);
        request(&mut client, server.as_mut(), "a.test").await;
        client
            .write_all(b"GET http://a.test/ HTTP/1.1\r\n")
            .await
            .unwrap();
        assert!(poll!(server.as_mut()).is_pending());
        tokio::time::advance(HANDSHAKE_TIMEOUT - last_ms).await;
        assert!(poll!(server.as_mut()).is_pending());
        tokio::time::advance(last_ms).await;
        assert!(
            poll!(server.as_mut()).is_ready(),
            "partial head must time out at its handshake deadline"
        );
        assert_eq!(client.read(&mut eof).now_or_never().unwrap().unwrap(), 0);
    }

    #[tokio::test]
    async fn prebuffered_next_request_head_and_auth_strict_basic_prefix() {
        use std::net::SocketAddr;

        // 1. Reverted trim_ascii: extra space after "Basic " must fail base64 decode, matching baseline.
        let spec = crate::spec::ListenSpec {
            authentication: vec![("alice".into(), "secret".into())],
            ..Default::default()
        };
        let policy = crate::spec::Policy::from_spec(&spec);
        let creds = CredentialPolicy::from_parts(
            policy.authenticator("127.0.0.1".parse().unwrap()),
            policy.host("127.0.0.1".parse().unwrap()),
        );
        let encoded = BASIC_BASE64.encode("alice:secret");
        assert_eq!(
            auth_once(
                &headers(&[("Proxy-Authorization", &format!("Basic {encoded}"))]),
                creds
            ),
            Ok(Client::named("alice"))
        );
        assert_eq!(
            auth_once(
                &headers(&[("Proxy-Authorization", &format!("Basic  {encoded}"))]),
                creds
            ),
            Err(403),
            "extra space after Basic prefix must not be trimmed"
        );

        // 2. When the next request head is ALREADY buffered in rbuf, crossing the 15 s deadline
        //    must reject it immediately instead of parsing or issuing another 407.
        tokio::time::pause();
        let ctx = Arc::new(ListenCtx {
            snapshot: crate::ctx::Snapshot::unset(),
            name: Arc::from("http"),
            special: None,
        });
        let peer = Peer {
            src: "127.0.0.1:40002".parse::<SocketAddr>().unwrap(),
            local: "127.0.0.1:8080".parse().unwrap(),
        };
        let upstreams = Upstreams::new(ctx, peer);
        let (_client, server) = tokio::io::duplex(4096);
        let (rd, wr) = tokio::io::split(server);
        let mut rbuf = BytesMut::from(
            &b"GET http://a.test/next HTTP/1.1\r\nHost: a.test\r\nProxy-Connection: keep-alive\r\n\r\n"[..],
        );
        let mut session = Session {
            rd,
            wr,
            rbuf: rbuf.split(),
            upstreams: &upstreams,
            auth: ConnAuth::Open(Client::default()),
        };
        let deadline = Instant::now() + HANDSHAKE_TIMEOUT;
        let phase = ConnPhase {
            permit: None,
            deadline: Some(deadline),
            idle: true,
        };
        tokio::time::advance(HANDSHAKE_TIMEOUT).await;
        let err = read_next_request_head(&mut session, &phase)
            .await
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
    }
}
