use std::error::Error;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU8, Ordering};
use std::task::{Context, Poll, ready};

use concord_common::stream::split_with_lock;
use concord_common::stream_buffer::{ReadBufferOptions, StreamBuffer};
use concord_common::{Address, Answer, BoxRead, BoxStream, BoxWrite, Joined, OwnedTcp, Stream};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;

use super::{ATYP_IPV4, REP_GENERAL_FAILURE, REP_NOT_ALLOWED, Writer, addr_len, write_addr};

const REP_SUCCEEDED: u8 = 0;
const REP_NETWORK_UNREACHABLE: u8 = 3;
const REP_HOST_UNREACHABLE: u8 = 4;
const REP_CONNECTION_REFUSED: u8 = 5;

/// The order sing's `ReplyCodeForError` (`protocol/socks/socks5/protocol.go:42-54`) tries
/// `errors.Is` for each code, each search covering the whole error tree.
const BY_PRIORITY: [u8; 5] = [
    REP_NETWORK_UNREACHABLE,
    REP_HOST_UNREACHABLE,
    REP_CONNECTION_REFUSED,
    REP_NOT_ALLOWED,
    REP_GENERAL_FAILURE,
];

pub(crate) fn reply_code(err: &io::Error) -> u8 {
    let rank = |code| BY_PRIORITY.iter().position(|&known| known == code);
    let mut best = REP_GENERAL_FAILURE;
    let mut pending: Vec<&(dyn Error + 'static)> = vec![err];
    while let Some(err) = pending.pop() {
        if let Some(joined) = err.downcast_ref::<Joined>() {
            pending.extend(joined.0.iter().map(|err| err as &(dyn Error + 'static)));
        } else if let Some(io) = err.downcast_ref::<io::Error>() {
            if let Some(code) = errno_code(io)
                && rank(code) < rank(best)
            {
                best = code;
            }
            pending.extend(io.get_ref().map(|inner| inner as &(dyn Error + 'static)));
        } else {
            pending.extend(err.source());
        }
    }
    best
}

/// Only an OS error counts, as only a `syscall.Errno` matches in sing: a kind Concord gives its
/// own errors, such as a rejection's `ConnectionRefused`, does not.
fn errno_code(err: &io::Error) -> Option<u8> {
    err.raw_os_error()?;
    match err.kind() {
        io::ErrorKind::NetworkUnreachable => Some(REP_NETWORK_UNREACHABLE),
        io::ErrorKind::HostUnreachable => Some(REP_HOST_UNREACHABLE),
        io::ErrorKind::ConnectionRefused => Some(REP_CONNECTION_REFUSED),
        io::ErrorKind::PermissionDenied if is_eperm(err) => Some(REP_NOT_ALLOWED),
        _ => None,
    }
}

#[cfg(unix)]
fn is_eperm(err: &io::Error) -> bool {
    err.raw_os_error() == Some(libc::EPERM)
}

#[cfg(not(unix))]
fn is_eperm(_: &io::Error) -> bool {
    false
}

/// The reply code an unanswered [`Answering`] sends when shut down; zero until refused.
pub(crate) struct Refusal(Arc<AtomicU8>);

impl Answer for Refusal {
    fn refuse(&self, err: &io::Error) {
        self.0.store(reply_code(err), Ordering::Relaxed);
    }
}

/// A CONNECT client's stream that sends `05 00` before its first read or write, as sing's
/// `LazyConn` does (`protocol/socks/lazy.go:70-88`), and before its first flush or shutdown.
/// Shut down after a [`Refusal`] and before any reply byte has gone out, it sends the refusal's
/// code instead, as sing writes `HandshakeFailure` (`lazy.go:49-67`). Dropped unanswered, it
/// closes without a reply. The socket is exposed for splicing only once
/// answered.
pub(crate) struct Answering {
    tcp: Option<TcpStream>,
    reply: [u8; 3 + 1 + 16 + 2],
    len: usize,
    sent: usize,
    refusal: Arc<AtomicU8>,
}

impl Answering {
    /// `bound` is the listener's own address, which mihomo's reply carries.
    pub(crate) fn new(tcp: TcpStream, bound: SocketAddr) -> (Self, Refusal) {
        let bound = Address::Socket(bound);
        let mut reply = [0u8; 3 + 1 + 16 + 2];
        let len = 3 + addr_len(&bound).unwrap_or_default();
        let mut out = Writer::new(&mut reply);
        out.put(&[5, REP_SUCCEEDED, 0]);
        write_addr(&mut out, &bound);
        let refusal = Arc::new(AtomicU8::new(REP_SUCCEEDED));
        let answering = Answering {
            tcp: Some(tcp),
            reply,
            len,
            sent: 0,
            refusal: refusal.clone(),
        };
        (answering, Refusal(refusal))
    }

    fn answered(&self) -> bool {
        self.sent == self.len
    }

    fn socket(&mut self) -> io::Result<&mut TcpStream> {
        self.tcp
            .as_mut()
            .ok_or_else(|| io::ErrorKind::NotConnected.into())
    }

    fn poll_answer(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while !self.answered() {
            let reply = self.reply;
            let pending = reply.get(self.sent..self.len).unwrap_or_default();
            let n = ready!(Pin::new(self.socket()?).poll_write(cx, pending))?;
            if n == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            self.sent += n;
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncRead for Answering {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.poll_answer(cx))?;
        Pin::new(this.socket()?).poll_read(cx, buf)
    }
}

impl AsyncWrite for Answering {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        ready!(this.poll_answer(cx))?;
        Pin::new(this.socket()?).poll_write(cx, data)
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        ready!(this.poll_answer(cx))?;
        Pin::new(this.socket()?).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.tcp.as_ref().is_some_and(AsyncWrite::is_write_vectored)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.poll_answer(cx))?;
        Pin::new(this.socket()?).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let rep = this.refusal.load(Ordering::Relaxed);
        if this.sent == 0 && rep != REP_SUCCEEDED {
            let refused = [5, rep, 0, ATYP_IPV4, 0, 0, 0, 0, 0, 0];
            this.reply
                .iter_mut()
                .zip(refused)
                .for_each(|(slot, byte)| *slot = byte);
            this.len = refused.len();
        }
        ready!(this.poll_answer(cx))?;
        Pin::new(this.socket()?).poll_shutdown(cx)
    }
}

impl Stream for Answering {
    concord_common::stream_policy!(tcp;
        own: poll_read_buffer, tcp, into_tcp, into_split;
        default: read_requirements, write_requirements, poll_write_buffer, peer_addr,
            needs_handshake, direct);

    fn poll_read_buffer(
        &mut self,
        cx: &mut Context<'_>,
        options: ReadBufferOptions,
    ) -> Poll<io::Result<StreamBuffer>> {
        ready!(self.poll_answer(cx))?;
        self.socket()?.poll_read_buffer(cx, options)
    }

    fn tcp(&self) -> Option<&TcpStream> {
        self.tcp.as_ref().filter(|_| self.answered())
    }

    fn into_tcp(mut self: Box<Self>) -> Result<OwnedTcp, BoxStream> {
        match self.tcp.take() {
            Some(tcp) if self.answered() => Box::new(tcp).into_tcp(),
            tcp => {
                self.tcp = tcp;
                Err(self)
            }
        }
    }

    fn into_split(mut self: Box<Self>) -> (BoxRead, BoxWrite) {
        match self.tcp.take() {
            Some(tcp) if self.answered() => Box::new(tcp).into_split(),
            tcp => {
                self.tcp = tcp;
                split_with_lock(self)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    #[cfg(unix)]
    use libc::{EACCES, ECONNREFUSED, EHOSTUNREACH, ENETUNREACH, ETIMEDOUT};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    #[cfg(windows)]
    use windows_sys::Win32::Networking::WinSock::{
        WSAEACCES as EACCES, WSAECONNREFUSED as ECONNREFUSED, WSAEHOSTUNREACH as EHOSTUNREACH,
        WSAENETUNREACH as ENETUNREACH, WSAETIMEDOUT as ETIMEDOUT,
    };

    use super::*;

    const SUCCESS: [u8; 10] = [5, 0, 0, 1, 127, 0, 0, 1, 0x1e, 0xd2];

    async fn open() -> (TcpStream, Answering, Refusal) {
        let (client, server) = concord_test_support::tcp_pair().await;
        let (answering, refusal) = Answering::new(server, "127.0.0.1:7890".parse().unwrap());
        (client, answering, refusal)
    }

    async fn received(mut client: TcpStream) -> Vec<u8> {
        let mut got = Vec::new();
        client.read_to_end(&mut got).await.unwrap();
        got
    }

    fn os(errno: i32) -> io::Error {
        io::Error::from_raw_os_error(errno)
    }

    fn joined(errors: Vec<io::Error>) -> io::Error {
        let kind = errors[0].kind();
        io::Error::new(kind, Joined(errors))
    }

    #[test]
    fn dial_errors_map_to_the_first_of_sings_reply_codes_anywhere_in_the_tree() {
        for (err, rep) in [
            (os(ENETUNREACH), 3),
            (os(EHOSTUNREACH), 4),
            (os(ECONNREFUSED), 5),
            (os(EACCES), 1),
            (os(ETIMEDOUT), 1),
            (io::Error::other(os(ECONNREFUSED)), 5),
            (io::ErrorKind::ConnectionRefused.into(), 1),
            (
                concord_common::CoreError::Rejected("REJECT".into()).into(),
                1,
            ),
            (joined(vec![os(ECONNREFUSED), os(ENETUNREACH)]), 3),
            (joined(vec![os(ENETUNREACH), os(ECONNREFUSED)]), 3),
        ] {
            assert_eq!(reply_code(&err), rep, "{err:?}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn only_eperm_is_not_allowed_and_it_ranks_below_the_network_errors() {
        for (err, rep) in [
            (os(libc::EPERM), 2),
            (
                joined(vec![os(libc::EPERM), io::Error::other(os(EHOSTUNREACH))]),
                4,
            ),
            (joined(vec![os(ETIMEDOUT), os(libc::EPERM)]), 2),
        ] {
            assert_eq!(reply_code(&err), rep, "{err:?}");
        }
    }

    #[tokio::test]
    async fn the_first_read_answers_success_before_it_reads() {
        let (mut client, mut answering, _refusal) = open().await;
        assert!(answering.tcp().is_none());
        client.write_all(b"hi").await.unwrap();
        let mut got = [0; 2];
        answering.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"hi");
        assert!(answering.tcp().is_some());
        drop(answering);
        assert_eq!(received(client).await, SUCCESS);
    }

    #[tokio::test]
    async fn a_flush_answers_and_hands_the_socket_on() {
        let (client, answering, _refusal) = open().await;
        let Err(mut answering) = Box::new(answering).into_tcp() else {
            panic!("an unanswered stream gave up its socket");
        };
        answering.flush().await.unwrap();
        let owned = answering.into_tcp().ok().unwrap();
        drop(owned);
        assert_eq!(received(client).await, SUCCESS);
    }

    #[tokio::test]
    async fn shut_down_after_a_refusal_it_sends_the_code_of_the_whole_error_tree() {
        let (client, mut answering, refusal) = open().await;
        refusal.refuse(&joined(vec![os(ECONNREFUSED), os(ENETUNREACH)]));
        answering.shutdown().await.unwrap();
        drop(answering);
        assert_eq!(received(client).await, [5, 3, 0, 1, 0, 0, 0, 0, 0, 0]);
    }

    #[tokio::test]
    async fn dropped_unanswered_it_closes_without_a_reply() {
        let (client, answering, refusal) = open().await;
        refusal.refuse(&os(ECONNREFUSED));
        drop(answering);
        assert!(received(client).await.is_empty());
    }

    #[tokio::test]
    async fn a_refusal_after_the_answer_sends_nothing_more() {
        let (client, mut answering, refusal) = open().await;
        answering.flush().await.unwrap();
        refusal.refuse(&os(ECONNREFUSED));
        answering.shutdown().await.unwrap();
        drop(answering);
        assert_eq!(received(client).await, SUCCESS);
    }
}
