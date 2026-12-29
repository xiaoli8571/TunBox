//! The node's own connections that Concord carries: those through its `dialer-proxy`, and
//! those to tailnet addresses, made on the node's stack. Bytes and packets wait in fixed
//! buffers made on the runtime once a connection opened, so the Go threads that read and write
//! them only copy, as `Inbox` does for the tailnet's packets: glibc gives each thread that
//! allocates an arena of its own. No call from Go waits: one that cannot go on returns
//! `Io::Pending`, and the conn's `Waker` tells Go once it can.

use std::collections::HashMap;
use std::future::Future;
use std::io;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

use arc_swap::ArcSwap;
use concord_common::sync::lock;
use concord_common::{
    Address, BoxStream, DialEnv, PacketBuf, PacketSession, Tasks, recv_packet, send_packet,
};
use concord_tsnet::{Conns, Io, Through, Waker};

use crate::tunnel::Tunnel;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_util::sync::CancellationToken;

mod dial;
mod peerapi;
mod pipe;

use dial::{Carry, Dial};
use pipe::{Pipe, copy};

/// One buffer: a DNS answer within EDNS's usual 4096 bytes, or a read from a stream. A larger
/// packet is dropped, as a smaller socket buffer would.
const SLOT: usize = 4096;
/// Buffers each way for a UDP session to the tailnet, which carries one DNS exchange.
const TAILNET_PACKET_SLOTS: usize = 4;
/// Buffers each way for a stream (control, DERP), which waits on its reader: Go reads a stream
/// one call at a time, so a second buffer would only queue ahead of it.
const STREAM_SLOTS: usize = 1;
/// mihomo's TCP dial timeout, for a dial whose context sets none.
const OPEN_TIMEOUT: Duration = Duration::from_secs(5);

/// Conn ids, unique in the process: Go finds a conn's end by its id alone.
static NEXT_CONN: AtomicI64 = AtomicI64::new(1);

struct ViaPipes {
    sealed: bool,
    map: HashMap<i64, Arc<Pipe>>,
}

pub(crate) struct Via {
    node: Arc<str>,
    /// `None` when the node has no dialer-proxy, and the library opens its own sockets.
    proxy: Option<Arc<str>>,
    env: Arc<ArcSwap<DialEnv>>,
    /// The tunnel on the node's addresses, once it has some.
    tunnel: Mutex<Weak<Tunnel>>,
    tasks: Tasks,
    pipes: Mutex<ViaPipes>,
    stop: CancellationToken,
}

enum Carrier {
    Stream(BoxStream),
    Packets(Arc<dyn PacketSession>),
}

/// Ends its pipe however the task holding it ends, a panic included.
struct Finished(Arc<Pipe>);

impl Drop for Finished {
    fn drop(&mut self) {
        self.0.finish();
    }
}

impl Via {
    pub(crate) fn new(
        node: Arc<str>,
        proxy: Option<Arc<str>>,
        env: Arc<ArcSwap<DialEnv>>,
        tasks: Tasks,
    ) -> Via {
        Via {
            node,
            proxy,
            env,
            tunnel: Mutex::new(Weak::new()),
            stop: tasks.child_token(),
            tasks,
            pipes: Mutex::new(ViaPipes {
                sealed: false,
                map: HashMap::new(),
            }),
        }
    }

    /// Gives `pipe` an id and runs `work` on it until it ends; `None` once the table is sealed.
    fn register<F>(&self, pipe: Arc<Pipe>, work: impl FnOnce(Arc<Pipe>) -> F) -> Option<i64>
    where
        F: Future<Output = ()> + Send + 'static,
    {
        let mut pipes = lock(&self.pipes);
        if pipes.sealed {
            drop(pipes);
            pipe.close();
            return None;
        }
        let conn = NEXT_CONN.fetch_add(1, Ordering::Relaxed);
        pipes.map.insert(conn, pipe.clone());
        drop(pipes);
        let stop = self.stop.clone();
        let worked = work(pipe.clone());
        self.tasks.spawn(async move {
            let _finished = Finished(pipe.clone());
            tokio::select! {
                () = stop.cancelled() => pipe.close(),
                () = worked => {}
            }
        });
        Some(conn)
    }

    /// Seals this connection table against new registrations and pumps (Step 2 of teardown).
    /// Idempotent and must be called off current/slot locks.
    pub(crate) fn seal(&self) {
        lock(&self.pipes).sealed = true;
    }

    fn pipe(&self, conn: i64) -> Option<Arc<Pipe>> {
        lock(&self.pipes).map.get(&conn).cloned()
    }
}

impl Conns for Via {
    fn open(
        &self,
        through: Through,
        datagram: bool,
        addr: &str,
        timeout: Option<Duration>,
    ) -> Option<i64> {
        if lock(&self.pipes).sealed {
            return None;
        }
        let carry = match (through, datagram) {
            (Through::DialerProxy, false) => Carry::Proxy {
                proxy: self.proxy.clone()?,
                env: self.env.clone(),
            },
            (Through::DialerProxy, true) => return None,
            (Through::Tailnet, false) => Carry::TailnetStream(lock(&self.tunnel).upgrade()?),
            (Through::Tailnet, true) => Carry::TailnetSession(lock(&self.tunnel).upgrade()?),
        };
        let dial = Dial {
            node: self.node.clone(),
            carry,
            dst: Address::parse(addr)?,
        };
        let pipe = Arc::new(Pipe::new(
            dial.datagram(),
            dial.slots(),
            self.stop.child_token(),
        ));
        let timeout = timeout.unwrap_or(OPEN_TIMEOUT);
        self.register(pipe, |pipe| async move {
            match dial.open(&pipe.gone, timeout).await {
                Ok(carrier) => {
                    pipe.opened();
                    pump(&pipe, carrier).await;
                }
                Err(_) if pipe.gone.is_cancelled() => {}
                Err(err) => dial.failed(&err),
            }
        })
    }

    fn status(&self, conn: i64, waker: Waker) -> Io {
        match self.pipe(conn) {
            Some(pipe) => pipe.status(waker),
            None => Io::Closed,
        }
    }

    fn read(&self, conn: i64, buf: &mut [u8], from: &mut [u8], waker: Waker) -> (Io, usize) {
        match self.pipe(conn) {
            Some(pipe) => pipe.read(buf, from, waker),
            None => (Io::Closed, 0),
        }
    }

    fn write(&self, conn: i64, data: &[u8], to: &str, waker: Waker) -> Io {
        match self.pipe(conn) {
            Some(pipe) => pipe.write(data, to, waker),
            None => Io::Closed,
        }
    }

    fn close(&self, conn: i64) {
        let pipe = lock(&self.pipes).map.remove(&conn);
        if let Some(pipe) = pipe {
            pipe.close();
        }
    }

    fn close_all(&self) {
        self.stop.cancel();
        let drained: Vec<_> = {
            let mut pipes = lock(&self.pipes);
            pipes.sealed = true;
            pipes.map.drain().collect()
        };
        for (_, pipe) in drained {
            pipe.close();
        }
    }
}

async fn pump(pipe: &Pipe, carrier: Carrier) {
    match carrier {
        Carrier::Stream(stream) => pump_stream(pipe, stream).await,
        Carrier::Packets(session) => pump_packets(pipe, session).await,
    }
}

async fn pump_stream(pipe: &Pipe, stream: BoxStream) {
    let (mut rd, mut wr) = stream.into_split();
    let down = async {
        while let Some(mut bytes) = pipe.empty_inbound().await {
            let read = rd.read(&mut bytes).await;
            match read {
                Ok(len) if len > 0 => pipe.received(bytes, len, None),
                _ => {
                    pipe.unused(bytes);
                    return pipe.ended(read.is_err());
                }
            }
        }
    };
    let up = async {
        while let Some(slot) = pipe.next_outbound().await {
            let sent = wr
                .write_all(slot.bytes.get(..slot.end).unwrap_or_default())
                .await;
            pipe.sent(slot.bytes);
            if sent.is_err() {
                return pipe.ended(true);
            }
        }
        let _ = wr.shutdown().await;
    };
    // Bytes the node wrote before it closed still go out; reading stops at once.
    let down = async {
        tokio::select! {
            () = down => {}
            () = pipe.gone.cancelled() => {}
        }
    };
    tokio::join!(down, up);
}

fn is_session_broken(err: &io::Error) -> bool {
    matches!(
        err.kind(),
        io::ErrorKind::BrokenPipe
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::UnexpectedEof
            | io::ErrorKind::NotConnected
    )
}

/// It ends with its tunnel, which no reconnect brings back.
async fn pump_packets(pipe: &Pipe, session: Arc<dyn PacketSession>) {
    let down = async {
        while let Ok((packet, from)) = recv_packet(&*session).await {
            let Address::Socket(from) = from else {
                continue;
            };
            let Some(mut bytes) = pipe.empty_inbound().await else {
                return;
            };
            let data = packet.as_slice();
            if data.len() > bytes.len() {
                pipe.unused(bytes);
                continue;
            }
            let n = copy(&mut bytes, data);
            pipe.received(bytes, n, Some(from));
        }
    };
    let up = async {
        while let Some(slot) = pipe.next_outbound().await {
            let mut packet = PacketBuf::take();
            packet.extend_from_slice(slot.bytes.get(..slot.end).unwrap_or_default());
            let peer = slot.peer.map(Address::from);
            pipe.sent(slot.bytes);
            if let Some(peer) = peer
                && let Err(err) = send_packet(&*session, &mut packet, &peer).await
                && is_session_broken(&err)
            {
                return;
            }
        }
    };
    tokio::select! {
        () = pipe.gone.cancelled() => {}
        () = down => {}
        () = up => {}
    }
    session.close();
}

/// `Conns` calls made the way Go makes them: retried on each wake until they are not pending.
#[cfg(test)]
pub(crate) mod settled {
    use std::time::Duration;

    use concord_tsnet::{Conns, Io, test_waker, wait_wake};

    pub(crate) fn settle<T>(
        conn: i64,
        mut call: impl FnMut() -> T,
        pending: impl Fn(&T) -> bool,
    ) -> T {
        loop {
            let got = call();
            if !pending(&got) {
                return got;
            }
            assert!(wait_wake(conn, Duration::from_secs(5)), "never woken");
        }
    }

    pub(crate) fn status(conns: &dyn Conns, conn: i64) -> Io {
        let waker = test_waker(conn);
        settle(
            conn,
            || conns.status(conn, waker),
            |got| matches!(got, Io::Pending),
        )
    }

    pub(crate) fn read(
        conns: &dyn Conns,
        conn: i64,
        buf: &mut [u8],
        from: &mut [u8],
    ) -> (Io, usize) {
        let waker = test_waker(conn);
        settle(
            conn,
            || conns.read(conn, buf, from, waker),
            |got| matches!(got.0, Io::Pending),
        )
    }

    pub(crate) fn write(conns: &dyn Conns, conn: i64, data: &[u8], to: &str) -> Io {
        let waker = test_waker(conn);
        settle(
            conn,
            || conns.write(conn, data, to, waker),
            |got| matches!(got, Io::Pending),
        )
    }
}

#[cfg(test)]
mod tests {
    use concord_tsnet::test_waker;

    use super::*;

    /// A pipe as `Via` would number it, and the waker the library would give its calls.
    fn numbered(datagram: bool, slots: usize) -> (Arc<Pipe>, i64, Waker) {
        let conn = NEXT_CONN.fetch_add(1, Ordering::Relaxed);
        let pipe = Arc::new(Pipe::new(datagram, slots, CancellationToken::new()));
        (pipe, conn, test_waker(conn))
    }

    use super::settled::settle;

    fn read_now(pipe: &Pipe, conn: i64, buf: &mut [u8], from: &mut [u8]) -> (Io, usize) {
        let waker = test_waker(conn);
        settle(
            conn,
            || pipe.read(buf, from, waker),
            |got| matches!(got.0, Io::Pending),
        )
    }

    fn write_now(pipe: &Pipe, conn: i64, data: &[u8], to: &str) -> Io {
        let waker = test_waker(conn);
        settle(
            conn,
            || pipe.write(data, to, waker),
            |got| matches!(got, Io::Pending),
        )
    }

    fn blocking<T: Send + 'static>(
        work: impl FnOnce() -> T + Send + 'static,
    ) -> tokio::task::JoinHandle<T> {
        tokio::task::spawn_blocking(work)
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_dialer_proxy_carries_streams_and_is_never_asked_for_udp() {
        use crate::testing::{Tracked, test_env};
        use concord_common::{DialCx, NodeDialer};
        use std::sync::atomic::AtomicBool;

        struct Hop {
            stream: Mutex<Option<tokio::io::DuplexStream>>,
            asked_for_udp: Arc<AtomicBool>,
        }

        #[async_trait::async_trait]
        impl NodeDialer for Hop {
            async fn dial_via(
                &self,
                name: &str,
                cx: &DialCx<'_>,
                dst: &Address,
            ) -> io::Result<BoxStream> {
                assert_eq!(cx.barred(), Some("TAILSCALE"));
                assert_eq!(cx.initiator, concord_common::Initiator::Proxy);
                assert_eq!(name, "hop");
                assert_eq!(dst.to_string(), "192.0.2.1:443");
                Ok(Box::new(lock(&self.stream).take().unwrap()))
            }

            async fn associate_via(
                &self,
                _: &str,
                _: &DialCx<'_>,
                _: &Address,
            ) -> io::Result<Arc<dyn PacketSession>> {
                self.asked_for_udp.store(true, Ordering::Relaxed);
                Err(io::ErrorKind::TimedOut.into())
            }
        }

        let (client, mut peer) = tokio::io::duplex(64);
        let asked_for_udp = Arc::new(AtomicBool::new(false));
        let env = Arc::new(ArcSwap::from_pointee(DialEnv {
            nodes: Arc::new(Hop {
                stream: Mutex::new(Some(client)),
                asked_for_udp: asked_for_udp.clone(),
            }),
            ..test_env()
        }));
        let tracked = Tracked::new();
        let via = Via::new("ts".into(), Some("hop".into()), env, tracked.tasks);
        for placeholder in ["0.0.0.0:0", "[::]:0"] {
            let opened = via.open(Through::DialerProxy, true, placeholder, None);
            if let Some(id) = opened {
                let _ = settled::status(&via, id);
            }
            assert!(opened.is_none());
        }

        let stream = via
            .open(Through::DialerProxy, false, "192.0.2.1:443", None)
            .unwrap();
        assert!(matches!(settled::status(&via, stream), Io::Done(0)));
        peer.write_all(b"DERP").await.unwrap();
        let mut buf = [0; 4];
        assert!(matches!(
            settled::read(&via, stream, &mut buf, &mut []),
            (Io::Done(4), 0)
        ));
        assert_eq!(&buf, b"DERP");
        assert!(!asked_for_udp.load(Ordering::Relaxed));
        via.close_all();
        tracked.tracker.close();
        tokio::time::timeout(Duration::from_secs(5), tracked.tracker.wait())
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn a_stream_carries_both_ways_and_reports_its_end() {
        let (near, mut far) = tokio::io::duplex(1024);
        let (pipe, conn, _) = numbered(false, STREAM_SLOTS);
        pipe.opened();
        let pumped = pipe.clone();
        tokio::spawn(async move {
            pump_stream(&pumped, Box::new(near)).await;
            pumped.finish();
        });

        let writer = pipe.clone();
        assert!(matches!(
            blocking(move || write_now(&writer, conn, b"ping", ""))
                .await
                .unwrap(),
            Io::Done(4)
        ));
        let mut got = [0; 4];
        far.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"ping");

        far.write_all(b"pong").await.unwrap();
        drop(far);
        let reader = pipe.clone();
        let (first, ended) = blocking(move || {
            let mut buf = [0; 16];
            let first = read_now(&reader, conn, &mut buf, &mut []);
            let ended = read_now(&reader, conn, &mut buf, &mut []);
            (
                matches!(first, (Io::Done(4), 0)) && &buf[..4] == b"pong",
                ended,
            )
        })
        .await
        .unwrap();
        assert!(first);
        assert!(matches!(ended, (Io::Done(0), 0)));
    }
}
