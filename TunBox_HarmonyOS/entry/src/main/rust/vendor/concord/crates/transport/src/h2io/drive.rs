use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use concord_common::{BoxRead, BoxStream, Tasks};
use h2::client::{SendRequest, SplitConnection};
use tokio::io::{AsyncRead, ReadBuf};
use tokio::time::Instant;

use super::{h2_io_error, handshake_split};

const PING_TIMEOUT: Duration = Duration::from_secs(15);
const AT_RISK: Duration = Duration::from_secs(10);
const HUNG: Duration = Duration::from_secs(10);

/// A client connection's liveness: when it last read, whether it is closing or has ended, and
/// whether a stream reset on it still awaits a PING's answer.
pub struct Activity {
    base: Instant,
    last_ms: AtomicU64,
    ended: AtomicBool,
    closing: AtomicBool,
    signal: tokio::sync::Notify,
    reset_unanswered: AtomicBool,
}

impl Activity {
    pub(super) fn new() -> Arc<Activity> {
        Arc::new(Activity {
            base: Instant::now(),
            last_ms: AtomicU64::new(0),
            ended: AtomicBool::new(false),
            closing: AtomicBool::new(false),
            signal: tokio::sync::Notify::new(),
            reset_unanswered: AtomicBool::new(false),
        })
    }

    /// Sends a PING for a reset stream, as x/net/http2 does for its `pendingResets`
    /// (`transport.go:1670-1699`); the idle check alone gives up on a peer. Needs a connection
    /// with a ping interval.
    pub(crate) fn ping_for_reset(&self) {
        self.reset_unanswered.store(true, Ordering::Relaxed);
        self.signal.notify_one();
    }

    pub(crate) fn reset_unanswered(&self) -> bool {
        self.reset_unanswered.load(Ordering::Relaxed)
    }

    pub fn ended(&self) -> bool {
        self.ended.load(Ordering::Acquire)
    }

    /// Neither closed nor ended: the connection still takes streams.
    pub fn running(&self) -> bool {
        !self.closing.load(Ordering::Relaxed) && !self.ended()
    }

    /// For a connection from [`checked_handshake`](super::checked_handshake): a stream about to
    /// open on a connection quiet past Chromium's at-risk threshold sends a PING ahead of it.
    pub fn before_stream(&self) {
        if self.idle() >= AT_RISK {
            self.signal.notify_one();
        }
    }

    /// Drops the connection and every stream on it.
    pub fn close(&self) {
        self.closing.store(true, Ordering::Relaxed);
        self.signal.notify_one();
    }

    async fn closed(&self) {
        while !self.closing.load(Ordering::Relaxed) {
            self.signal.notified().await;
        }
    }

    fn touch(&self) {
        let ms = u64::try_from(self.base.elapsed().as_millis()).unwrap_or(u64::MAX);
        self.last_ms.store(ms, Ordering::Relaxed);
    }

    fn idle(&self) -> Duration {
        self.base.elapsed().saturating_sub(self.since_base())
    }

    fn last_read(&self) -> Instant {
        self.base + self.since_base()
    }

    fn since_base(&self) -> Duration {
        Duration::from_millis(self.last_ms.load(Ordering::Relaxed))
    }
}

struct EndOnDrop(Arc<Activity>);

impl Drop for EndOnDrop {
    fn drop(&mut self) {
        self.0.ended.store(true, Ordering::Release);
    }
}

/// An h2 client connection run on `tasks`, kept alive as x/net/http2's `ReadIdleTimeout` of
/// `ping_interval` does (`transport.go:916-929`, `:2221-2230`).
pub async fn spawn_handshake(
    builder: &h2::client::Builder,
    io: BoxStream,
    tasks: &Tasks,
    ping_interval: Option<Duration>,
) -> io::Result<(SendRequest<Bytes>, Arc<Activity>)> {
    let activity = Activity::new();
    let ping_interval = ping_interval.filter(|interval| !interval.is_zero());
    let (sender, conn) = match ping_interval {
        Some(_) => stamped_handshake(builder, io, &activity).await?,
        None => handshake_split(builder, io).await?,
    };
    let owned = activity.clone();
    tasks.spawn(async move {
        let _end = EndOnDrop(owned.clone());
        drive(conn, ping_interval, &owned).await;
    });
    Ok((sender, activity))
}

/// Stamps `activity` on every socket read, so frames without DATA count too.
pub(super) async fn stamped_handshake(
    builder: &h2::client::Builder,
    io: BoxStream,
    activity: &Arc<Activity>,
) -> io::Result<(SendRequest<Bytes>, SplitConnection<BoxRead, Bytes>)> {
    let (read, write) = io.into_split();
    let read: BoxRead = Box::new(ReadStamp {
        io: read,
        activity: activity.clone(),
    });
    builder
        .handshake_split(read, write)
        .await
        .map_err(h2_io_error)
}

struct ReadStamp {
    io: BoxRead,
    activity: Arc<Activity>,
}

impl AsyncRead for ReadStamp {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        let read = Pin::new(&mut self.io).poll_read(cx, buf);
        if matches!(read, Poll::Ready(Ok(()))) && buf.filled().len() > before {
            self.activity.touch();
        }
        read
    }
}

/// Chromium's liveness check in place of periodic PINGs: a PING goes out only ahead of a
/// stream (see [`Activity::before_stream`]), and the connection is dropped when nothing has
/// been read for the hung interval after it.
pub(crate) fn spawn_checked_connection(
    tasks: &Tasks,
    conn: h2::client::SplitConnection<BoxRead, Bytes>,
    activity: Arc<Activity>,
) {
    activity.touch();
    tasks.spawn(async move {
        drive_checked(conn, &activity).await;
        activity.ended.store(true, Ordering::Relaxed);
    });
}

async fn drive_checked(conn: h2::client::SplitConnection<BoxRead, Bytes>, activity: &Activity) {
    let mut conn = Box::pin(conn);
    let mut pings = conn.ping_pong();
    loop {
        tokio::select! {
            _ = conn.as_mut() => return,
            () = activity.signal.notified() => {}
        }
        if activity.closing.load(Ordering::Relaxed) {
            return;
        }
        let Some(pings) = pings.as_mut() else {
            continue;
        };
        let ping = pings.ping(h2::Ping::opaque());
        tokio::pin!(ping);
        // Chromium's CheckPingStatus: the session is dead once nothing has been read for the hung
        // interval, or since the previous check; streams opening meanwhile do not move the deadline.
        let mut last_check = Instant::now();
        let check = tokio::time::sleep_until(last_check + HUNG);
        tokio::pin!(check);
        loop {
            tokio::select! {
                _ = conn.as_mut() => return,
                answered = &mut ping => {
                    if answered.is_err() {
                        return;
                    }
                    activity.touch();
                    break;
                }
                () = &mut check => {
                    let (now, last_read) = (Instant::now(), activity.last_read());
                    if now >= last_read + HUNG || last_read < last_check {
                        return;
                    }
                    last_check = now;
                    check.as_mut().reset(last_read + HUNG);
                }
                () = activity.signal.notified() => if activity.closing.load(Ordering::Relaxed) {
                    return;
                },
            }
        }
    }
}

async fn drive(
    conn: SplitConnection<BoxRead, Bytes>,
    ping_interval: Option<Duration>,
    activity: &Activity,
) {
    let mut conn = Box::pin(conn);
    let Some((interval, mut pings)) =
        ping_interval.and_then(|interval| conn.ping_pong().map(|pings| (interval, pings)))
    else {
        tokio::select! {
            _ = conn => {}
            () = activity.closed() => {}
        }
        return;
    };
    // h2 allows one PING in flight, so the idle check and a reset stream share it.
    let mut in_flight = false;
    let mut lost_at = None;
    loop {
        let wake = lost_at.unwrap_or_else(|| activity.last_read() + interval);
        tokio::select! {
            _ = conn.as_mut() => return,
            pong = std::future::poll_fn(|cx| pings.poll_pong(cx)), if in_flight => {
                if pong.is_err() {
                    return;
                }
                (in_flight, lost_at) = (false, None);
                activity.reset_unanswered.store(false, Ordering::Relaxed);
                continue;
            }
            () = activity.signal.notified() => {
                if activity.closing.load(Ordering::Relaxed) {
                    return;
                }
                if in_flight || !activity.reset_unanswered() {
                    continue;
                }
            }
            () = tokio::time::sleep_until(wake) => {
                if lost_at.is_some() {
                    return;
                }
                let now = Instant::now();
                if now < activity.last_read() + interval {
                    continue;
                }
                lost_at = Some(now + PING_TIMEOUT);
                if in_flight {
                    continue;
                }
            }
        }
        if pings.send_ping(h2::Ping::opaque()).is_err() {
            return;
        }
        in_flight = true;
    }
}
