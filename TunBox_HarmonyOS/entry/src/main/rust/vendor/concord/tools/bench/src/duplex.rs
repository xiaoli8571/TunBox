//! `tcp-duplex`: one TCP connection through the core loaded in both directions at once. The origin reports the
//! upload over a connection of its own, so a stalled download cannot hold the upload's count back.

use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;
use tokio::task::JoinSet;

use crate::load::{self, Ctx, Io, Metrics, Windows, costs};
use crate::origin::{self, CHUNK, REPORT_BYTES, REPORT_EVERY};
use crate::{pace, socks};

const REPORTS: u8 = b'R';
const DATA: u8 = b'D';

#[derive(Default)]
struct Transfers {
    next: AtomicU64,
    open: Mutex<HashMap<u64, Arc<AtomicU64>>>,
}

impl Transfers {
    fn open(&self) -> MutexGuard<'_, HashMap<u64, Arc<AtomicU64>>> {
        self.open.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

struct Registered {
    transfers: Arc<Transfers>,
    id: u64,
}

impl Drop for Registered {
    fn drop(&mut self) {
        self.transfers.open().remove(&self.id);
    }
}

pub(crate) async fn serve(listener: TcpListener, rate_mbit: Option<f64>) {
    serve_with(listener, rate_mbit, Arc::default()).await;
}

async fn serve_with(listener: TcpListener, rate_mbit: Option<f64>, transfers: Arc<Transfers>) {
    origin::accept(listener, move |stream| {
        flow(stream, rate_mbit, transfers.clone())
    })
    .await;
}

async fn flow(
    mut stream: TcpStream,
    rate_mbit: Option<f64>,
    transfers: Arc<Transfers>,
) -> io::Result<()> {
    match stream.read_u8().await? {
        REPORTS => report_flow(stream, transfers).await,
        DATA => {
            let id = stream.read_u64_le().await?;
            let received = transfers
                .open()
                .get(&id)
                .cloned()
                .ok_or_else(|| io::Error::other("data connection for no open transfer"))?;
            data_flow(stream, rate_mbit, &received).await
        }
        role => Err(io::Error::other(format!("unknown duplex role {role}"))),
    }
}

async fn report_flow(stream: TcpStream, transfers: Arc<Transfers>) -> io::Result<()> {
    let id = transfers.next.fetch_add(1, Ordering::Relaxed);
    let received = Arc::new(AtomicU64::new(0));
    transfers.open().insert(id, received.clone());
    let _registered = Registered { transfers, id };
    let (mut read, mut write) = stream.into_split();
    write.write_u64_le(id).await?;
    let started = Instant::now();
    let reports = async {
        let mut tick = tokio::time::interval(REPORT_EVERY);
        loop {
            tick.tick().await;
            let report = origin::encode_report(
                started.elapsed().as_nanos() as u64,
                received.load(Ordering::Relaxed),
            );
            write.write_all(&report).await?;
        }
    };
    let closed = async {
        let mut byte = [0u8; 1];
        while read.read(&mut byte).await? > 0 {}
        Ok(())
    };
    tokio::select! {
        result = reports => result,
        result = closed => result,
    }
}

/// A client that has finished uploading still gets its download, until it closes.
async fn data_flow(
    stream: TcpStream,
    rate_mbit: Option<f64>,
    received: &AtomicU64,
) -> io::Result<()> {
    let (mut read, mut write) = stream.into_split();
    let upload = async {
        let mut buf = vec![0u8; CHUNK];
        loop {
            match read.read(&mut buf).await? {
                0 => std::future::pending::<()>().await,
                n => {
                    received.fetch_add(n as u64, Ordering::Relaxed);
                }
            }
        }
    };
    let download = pace::send_chunks(&mut write, 0x5a, rate_mbit);
    tokio::select! {
        result = upload => result,
        result = download => result,
    }
}

#[derive(Default)]
struct Moved {
    down: AtomicU64,
    up: Mutex<Received>,
}

/// The upload as of the origin's latest report, on the origin's clock.
#[derive(Clone, Copy, Default)]
struct Received {
    at: Duration,
    total: u64,
}

impl Moved {
    fn up(&self) -> Received {
        *self.up.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// Reports arrive up to `REPORT_EVERY` after what they count, so the rate comes from the two reports'
/// own times and is carried over the client's window.
fn uploaded(start: Received, end: Received, window: Duration) -> u64 {
    let span = end.at.saturating_sub(start.at);
    if span.is_zero() {
        return 0;
    }
    let bytes = end.total.saturating_sub(start.total) as f64;
    (bytes * window.as_secs_f64() / span.as_secs_f64()).round() as u64
}

/// The client's side of one transfer. Dropping it ends its tasks, and with them both connections.
struct Transfer {
    moved: Arc<Moved>,
    tasks: JoinSet<io::Result<()>>,
    first_down: oneshot::Receiver<Duration>,
    first_up: oneshot::Receiver<Duration>,
}

impl Transfer {
    async fn open(ctx: &Ctx) -> io::Result<Transfer> {
        let target: SocketAddr = ctx.at(ctx.ports.duplex);
        let mut control = socks::connect(ctx.entry, target).await?;
        control.write_u8(REPORTS).await?;
        let id = control.read_u64_le().await?;
        let mut data = socks::connect(ctx.entry, target).await?;
        let connected = Instant::now();
        let mut hello = [DATA; 9];
        hello[1..].copy_from_slice(&id.to_le_bytes());
        data.write_all(&hello).await?;
        socket2::SockRef::from(&data).set_linger(Some(Duration::ZERO))?;
        let (mut read, mut write) = data.into_split();

        let moved = Arc::new(Moved::default());
        let (down_seen, first_down) = oneshot::channel();
        let (up_seen, first_up) = oneshot::channel();
        let mut tasks = JoinSet::new();
        let counted = moved.clone();
        tasks.spawn(async move {
            let mut seen = Some(down_seen);
            let mut buf = vec![0u8; 4 * CHUNK];
            loop {
                let n = read.read(&mut buf).await?;
                if n == 0 {
                    return Err(io::Error::other("origin closed the download"));
                }
                counted.down.fetch_add(n as u64, Ordering::Relaxed);
                if let Some(seen) = seen.take() {
                    let _ = seen.send(connected.elapsed());
                }
            }
        });
        let rate = ctx.client_rate;
        tasks.spawn(async move { pace::send_chunks(&mut write, 0xa5, rate).await });
        let counted = moved.clone();
        tasks.spawn(async move {
            let mut seen = Some(up_seen);
            let mut report = [0u8; REPORT_BYTES];
            loop {
                control.read_exact(&mut report).await?;
                let (nanos, total) = origin::decode_report(report);
                *counted.up.lock().unwrap_or_else(PoisonError::into_inner) = Received {
                    at: Duration::from_nanos(nanos),
                    total,
                };
                if total > 0
                    && let Some(seen) = seen.take()
                {
                    let _ = seen.send(connected.elapsed());
                }
            }
        });
        Ok(Transfer {
            moved,
            tasks,
            first_down,
            first_up,
        })
    }

    /// Waits for both directions' first payload byte and returns the later one's delay.
    async fn first_bytes(&mut self, timeout: Duration) -> Io<Duration> {
        let (mut down, mut up) = (None, None);
        let deadline = tokio::time::sleep(timeout);
        tokio::pin!(deadline);
        loop {
            if let (Some(down), Some(up)) = (down, up) {
                return Ok(Duration::max(down, up));
            }
            tokio::select! {
                biased;
                Ok(at) = &mut self.first_down, if down.is_none() => down = Some(at),
                Ok(at) = &mut self.first_up, if up.is_none() => up = Some(at),
                Some(ended) = self.tasks.join_next() => return Err(ended_early(ended)),
                _ = &mut deadline => {
                    let silent = match (down, up) {
                        (None, None) => "download and upload",
                        (None, Some(_)) => "download",
                        _ => "upload",
                    };
                    return Err(format!(
                        "first byte timed out after {:.0} ms ({silent} silent)",
                        timeout.as_secs_f64() * 1e3
                    ));
                }
            }
        }
    }

    async fn hold(&mut self, duration: Duration) -> Io<()> {
        tokio::select! {
            Some(ended) = self.tasks.join_next() => Err(ended_early(ended)),
            _ = tokio::time::sleep(duration) => Ok(()),
        }
    }
}

fn ended_early(ended: Result<io::Result<()>, tokio::task::JoinError>) -> String {
    match ended {
        Ok(Ok(())) => "a transfer task ended early".into(),
        Ok(Err(err)) => err.to_string(),
        Err(err) => err.to_string(),
    }
}

pub(crate) async fn run(ctx: &Ctx) -> Io<Metrics> {
    let mut transfer = if ctx.first_byte_timeout.is_zero() {
        Transfer::open(ctx).await.map_err(load::io("connect"))?
    } else {
        tokio::time::timeout(ctx.first_byte_timeout, Transfer::open(ctx))
            .await
            .map_err(|_| "connect timed out".to_string())?
            .map_err(load::io("connect"))?
    };
    let first_byte = if ctx.first_byte_timeout.is_zero() {
        None
    } else {
        Some(transfer.first_bytes(ctx.first_byte_timeout).await?)
    };
    transfer.hold(ctx.warmup).await?;
    let moved = transfer.moved.clone();
    let (down_start, up_start) = (moved.down.load(Ordering::Relaxed), moved.up());
    let windows = Windows::open(ctx.pids);
    let started = Instant::now();
    transfer.hold(ctx.duration).await?;
    let window = started.elapsed();
    let elapsed = window.as_secs_f64();
    let down = moved.down.load(Ordering::Relaxed) - down_start;
    let up = uploaded(up_start, moved.up(), window);
    let closed = windows.close();
    transfer.tasks.shutdown().await;
    let still = match (down, up) {
        (0, 0) => Some("download or upload"),
        (0, _) => Some("download"),
        (_, 0) => Some("upload"),
        _ => None,
    };
    if let Some(still) = still {
        return Err(format!(
            "no {still} bytes moved in the {:.0} ms window (down={down}, up={up})",
            elapsed * 1e3
        ));
    }
    let gbps = |bytes: u64| bytes as f64 * 8.0 / 1e9 / elapsed;
    let mut m = Metrics::new();
    m.insert("gbps".into(), gbps(down + up));
    m.insert("down_gbps".into(), gbps(down));
    m.insert("up_gbps".into(), gbps(up));
    if let Some(at) = first_byte {
        m.insert("first_byte_ms".into(), at.as_secs_f64() * 1e3);
    }
    costs(&mut m, &closed, Some(down + up), None);
    Ok(m)
}

#[cfg(test)]
mod tests {
    use std::future::Future;
    use std::net::{IpAddr, Ipv4Addr};

    use super::*;
    use crate::load::Pids;
    use crate::origin::Ports;
    use crate::socks::Entry;

    fn ctx(port: u16, first_byte_timeout: Duration) -> Ctx {
        Ctx {
            entry: Entry::Tun,
            origin: IpAddr::V4(Ipv4Addr::LOCALHOST),
            ports: Ports {
                duplex: port,
                ..Ports::default()
            },
            warmup: Duration::from_millis(50),
            first_byte_timeout,
            duration: Duration::from_millis(400),
            pids: Pids {
                core: std::process::id(),
                server: None,
                origin: None,
            },
            flows: 1,
            crr_conns: 1,
            rr_slow: None,
            crr_concurrency: 1,
            page_conns: 1,
            udp_size: 1200,
            udp_window: 1,
            idle_conns: 1,
            net_counters: false,
            client_rate: Some(200.0),
            far_netns: None,
            tls: None,
            origin_tls: None,
        }
    }

    async fn listen() -> (TcpListener, u16) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        (listener, port)
    }

    async fn within<T>(what: &str, work: impl Future<Output = T>) -> T {
        tokio::time::timeout(Duration::from_secs(10), work)
            .await
            .unwrap_or_else(|_| panic!("{what} did not finish"))
    }

    async fn emptied(transfers: &Transfers) {
        within("the origin's cleanup", async {
            while !transfers.open().is_empty() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await;
    }

    /// An origin that pairs connections like the real one and leaves the data connection to `data`.
    async fn scripted<F, Fut>(data: F) -> u16
    where
        F: FnOnce(TcpStream, Arc<AtomicU64>) -> Fut + Send + 'static,
        Fut: Future<Output = ()> + Send,
    {
        let (listener, port) = listen().await;
        tokio::spawn(async move {
            let transfers = Arc::new(Transfers::default());
            let (mut control, _) = listener.accept().await.unwrap();
            assert_eq!(control.read_u8().await.unwrap(), REPORTS);
            let reports = tokio::spawn(report_flow(control, transfers.clone()));
            let (mut stream, _) = listener.accept().await.unwrap();
            assert_eq!(stream.read_u8().await.unwrap(), DATA);
            let id = stream.read_u64_le().await.unwrap();
            let received = transfers.open()[&id].clone();
            data(stream, received).await;
            let _ = reports.await;
        });
        port
    }

    #[test]
    fn the_upload_rate_is_taken_on_the_origins_clock() {
        let report = |ms, total| Received {
            at: Duration::from_millis(ms),
            total,
        };
        let window = Duration::from_secs(4);
        assert_eq!(
            uploaded(report(1000, 1000), report(3000, 5000), window),
            8000
        );
        assert_eq!(uploaded(report(1000, 1000), report(1000, 1000), window), 0);
        assert_eq!(uploaded(report(1000, 1000), report(3000, 1000), window), 0);
    }

    #[tokio::test]
    async fn both_directions_are_measured_and_the_origin_forgets_the_transfer() {
        let (listener, port) = listen().await;
        let transfers = Arc::new(Transfers::default());
        tokio::spawn(serve_with(listener, Some(200.0), transfers.clone()));
        let m = within("run", run(&ctx(port, Duration::from_secs(5))))
            .await
            .unwrap();
        assert!(m["down_gbps"] > 0.0 && m["up_gbps"] > 0.0, "{m:?}");
        assert!((m["gbps"] - m["down_gbps"] - m["up_gbps"]).abs() < 1e-9);
        assert!(m["first_byte_ms"] > 0.0);
        emptied(&transfers).await;
    }

    #[tokio::test]
    async fn a_silent_download_fails_before_the_window() {
        let port = scripted(|mut stream, received| async move {
            let mut buf = vec![0u8; CHUNK];
            while let Ok(n @ 1..) = stream.read(&mut buf).await {
                received.fetch_add(n as u64, Ordering::Relaxed);
            }
        })
        .await;
        let err = within("run", run(&ctx(port, Duration::from_millis(800))))
            .await
            .unwrap_err();
        assert!(err.contains("(download silent)"), "{err}");
    }

    #[tokio::test]
    async fn a_silent_upload_fails_before_the_window() {
        let port = scripted(|stream, _| async move {
            let (_read, mut write) = stream.into_split();
            let _ = pace::send_chunks(&mut write, 0x5a, Some(200.0)).await;
        })
        .await;
        let err = within("run", run(&ctx(port, Duration::from_millis(800))))
            .await
            .unwrap_err();
        assert!(err.contains("(upload silent)"), "{err}");
    }

    #[tokio::test]
    async fn a_download_that_stops_after_its_first_byte_fails_the_trial() {
        let port = scripted(|stream, received| async move {
            let (mut read, mut write) = stream.into_split();
            write.write_all(&[0x5a]).await.unwrap();
            let mut buf = vec![0u8; CHUNK];
            while let Ok(n @ 1..) = read.read(&mut buf).await {
                received.fetch_add(n as u64, Ordering::Relaxed);
            }
        })
        .await;
        let mut ctx = ctx(port, Duration::from_secs(5));
        ctx.warmup = Duration::from_millis(400);
        let err = within("run", run(&ctx)).await.unwrap_err();
        assert!(err.contains("no download bytes moved"), "{err}");
    }

    #[tokio::test]
    async fn an_upload_that_stops_after_its_first_byte_fails_the_trial() {
        let port = scripted(|stream, received| async move {
            let (mut read, mut write) = stream.into_split();
            let mut byte = [0u8; 1];
            read.read_exact(&mut byte).await.unwrap();
            received.fetch_add(1, Ordering::Relaxed);
            let _ = pace::send_chunks(&mut write, 0x5a, Some(200.0)).await;
            drop(read);
        })
        .await;
        let mut ctx = ctx(port, Duration::from_secs(5));
        ctx.warmup = Duration::from_millis(400);
        let err = within("run", run(&ctx)).await.unwrap_err();
        assert!(err.contains("no upload bytes moved"), "{err}");
    }

    #[tokio::test]
    async fn a_half_closed_upload_is_counted_exactly_and_the_download_goes_on() {
        let (listener, port) = listen().await;
        let transfers = Arc::new(Transfers::default());
        tokio::spawn(serve_with(listener, Some(200.0), transfers.clone()));
        let mut control = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        control.write_u8(REPORTS).await.unwrap();
        let id = control.read_u64_le().await.unwrap();
        let mut data = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        data.write_u8(DATA).await.unwrap();
        data.write_u64_le(id).await.unwrap();
        let sent = 3 * CHUNK + 17;
        let (mut read, mut write) = data.into_split();
        let upload = tokio::spawn(async move {
            write.write_all(&vec![0xa5; sent]).await.unwrap();
            write.shutdown().await.unwrap();
            write
        });
        let downloaded = tokio::spawn(async move {
            let mut buf = vec![0u8; CHUNK];
            let mut total = 0;
            while total < 8 * CHUNK {
                let n = read.read(&mut buf).await.unwrap();
                assert!(n > 0, "the download ended with the upload");
                total += n;
            }
            read
        });
        let write = within("the upload", upload).await.unwrap();
        let read = within("the download", downloaded).await.unwrap();
        within("the upload's count", async {
            let mut report = [0u8; REPORT_BYTES];
            loop {
                control.read_exact(&mut report).await.unwrap();
                let (_, total) = origin::decode_report(report);
                assert!(total <= sent as u64, "{total} of {sent}");
                if total == sent as u64 {
                    break;
                }
            }
        })
        .await;
        drop((read, write, control));
        emptied(&transfers).await;
    }

    #[tokio::test]
    async fn a_cancelled_trial_ends_the_transfer_at_the_origin() {
        let (listener, port) = listen().await;
        let transfers = Arc::new(Transfers::default());
        tokio::spawn(serve_with(listener, Some(200.0), transfers.clone()));
        let mut ctx = ctx(port, Duration::from_secs(5));
        ctx.duration = Duration::from_secs(600);
        let trial = tokio::spawn(async move { run(&ctx).await });
        within("the transfer to open", async {
            while transfers.open().is_empty() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await;
        trial.abort();
        emptied(&transfers).await;
    }
}
