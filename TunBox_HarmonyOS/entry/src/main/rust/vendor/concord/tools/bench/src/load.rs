//! The workloads. Each trial measures over a window that opens after its warmup,
//! and reads every watched process's counters at the window's two edges.

use std::collections::{BTreeMap, HashMap};
use std::future::Future;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use serde::Serialize;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::duplex;
use crate::mitm::{self, Wire};
use crate::origin::Ports;
use crate::probe::{self, Delta, Window};
use crate::socks::{self, Entry, Udp};
use crate::stats;
use crate::stream::{self, Direction};
use crate::syscalls;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Workload {
    TcpDown,
    TcpUp,
    TcpMulti,
    TcpDuplex,
    TcpRr,
    TcpCrr,
    UdpStream,
    UdpMulti,
    UdpRr,
    UdpCrr,
    MitmRr,
    MitmH2Rr,
    MitmCrr,
    HttpRr,
    PageLoad,
    Idle,
    Quiet,
    Startup,
    Large,
}

impl Workload {
    pub const ALL: [Workload; 19] = [
        Workload::TcpDown,
        Workload::TcpUp,
        Workload::TcpMulti,
        Workload::TcpDuplex,
        Workload::TcpRr,
        Workload::TcpCrr,
        Workload::UdpStream,
        Workload::UdpMulti,
        Workload::UdpRr,
        Workload::UdpCrr,
        Workload::MitmRr,
        Workload::MitmH2Rr,
        Workload::MitmCrr,
        Workload::HttpRr,
        Workload::PageLoad,
        Workload::Idle,
        Workload::Quiet,
        Workload::Startup,
        Workload::Large,
    ];

    pub fn name(self) -> &'static str {
        match self {
            Workload::TcpDown => "tcp-down",
            Workload::TcpUp => "tcp-up",
            Workload::TcpMulti => "tcp-multi",
            Workload::TcpDuplex => "tcp-duplex",
            Workload::TcpRr => "tcp-rr",
            Workload::TcpCrr => "tcp-crr",
            Workload::UdpStream => "udp-stream",
            Workload::UdpMulti => "udp-multi",
            Workload::UdpRr => "udp-rr",
            Workload::UdpCrr => "udp-crr",
            Workload::MitmRr => "mitm-rr",
            Workload::MitmH2Rr => "mitm-h2-rr",
            Workload::MitmCrr => "mitm-crr",
            Workload::HttpRr => "http-rr",
            Workload::PageLoad => "page-load",
            Workload::Idle => "idle",
            Workload::Quiet => "quiet",
            Workload::Startup => "startup",
            Workload::Large => "large",
        }
    }

    pub fn about(self) -> &'static str {
        match self {
            Workload::TcpDown => "one TCP flow, origin to client",
            Workload::TcpUp => "one TCP flow, client to origin, rate as the origin saw it",
            Workload::TcpMulti => "parallel TCP downloads: aggregate rate and fairness",
            Workload::TcpDuplex => "one TCP flow, both directions at once",
            Workload::TcpRr => "64-byte request and response on one connection: per-packet latency",
            Workload::TcpCrr => "connect, one byte each way, close: handshake latency and rate",
            Workload::UdpStream => "windowed UDP echo: goodput, loss and RTT",
            Workload::UdpMulti => "parallel windowed UDP echoes: aggregate goodput and fairness",
            Workload::UdpRr => "one UDP ping in flight: RTT and loss",
            Workload::UdpCrr => {
                "a fresh UDP socket, one ping, close: many short sessions, as a port scan opens them"
            }
            Workload::MitmRr => {
                "mitm cases: 64-byte HTTP/1.1 POST and answer over one TLS connection"
            }
            Workload::MitmH2Rr => {
                "mitm cases: 64-byte HTTP/2 POST and answer over one TLS connection"
            }
            Workload::MitmCrr => "mitm cases: TLS connect, one HTTP/1.1 exchange, close",
            Workload::HttpRr => {
                "mitm cases: 64-byte plain HTTP/1.1 POST and answer over one connection"
            }
            Workload::PageLoad => {
                "pages of --page-conns HTTPS connections opened at once, 10 to 200 KiB each: time to the last byte and to each response head"
            }
            Workload::Idle => {
                "memory per held connection, and what stays after they close; on mitm cases each holds a TLS session after one exchange"
            }
            Workload::Quiet => {
                "one proven connection held for the window with no traffic: the core's wake-ups per minute (context switches; with --count-syscalls its epoll and futex calls)"
            }
            Workload::Startup => "spawn to first proxied byte, idle memory, threads, exit time",
            Workload::Large => "a large generated profile: time to ready and peak memory",
        }
    }

    pub fn parse(text: &str) -> Option<Workload> {
        Workload::ALL.into_iter().find(|w| w.name() == text)
    }

    pub fn needs_udp(self) -> bool {
        matches!(
            self,
            Workload::UdpStream | Workload::UdpMulti | Workload::UdpRr | Workload::UdpCrr
        )
    }

    /// Speaks HTTP to the origin's HTTPS or HTTP port, so it runs on the mitm cases only.
    pub fn needs_mitm(self) -> bool {
        matches!(
            self,
            Workload::MitmRr | Workload::MitmH2Rr | Workload::MitmCrr | Workload::HttpRr
        )
    }

    /// In no tier: it runs when `--workloads` names it.
    pub fn on_request(self) -> bool {
        matches!(self, Workload::PageLoad | Workload::TcpDuplex)
    }

    /// Runs against a fresh core each trial rather than the case's shared one.
    pub fn fresh_core(self) -> bool {
        matches!(
            self,
            Workload::Idle | Workload::Quiet | Workload::Startup | Workload::Large
        )
    }

    pub fn per_case(self) -> bool {
        self != Workload::Large
    }
}

pub type Metrics = BTreeMap<String, f64>;

#[derive(Clone, Copy)]
pub struct Pids {
    pub core: u32,
    pub server: Option<u32>,
    pub origin: Option<u32>,
}

#[derive(Clone)]
pub struct Ctx {
    pub entry: Entry,
    pub origin: std::net::IpAddr,
    pub ports: Ports,
    pub warmup: Duration,
    pub first_byte_timeout: Duration,
    pub duration: Duration,
    pub pids: Pids,
    pub flows: usize,
    pub crr_conns: usize,
    pub rr_slow: Option<Duration>,
    pub crr_concurrency: usize,
    pub page_conns: usize,
    pub udp_size: usize,
    pub udp_window: usize,
    pub idle_conns: usize,
    pub net_counters: bool,
    pub client_rate: Option<f64>,
    pub far_netns: Option<String>,
    /// Set on the mitm cases, whose origin gave the CA.
    pub tls: Option<crate::mitm::Clients>,
    /// Trusting the origin's CA on every case, for `page-load`.
    pub origin_tls: Option<crate::mitm::Clients>,
}

impl Ctx {
    pub(crate) fn at(&self, port: u16) -> SocketAddr {
        SocketAddr::new(self.origin, port)
    }
}

/// Windows on every process of the trial, the harness included.
pub(crate) struct Windows {
    core: Window,
    server: Option<Window>,
    origin: Option<Window>,
    client: Window,
    core_pid: u32,
    sampler: probe::Sampler,
}

pub(crate) struct Closed {
    pub(crate) core: Delta,
    server: Option<Delta>,
    origin: Option<Delta>,
    client: Delta,
    core_peak: probe::Memory,
}

impl Windows {
    pub(crate) fn open(pids: Pids) -> Windows {
        Windows {
            sampler: probe::Sampler::start(pids.core, Duration::from_millis(50)),
            core: Window::open_counting_syscalls(pids.core),
            server: pids.server.map(Window::open_counting_syscalls),
            origin: pids.origin.map(Window::open),
            client: Window::open(std::process::id()),
            core_pid: pids.core,
        }
    }

    pub(crate) fn close(self) -> Closed {
        let core = self.core.close();
        let server = self.server.map(Window::close);
        let origin = self.origin.map(Window::close);
        let client = self.client.close();
        let mut peak = probe::peak(&self.sampler.finish());
        if let Some(now) = probe::memory(self.core_pid, false) {
            peak.footprint = peak.footprint.max(now.footprint);
        }
        Closed {
            core,
            server,
            origin,
            client,
            core_peak: peak,
        }
    }
}

pub(crate) const MIB: f64 = 1024.0 * 1024.0;

/// Cost of the window per `unit_count` units of work, named `per`.
pub(crate) fn costs(
    m: &mut Metrics,
    closed: &Closed,
    bytes: Option<u64>,
    per: Option<(&str, f64, f64)>,
) {
    let core = &closed.core;
    let cpu = core.cpu_ns() as f64;
    m.insert("cores".into(), core.cores());
    if cpu > 0.0 {
        m.insert("sys_share".into(), core.sys_ns as f64 / cpu);
        if let Some(wait) = core.wait_ns {
            m.insert("wait_share".into(), wait as f64 / cpu);
        }
    }
    if let (Some(instructions), Some(cycles)) = (core.instructions, core.cycles)
        && cycles > 0
    {
        m.insert("ipc".into(), instructions as f64 / cycles as f64);
    }
    m.insert("peak_mib".into(), closed.core_peak.footprint as f64 / MIB);
    if let Some(server) = closed.server {
        m.insert("server_cores".into(), server.cores());
    }
    if let Some(origin) = closed.origin {
        m.insert("origin_cores".into(), origin.cores());
    }
    m.insert("client_cores".into(), closed.client.cores());
    if let Some(bytes) = bytes.filter(|b| *b > 0) {
        let gb = bytes as f64 / 1e9;
        let mb = bytes as f64 / 1e6;
        m.insert("cpu_s_per_gb".into(), cpu / 1e9 / gb);
        if let Some(server) = closed.server {
            m.insert(
                "server_cpu_s_per_gb".into(),
                server.cpu_ns() as f64 / 1e9 / gb,
            );
        }
        if let Some(cycles) = core.cycles {
            m.insert("cycles_per_byte".into(), cycles as f64 / bytes as f64);
        }
        if let Some(instructions) = core.instructions {
            m.insert(
                "instructions_per_byte".into(),
                instructions as f64 / bytes as f64,
            );
        }
        if let Some(switches) = core.context_switches {
            m.insert("ctx_per_mb".into(), switches as f64 / mb);
        }
        syscall_metrics(m, closed, "mb", mb);
        if let Some(io) = core.io {
            m.insert("vfs_reads_per_mb".into(), io.read_calls as f64 / mb);
            m.insert("vfs_writes_per_mb".into(), io.write_calls as f64 / mb);
            if io.read_calls > 0 {
                m.insert(
                    "vfs_read_bytes_per_call".into(),
                    io.read_bytes as f64 / io.read_calls as f64,
                );
            }
            if io.write_calls > 0 {
                m.insert(
                    "vfs_write_bytes_per_call".into(),
                    io.write_bytes as f64 / io.write_calls as f64,
                );
            }
        }
    }
    if let Some((name, count, scale)) = per.filter(|p| p.1 > 0.0) {
        m.insert(name.into(), cpu / scale / count);
        if let Some(cycles) = core.cycles {
            m.insert(
                format!("k{}", name.replace("cpu_us", "cycles")),
                cycles as f64 / 1e3 / count,
            );
        }
        if let Some(unit) = name.strip_prefix("cpu_us_per_") {
            syscall_metrics(m, closed, unit, count);
        }
    }
}

/// System calls of the core and the server per `count` units of work, named `unit`.
fn syscall_metrics(m: &mut Metrics, closed: &Closed, unit: &str, count: f64) {
    if let Some(calls) = closed.core.syscalls {
        m.insert(format!("syscalls_per_{unit}"), calls as f64 / count);
    }
    for (prefix, delta) in [
        ("", Some(&closed.core)),
        ("server_", closed.server.as_ref()),
    ] {
        let Some(counts) = delta.and_then(|d| d.syscall_counts) else {
            continue;
        };
        if !prefix.is_empty() {
            m.insert(
                format!("{prefix}syscalls_per_{unit}"),
                counts.total as f64 / count,
            );
        }
        for (name, calls) in syscalls::NAMES.iter().zip(counts.by_name) {
            if calls > 0 {
                m.insert(
                    format!("{prefix}sys_{name}_per_{unit}"),
                    calls as f64 / count,
                );
            }
        }
        m.insert(
            format!("{prefix}recv_calls_per_{unit}"),
            counts.sum(&syscalls::RECV) as f64 / count,
        );
        m.insert(
            format!("{prefix}send_calls_per_{unit}"),
            counts.sum(&syscalls::SEND) as f64 / count,
        );
    }
}

fn latency_metrics(m: &mut Metrics, prefix: &str, samples: &mut [u64], unit_ns: f64, unit: &str) {
    if samples.is_empty() {
        return;
    }
    samples.sort_unstable();
    let as_f64: Vec<f64> = samples.iter().map(|&v| v as f64 / unit_ns).collect();
    for (label, q) in [("p50", 0.5), ("p90", 0.9), ("p99", 0.99), ("p999", 0.999)] {
        m.insert(
            format!("{prefix}{label}_{unit}"),
            stats::quantile(&as_f64, q),
        );
    }
    m.insert(
        format!("{prefix}max_{unit}"),
        *as_f64.last().unwrap_or(&0.0),
    );
}

pub(crate) type Io<T> = Result<T, String>;

pub(crate) fn io(what: &str) -> impl FnOnce(std::io::Error) -> String + '_ {
    move |e| format!("{what}: {e}")
}

pub async fn run(workload: Workload, ctx: &Ctx) -> Io<Metrics> {
    match workload {
        Workload::TcpDown => stream::run(ctx, Direction::Down, 1).await,
        Workload::TcpUp => stream::run(ctx, Direction::Up, 1).await,
        Workload::TcpMulti => stream::run(ctx, Direction::Down, ctx.flows).await,
        Workload::TcpDuplex => duplex::run(ctx).await,
        Workload::TcpRr => rr(ctx).await,
        Workload::TcpCrr => crr(ctx).await,
        Workload::UdpStream => udp(ctx, ctx.udp_size, ctx.udp_window, 1).await,
        Workload::UdpMulti => udp(ctx, ctx.udp_size, ctx.udp_window, ctx.flows).await,
        Workload::UdpRr => udp(ctx, 64, 1, 1).await,
        Workload::UdpCrr => {
            let (entry, target) = (ctx.entry, ctx.at(ctx.ports.udp));
            crr_with(ctx, "udp-crr", move || udp_crr_once(entry, target)).await
        }
        Workload::MitmRr => mitm::rr(ctx, Wire::H1).await,
        Workload::MitmH2Rr => mitm::rr(ctx, Wire::H2).await,
        Workload::MitmCrr => {
            let ctx_ = ctx.clone();
            crr_with(ctx, "mitm-crr", move || mitm::crr_once(ctx_.clone())).await
        }
        Workload::HttpRr => mitm::rr(ctx, Wire::Plain).await,
        Workload::PageLoad => page_load(ctx).await,
        Workload::Idle | Workload::Quiet | Workload::Startup | Workload::Large => {
            Err(format!("{} runs on a fresh core", workload.name()))
        }
    }
}

const RR_SIZE: usize = 64;

async fn rr(ctx: &Ctx) -> Io<Metrics> {
    let mut stream = socks::connect(ctx.entry, ctx.at(ctx.ports.echo))
        .await
        .map_err(io("connect"))?;
    let request = [0x42u8; RR_SIZE];
    let mut reply = [0u8; RR_SIZE];
    let warm_until = Instant::now() + ctx.warmup;
    while Instant::now() < warm_until {
        stream.write_all(&request).await.map_err(io("rr"))?;
        stream.read_exact(&mut reply).await.map_err(io("rr"))?;
    }
    let windows = Windows::open(ctx.pids);
    let started = Instant::now();
    let mut samples = Vec::with_capacity(1 << 16);
    while started.elapsed() < ctx.duration {
        let sent = Instant::now();
        stream.write_all(&request).await.map_err(io("rr"))?;
        stream.read_exact(&mut reply).await.map_err(io("rr"))?;
        samples.push(sent.elapsed().as_nanos() as u64);
    }
    let mut metrics = rr_metrics(started, windows.close(), &mut samples);
    if let Some(slow) = ctx.rr_slow.filter(|_| !samples.is_empty()) {
        let slow = slow.as_nanos() as u64;
        let over = samples.iter().filter(|&&ns| ns > slow).count();
        metrics.insert(
            "slow_pct".into(),
            over as f64 * 100.0 / samples.len() as f64,
        );
    }
    socks::abort(stream);
    Ok(metrics)
}

pub(crate) fn rr_metrics(started: Instant, closed: Closed, samples: &mut [u64]) -> Metrics {
    let elapsed = started.elapsed().as_secs_f64();
    let mut m = Metrics::new();
    let count = samples.len() as f64;
    m.insert("tps".into(), count / elapsed);
    latency_metrics(&mut m, "", samples, 1e3, "us");
    costs(&mut m, &closed, None, Some(("cpu_us_per_tx", count, 1e3)));
    m
}

async fn crr(ctx: &Ctx) -> Io<Metrics> {
    let (entry, target) = (ctx.entry, ctx.at(ctx.ports.crr));
    crr_with(ctx, "tcp-crr", move || crr_once(entry, target)).await
}

/// `crr_conns` connections, `crr_concurrency` at a time, each made and timed by `once`.
async fn crr_with<F, Fut>(ctx: &Ctx, name: &str, once: F) -> Io<Metrics>
where
    F: Fn() -> Fut + Clone + Send + 'static,
    Fut: Future<Output = Result<u64, String>> + Send,
{
    let run = |count: usize| {
        let next = Arc::new(AtomicU64::new(0));
        let workers: Vec<_> = (0..ctx.crr_concurrency)
            .map(|_| {
                let next = next.clone();
                let once = once.clone();
                tokio::spawn(async move {
                    let mut ok = Vec::new();
                    let mut errors = Vec::new();
                    while (next.fetch_add(1, Ordering::Relaxed) as usize) < count {
                        match once().await {
                            Ok(ns) => ok.push(ns),
                            Err(e) => errors.push(e),
                        }
                    }
                    (ok, errors)
                })
            })
            .collect();
        async move {
            let mut ok = Vec::new();
            let mut errors = Vec::new();
            for worker in workers {
                if let Ok((o, e)) = worker.await {
                    ok.extend(o);
                    errors.extend(e);
                }
            }
            (ok, errors)
        }
    };
    let warm = (ctx.crr_conns / 10).max(ctx.crr_concurrency);
    let _ = run(warm).await;
    let windows = Windows::open(ctx.pids);
    let started = Instant::now();
    let (mut ok, errors) = run(ctx.crr_conns).await;
    let elapsed = started.elapsed().as_secs_f64();
    let closed = windows.close();
    if ok.is_empty() {
        return Err(format!("every connection failed: {}", error_kinds(&errors)));
    }
    if !errors.is_empty() {
        eprintln!(
            "  {name}: {} of {} connections failed: {}",
            errors.len(),
            ctx.crr_conns,
            error_kinds(&errors)
        );
    }
    let mut m = Metrics::new();
    let count = ok.len() as f64;
    m.insert("cps".into(), count / elapsed);
    m.insert(
        "error_pct".into(),
        errors.len() as f64 * 100.0 / ctx.crr_conns as f64,
    );
    latency_metrics(&mut m, "", &mut ok, 1e6, "ms");
    costs(&mut m, &closed, None, Some(("cpu_us_per_conn", count, 1e3)));
    if let Some(fds) = probe::open_fds(ctx.pids.core) {
        m.insert("fds_after".into(), fds as f64);
    }
    Ok(m)
}

/// Between pages, so each one starts on a core gone idle, as a reader's next click does.
const PAGE_GAP: Duration = Duration::from_millis(250);
/// Pages fetched straight from the origin before each trial: the machine's pace without the core.
const BARE_PAGES: usize = 8;

/// `n` sizes from 10 to 200 KiB, evenly spaced on a log scale.
fn page_sizes(n: usize) -> Vec<usize> {
    (0..n)
        .map(|i| {
            let t = if n > 1 {
                i as f64 / (n - 1) as f64
            } else {
                0.0
            };
            (10_240.0 * 20f64.powf(t)).round() as usize
        })
        .collect()
}

async fn page_load(ctx: &Ctx) -> Io<Metrics> {
    let clients = ctx.origin_tls.as_ref().ok_or("the origin gave no CA")?;
    let target = ctx.at(ctx.ports.https);
    let sizes = page_sizes(ctx.page_conns);
    let mut bare = Vec::with_capacity(BARE_PAGES);
    for _ in 0..BARE_PAGES {
        let (done, _) = mitm::page(Entry::Tun, target, clients, &sizes)
            .await
            .map_err(|e| format!("bare page: {e}"))?;
        bare.push(done);
        tokio::time::sleep(PAGE_GAP).await;
    }
    let warm_until = Instant::now() + ctx.warmup;
    while Instant::now() < warm_until {
        mitm::page(ctx.entry, target, clients, &sizes)
            .await
            .map_err(|e| format!("warmup page: {e}"))?;
        tokio::time::sleep(PAGE_GAP).await;
    }
    let windows = Windows::open(ctx.pids);
    let started = Instant::now();
    let (mut pages, mut heads, mut errors) = (Vec::new(), Vec::new(), Vec::new());
    while started.elapsed() < ctx.duration {
        match mitm::page(ctx.entry, target, clients, &sizes).await {
            Ok((done, page_heads)) => {
                pages.push(done);
                heads.extend(page_heads);
            }
            Err(e) => errors.push(e),
        }
        tokio::time::sleep(PAGE_GAP).await;
    }
    let closed = windows.close();
    if pages.is_empty() {
        return Err(format!("every page failed: {}", error_kinds(&errors)));
    }
    if !errors.is_empty() {
        eprintln!(
            "  page-load: {} of {} pages failed: {}",
            errors.len(),
            pages.len() + errors.len(),
            error_kinds(&errors)
        );
    }
    let mut m = Metrics::new();
    let count = pages.len() as f64;
    m.insert("pages".into(), count);
    m.insert(
        "error_pct".into(),
        errors.len() as f64 * 100.0 / (count + errors.len() as f64),
    );
    for (name, samples) in [
        ("page", &mut pages),
        ("ttfb", &mut heads),
        ("bare_page", &mut bare),
    ] {
        samples.sort_unstable();
        let ms: Vec<f64> = samples.iter().map(|&ns| ns as f64 / 1e6).collect();
        for (label, q) in [("p50", 0.5), ("p95", 0.95)] {
            m.insert(format!("{name}_{label}_ms"), stats::quantile(&ms, q));
        }
    }
    costs(&mut m, &closed, None, Some(("cpu_us_per_page", count, 1e3)));
    Ok(m)
}

/// The three most common failures with their counts, so an exhausted resource (an OS error code) shows apart
/// from a refused or timed-out connection.
fn error_kinds(errors: &[String]) -> String {
    let mut counts: HashMap<&str, usize> = HashMap::new();
    for error in errors {
        *counts.entry(error).or_default() += 1;
    }
    let mut kinds: Vec<_> = counts.into_iter().collect();
    kinds.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(b.0)));
    kinds
        .iter()
        .take(3)
        .map(|(error, n)| format!("{n} x {error}"))
        .collect::<Vec<_>>()
        .join("; ")
}

async fn crr_once(entry: Entry, target: SocketAddr) -> Result<u64, String> {
    let started = Instant::now();
    let work = async {
        let mut stream = socks::connect(entry, target).await?;
        stream.write_all(b"c").await?;
        let mut byte = [0u8; 1];
        stream.read_exact(&mut byte).await?;
        socks::abort(stream);
        Ok::<_, std::io::Error>(())
    };
    match tokio::time::timeout(Duration::from_secs(5), work).await {
        Ok(Ok(())) => Ok(started.elapsed().as_nanos() as u64),
        Ok(Err(err)) => Err(err.to_string()),
        Err(_) => Err("timed out".into()),
    }
}

const LOSS_AFTER: Duration = Duration::from_millis(250);

/// What one UDP flow counted inside the measured window.
#[derive(Default)]
struct UdpTally {
    sent: u64,
    received: u64,
    lost: u64,
    rtts: Vec<u64>,
}

/// `flows` UDP flows, each with `window` packets of `size` bytes in flight; one missing for
/// `LOSS_AFTER` counts as lost and frees its slot.
async fn udp(ctx: &Ctx, size: usize, window: usize, flows: usize) -> Io<Metrics> {
    let size = size.max(16);
    let mut opened = Vec::with_capacity(flows);
    for _ in 0..flows {
        let flow = Udp::open(ctx.entry, ctx.at(ctx.ports.udp))
            .await
            .map_err(io("udp associate"))?;
        opened.push(flow);
    }
    let measure_from = Instant::now() + ctx.warmup;
    let end = measure_from + ctx.duration;
    let tasks: Vec<_> = opened
        .into_iter()
        .map(|flow| tokio::spawn(udp_flow(flow, size, window, measure_from, end)))
        .collect();
    tokio::time::sleep_until(measure_from.into()).await;
    let windows = Windows::open(ctx.pids);
    let started = Instant::now();
    let mut tallies = Vec::with_capacity(flows);
    for task in tasks {
        tallies.push(task.await.map_err(|e| format!("udp flow: {e}"))??);
    }
    let elapsed = started.elapsed().as_secs_f64();
    let closed = windows.close();
    let received: u64 = tallies.iter().map(|t| t.received).sum();
    if received == 0 {
        return Err("no UDP packet came back".into());
    }
    let sent: u64 = tallies.iter().map(|t| t.sent).sum();
    let lost: u64 = tallies.iter().map(|t| t.lost).sum();
    let per_flow: Vec<f64> = tallies
        .iter()
        .map(|t| (t.received * size as u64) as f64 * 8.0 / 1e6 / elapsed)
        .collect();
    let mut rtts: Vec<u64> = tallies.into_iter().flat_map(|t| t.rtts).collect();
    let mut m = Metrics::new();
    let bytes = received * size as u64;
    m.insert("mbps".into(), bytes as f64 * 8.0 / 1e6 / elapsed);
    m.insert("pps".into(), received as f64 / elapsed);
    m.insert("loss_pct".into(), lost as f64 * 100.0 / sent.max(1) as f64);
    if flows > 1 {
        m.insert("jain".into(), stats::jain(&per_flow));
        m.insert(
            "min_flow_mbps".into(),
            per_flow.iter().copied().fold(f64::INFINITY, f64::min),
        );
    }
    latency_metrics(&mut m, "rtt_", &mut rtts, 1e3, "us");
    costs(&mut m, &closed, Some(bytes * 2), None);
    Ok(m)
}

/// Counts only packets sent from `measure_from` on, and stops at `end`.
async fn udp_flow(
    flow: Udp,
    size: usize,
    window: usize,
    measure_from: Instant,
    end: Instant,
) -> Io<UdpTally> {
    let header = flow.header_len();
    let mut packet = vec![0u8; header + size];
    let mut buf = vec![0u8; 65_536];
    let mut inflight: HashMap<u64, Instant> = HashMap::with_capacity(window * 2);
    let mut seq = 0u64;
    let mut tally = UdpTally::default();
    loop {
        let now = Instant::now();
        if now >= end {
            break;
        }
        let measuring = now >= measure_from;
        while inflight.len() < window {
            seq += 1;
            packet[header..header + 8].copy_from_slice(&seq.to_le_bytes());
            match flow.send(&mut packet).await {
                Err(err) if interface_queue_full(&err) => break,
                sent => sent.map_err(io("udp send"))?,
            }
            inflight.insert(seq, Instant::now());
            if measuring {
                tally.sent += 1;
            }
        }
        match tokio::time::timeout(Duration::from_millis(20), flow.recv(&mut buf)).await {
            Ok(Ok(payload)) if payload.len() >= 8 => {
                let id = u64::from_le_bytes(payload[..8].try_into().unwrap_or_default());
                if let Some(at) = inflight.remove(&id)
                    && at >= measure_from
                {
                    tally.received += 1;
                    tally.rtts.push(at.elapsed().as_nanos() as u64);
                }
            }
            Ok(Ok(_)) => {}
            Ok(Err(err)) => return Err(format!("udp recv: {err}")),
            Err(_) => {}
        }
        let now = Instant::now();
        inflight.retain(|_, at| {
            let keep = now.duration_since(*at) < LOSS_AFTER;
            if !keep && *at >= measure_from {
                tally.lost += 1;
            }
            keep
        });
    }
    Ok(tally)
}

/// Darwin fails a send with `ENOBUFS` while the outgoing interface's queue is full, instead of
/// waiting for room.
fn interface_queue_full(err: &std::io::Error) -> bool {
    cfg!(target_vendor = "apple") && err.raw_os_error() == Some(libc::ENOBUFS)
}

/// One short UDP session: a fresh socket, one 64-byte ping and its echo, then close.
async fn udp_crr_once(entry: Entry, target: SocketAddr) -> Result<u64, String> {
    let started = Instant::now();
    let work = async {
        let flow = Udp::open(entry, target).await?;
        let mut packet = vec![0u8; flow.header_len() + 64];
        flow.send(&mut packet).await?;
        let mut buf = [0u8; 2048];
        flow.recv(&mut buf).await?;
        Ok::<_, std::io::Error>(())
    };
    match tokio::time::timeout(LOSS_AFTER, work).await {
        Ok(Ok(())) => Ok(started.elapsed().as_nanos() as u64),
        Ok(Err(err)) => Err(err.to_string()),
        Err(_) => Err("lost".into()),
    }
}

#[cfg(test)]
mod tests {
    use super::{Entry, error_kinds, interface_queue_full, mitm, page_sizes};

    #[test]
    fn a_full_interface_queue_is_backpressure_only_on_darwin() {
        let full = std::io::Error::from_raw_os_error(libc::ENOBUFS);
        assert_eq!(interface_queue_full(&full), cfg!(target_vendor = "apple"));
        let refused = std::io::Error::from_raw_os_error(libc::ECONNREFUSED);
        assert!(!interface_queue_full(&refused));
    }

    #[test]
    fn page_sizes_span_ten_to_two_hundred_kib() {
        let sizes = page_sizes(16);
        assert_eq!((sizes[0], sizes[15]), (10_240, 204_800));
        assert!(sizes.windows(2).all(|pair| pair[0] < pair[1]));
    }

    #[tokio::test]
    async fn a_page_reads_every_resource_whole() {
        let (authority, tls) = mitm::authority().unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                tokio::spawn(mitm::serve_https(stream, tls.clone()));
            }
        });
        let clients = mitm::Clients::new(&authority).unwrap();
        let (done, heads) = mitm::page(Entry::Tun, target, &clients, &page_sizes(6))
            .await
            .unwrap();
        assert_eq!(heads.len(), 6);
        assert!(heads.iter().all(|&head| head <= done));
        let oversized = mitm::page(Entry::Tun, target, &clients, &[300 * 1024]).await;
        assert!(oversized.unwrap_err().contains("64 of 307200 bytes"));
    }

    #[test]
    fn error_kinds_lists_the_commonest_failures_first() {
        let errors: Vec<String> = [
            "refused",
            "in use",
            "timed out",
            "in use",
            "reset",
            "in use",
            "refused",
        ]
        .map(String::from)
        .into();
        assert_eq!(error_kinds(&errors), "3 x in use; 2 x refused; 1 x reset");
    }
}
