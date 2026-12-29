#![allow(
    clippy::disallowed_methods,
    reason = "the peers here stand for the outside world, not the core's own sockets"
)]

use std::net::Ipv4Addr;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use concord_api::{Control, ControlOptions, EventBus};
use concord_common::CoreOptions;
use concord_engine::{Engine, EngineConfig, SetupRequest};
use concord_ipc::{FramedChannel, Token, dial, initiate, respond};
use concord_platform::NativePlatform;
use concord_rpc::{Incoming, MessageChannel, MessageReader, MessageWriter, Server};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UnixListener};
use tokio::sync::mpsc;

const CONNECTIONS: usize = 1000;
const ACTIVE: usize = 100;
const CHURN_PER_TICK: usize = 5;
const WINDOW: Duration = Duration::from_secs(10);

async fn echo_target() -> u16 {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buffer = [0u8; 512];
                while let Ok(count) = stream.read(&mut buffer).await {
                    if count == 0 || stream.write_all(&buffer[..count]).await.is_err() {
                        return;
                    }
                }
            });
        }
    });
    port
}

async fn through(proxy: u16, target: u16) -> TcpStream {
    let mut stream = TcpStream::connect((Ipv4Addr::LOCALHOST, proxy))
        .await
        .unwrap();
    stream
        .write_all(format!("CONNECT 127.0.0.1:{target} HTTP/1.1\r\nHost: x\r\n\r\n").as_bytes())
        .await
        .unwrap();
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        stream.read_exact(&mut byte).await.unwrap();
        head.push(byte[0]);
    }
    stream
}

struct Rig {
    control: Arc<Control>,
    proxy: u16,
    target: u16,
    _home: tempfile::TempDir,
}

async fn boot() -> Rig {
    let home = tempfile::tempdir().unwrap();
    let proxy = concord_test_support::port_to_bind_later();
    std::fs::write(
        home.path().join("config.yaml"),
        format!("mixed-port: {proxy}\nlog-level: silent\nrules:\n  - MATCH,DIRECT\n"),
    )
    .unwrap();
    let bus = EventBus::new();
    let engine = Engine::new(EngineConfig {
        sink: bus.clone(),
        host: concord_engine::HostProfile::native(),
        platform: Arc::new(NativePlatform::new()),
    });
    let control = Control::new(engine.clone(), bus, ControlOptions::default());
    engine
        .init_async(home.path().to_str().unwrap(), 0)
        .await
        .unwrap();
    engine
        .setup(SetupRequest {
            source: concord_engine::ProfileSource::Working,
            selected: Default::default(),
            options: CoreOptions::default(),
        })
        .await
        .unwrap();
    engine.start_listeners().await;
    Rig {
        control,
        proxy,
        target: echo_target().await,
        _home: home,
    }
}

struct Load {
    held: Vec<TcpStream>,
    proxy: u16,
    target: u16,
}

impl Load {
    async fn open(rig: &Rig, count: usize) -> Load {
        let mut load = Load {
            held: Vec::new(),
            proxy: rig.proxy,
            target: rig.target,
        };
        for _ in 0..count {
            load.held.push(through(rig.proxy, rig.target).await);
        }
        load
    }

    async fn churn_and_traffic(&mut self, window: Duration) {
        let started = Instant::now();
        while started.elapsed() < window {
            for stream in self.held.iter_mut().take(ACTIVE) {
                let _ = stream.write_all(&[7u8; 100]).await;
            }
            for _ in 0..CHURN_PER_TICK {
                self.held.pop();
                self.held.push(through(self.proxy, self.target).await);
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }
}

fn bench_token() -> Token {
    Token::parse("00000000000000000000000000000000").unwrap()
}

struct Peer {
    writer: concord_ipc::FramedWriter<concord_ipc::Socket>,
    responses: mpsc::UnboundedReceiver<Value>,
    bytes: Arc<AtomicU64>,
    next: u64,
    reader: tokio::task::JoinHandle<()>,
    server: tokio::task::JoinHandle<()>,
}

impl Peer {
    async fn connect(control: Arc<Control>, dir: &Path) -> (Peer, Value) {
        let socket = dir.join(format!("{}.sock", rand_suffix()));
        let listener = UnixListener::bind(&socket).unwrap();
        let address = socket.to_str().unwrap().to_string();
        let server = tokio::spawn(async move {
            let mut connection = dial(&address).await.unwrap();
            initiate(&mut connection, &bench_token()).await.unwrap();
            let server = Server::new(control);
            server.serve(FramedChannel::new(connection)).await;
        });
        let (stream, _) = listener.accept().await.unwrap();
        let mut stream = concord_ipc::Socket::Unix(stream);
        respond(&mut stream, &bench_token()).await.unwrap();
        let (mut reader, writer) = FramedChannel::host(stream).split();
        let bytes = Arc::new(AtomicU64::new(0));
        let (feed, responses) = mpsc::unbounded_channel();
        let counted = bytes.clone();
        let reader = tokio::spawn(async move {
            while let Ok(Some(Incoming::Message(message))) = reader.recv().await {
                counted.fetch_add(message.len() as u64 + 4, Ordering::Relaxed);
                if message.windows(5).any(|w| w == b"\"id\":") {
                    let _ = feed.send(serde_json::from_slice(&message).unwrap());
                }
            }
        });
        let mut peer = Peer {
            writer,
            responses,
            bytes,
            next: 0,
            reader,
            server,
        };
        let hello = peer
            .call(
                "core.hello",
                json!({"protocol": {"min": 1, "max": 1}, "client": {"name": "bench", "version": "0"}}),
            )
            .await
            .expect("core.hello failed");
        (peer, hello)
    }

    async fn call(&mut self, method: &str, params: Value) -> Result<Value, Value> {
        self.next += 1;
        let id = self.next;
        let message = json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params});
        self.writer
            .send(serde_json::to_vec(&message).unwrap())
            .await
            .map_err(|err| json!(format!("{err:?}")))?;
        while let Some(mut response) = self.responses.recv().await {
            let Some(reply_id) = response.get("id") else {
                continue;
            };
            if reply_id.as_u64() != Some(id) || response.get("error").is_some() {
                return Err(response);
            }
            return response.get_mut("result").map(Value::take).ok_or(response);
        }
        Err(json!("session closed"))
    }

    async fn watch(&mut self, method: &str, params: Value) -> Result<Value, Value> {
        let result = self.call(method, params).await?;
        if result["sub"].as_u64().is_none() {
            return Err(json!({"missing subscription": result}));
        }
        Ok(result)
    }

    async fn close(self) {
        drop(self.writer);
        self.reader.abort();
        let _ = self.reader.await;
        self.server.await.unwrap();
    }
}

fn rand_suffix() -> u128 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos()
}

fn per_second(bytes: u64, window: Duration) -> f64 {
    bytes as f64 / window.as_secs_f64()
}

async fn wire() {
    let rig = boot().await;
    let dir = tempfile::tempdir().unwrap();
    let (mut peer, _) = Peer::connect(rig.control.clone(), dir.path()).await;
    let mut load = Load::open(&rig, CONNECTIONS).await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    let before = peer.bytes.load(Ordering::Relaxed);
    let opened = peer
        .watch(
            "connection.watch",
            json!({"credit": 1000, "maxBatchMs": 100}),
        )
        .await
        .expect("connection.watch failed");
    let snapshot = peer.bytes.load(Ordering::Relaxed) - before;
    assert_eq!(
        opened["snapshot"]["connections"].as_array().unwrap().len(),
        CONNECTIONS
    );
    println!(
        "connection.watch: snapshot of {CONNECTIONS} connections is {snapshot} bytes, sent once"
    );
    let before = peer.bytes.load(Ordering::Relaxed);
    tokio::time::sleep(WINDOW).await;
    println!(
        "idle:  {:.0} bytes/s",
        per_second(peer.bytes.load(Ordering::Relaxed) - before, WINDOW)
    );
    let before = peer.bytes.load(Ordering::Relaxed);
    load.churn_and_traffic(WINDOW).await;
    println!(
        "churn: {:.0} bytes/s ({} opens and closes per second, {ACTIVE} connections moving data)",
        per_second(peer.bytes.load(Ordering::Relaxed) - before, WINDOW),
        CHURN_PER_TICK * 10
    );
    drop(load);
    rig.control.shutdown().await;
}

fn percentile(sorted: &[Duration], share: f64) -> Duration {
    sorted[((sorted.len() - 1) as f64 * share) as usize]
}

async fn rtt() {
    let rig = boot().await;
    let dir = tempfile::tempdir().unwrap();
    let (mut peer, _) = Peer::connect(rig.control.clone(), dir.path()).await;
    for method in ["core.lastWarnings", "core.stats", "proxy.groups"] {
        for _ in 0..1000 {
            peer.call(method, Value::Null).await.unwrap();
        }
        let mut samples = Vec::new();
        for _ in 0..20_000 {
            let started = Instant::now();
            peer.call(method, Value::Null).await.unwrap();
            samples.push(started.elapsed());
        }
        samples.sort();
        println!(
            "{method}: p50 {:?}  p90 {:?}  p99 {:?}  max {:?}",
            percentile(&samples, 0.5),
            percentile(&samples, 0.9),
            percentile(&samples, 0.99),
            samples[samples.len() - 1]
        );
    }
    rig.control.shutdown().await;
}

async fn subscribe(peer: &mut Peer, method: &str, target: usize) -> Result<usize, (usize, Value)> {
    for opened in 0..target {
        peer.watch(method, json!({}))
            .await
            .map_err(|err| (opened, err))?;
    }
    Ok(target)
}

fn subscription_summary(opened: Result<usize, (usize, Value)>, live: usize, grown: u64) -> String {
    match opened {
        Ok(n) if live == n && live > 0 => format!(
            "attempted={n} opened={n} errors=0 live={live}, RSS grew by {} KiB, {:.0} bytes each",
            grown / 1024,
            grown as f64 / live as f64
        ),
        Ok(n) => format!("attempted={n} opened={n} errors=0 live={live}, invalid sample"),
        Err((n, err)) => format!("attempted={} opened={n} errors=1 live={live}, {err}", n + 1),
    }
}

async fn subs() {
    let rig = boot().await;
    let dir = tempfile::tempdir().unwrap();
    for method in ["route.watch", "log.watch", "connection.watch"] {
        let (mut peer, _) = Peer::connect(rig.control.clone(), dir.path()).await;
        tokio::time::sleep(Duration::from_millis(500)).await;
        let before = concord_platform::resident_memory();
        let opened = subscribe(&mut peer, method, 200).await;
        tokio::time::sleep(Duration::from_millis(500)).await;
        let grown = concord_platform::resident_memory().saturating_sub(before);
        let live = rig.control.bus().subscribers();
        println!("{method}: {}", subscription_summary(opened, live, grown));
        peer.close().await;
        assert_eq!(rig.control.bus().subscribers(), 0);
    }
    rig.control.shutdown().await;
}

#[tokio::main]
pub async fn main() {
    concord_platform::raise_fd_limit();
    match std::env::args().nth(1).as_deref() {
        Some("wire") => wire().await,
        Some("rtt") => rtt().await,
        Some("subs") => subs().await,
        _ => eprintln!("usage: api-bench wire | rtt | subs"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn hello_and_the_first_state_snapshot_agree_after_boot() {
        let rig = boot().await;
        let dir = tempfile::tempdir().unwrap();
        let (mut peer, hello) = Peer::connect(rig.control.clone(), dir.path()).await;
        let state = peer.watch("engine.state", json!({})).await.unwrap();
        assert_eq!(hello["engine"]["state"], "running");
        assert_eq!(state["snapshot"], hello["engine"]);
        peer.close().await;
        rig.control.shutdown().await;
    }

    #[test]
    fn averages_require_a_complete_live_sample() {
        assert!(subscription_summary(Ok(2), 2, 1024).contains("512 bytes each"));
        assert!(!subscription_summary(Ok(2), 1, 1024).contains("bytes each"));
        assert!(!subscription_summary(Ok(0), 0, 1024).contains("bytes each"));
    }

    #[tokio::test]
    async fn a_refused_subscription_invalidates_the_sample_and_releases_the_session() {
        let rig = boot().await;
        let dir = tempfile::tempdir().unwrap();
        let (mut peer, _) = Peer::connect(rig.control.clone(), dir.path()).await;
        let (opened, refusal) = subscribe(&mut peer, "route.watch", 201).await.unwrap_err();
        assert_eq!(opened, 200);
        assert_eq!(refusal["id"], 202);
        assert_eq!(refusal["error"]["code"], -32016);
        assert_eq!(refusal["error"]["data"]["target"], "session");
        let live = rig.control.bus().subscribers();
        assert_eq!(live, opened);
        let summary = subscription_summary(Err((opened, refusal)), live, 1024);
        assert!(summary.contains("attempted=201 opened=200 errors=1 live=200"));
        assert!(!summary.contains("bytes each"));
        peer.close().await;
        assert_eq!(rig.control.bus().subscribers(), 0);

        let (mut peer, _) = Peer::connect(rig.control.clone(), dir.path()).await;
        assert!(peer.watch("core.stats", json!({})).await.is_err());
        assert_eq!(subscribe(&mut peer, "unknown", 1).await.unwrap_err().0, 0);
        assert_eq!(subscribe(&mut peer, "log.watch", 2).await.unwrap(), 2);
        assert_eq!(rig.control.bus().subscribers(), 2);
        peer.close().await;
        assert_eq!(rig.control.bus().subscribers(), 0);
        rig.control.shutdown().await;
    }
}
