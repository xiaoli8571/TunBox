//! Helpers that several crates' tests share. A dev-dependency only.

use std::fs::OpenOptions;
use std::io::{Read, Seek, SeekFrom, Write};
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicU16, Ordering};
use std::sync::{Mutex, RwLock};
use std::thread;
use std::time::Duration;

use tokio::net::{TcpListener, TcpStream, UdpSocket};

pub mod ech;
pub mod fuzz_seeds;
pub mod tap;

/// Runs one libtest case in its own process so it can install a global tracing subscriber.
pub async fn in_test_process(name: &str, body: impl std::future::Future<Output = ()>) {
    const CHILD: &str = "CONCORD_ISOLATED_TEST";
    if std::env::var_os(CHILD).as_deref() == Some(std::ffi::OsStr::new(name)) {
        body.await;
        return;
    }

    let child = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", name, "--nocapture", "--format", "pretty"])
        .env(CHILD, name)
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&child.stdout);
    assert!(
        child.status.success() && stdout.contains(&format!("test {name} ... ok")),
        "isolated test exited with {}:\n{stdout}\n{}",
        child.status,
        String::from_utf8_lossy(&child.stderr)
    );
}

/// Drives blocking joins without polling the tested future past the last completed join.
/// Run on an otherwise idle test runtime with one blocking worker.
pub async fn finish_blocking_steps(
    mut future: std::pin::Pin<&mut impl std::future::Future>,
    steps: usize,
) {
    use std::sync::{Arc, mpsc};
    use std::task::{Context, Wake, Waker};
    use tokio::sync::{Notify, oneshot};
    use tokio::time::timeout;

    struct WakeOnJoin(Notify);

    impl Wake for WakeOnJoin {
        fn wake(self: Arc<Self>) {
            self.0.notify_one();
        }

        fn wake_by_ref(self: &Arc<Self>) {
            self.0.notify_one();
        }
    }

    let signal = Arc::new(WakeOnJoin(Notify::new()));
    let waker = Waker::from(signal.clone());
    for _ in 0..steps {
        let (entered, parked) = oneshot::channel();
        let (release, wait) = mpsc::channel::<()>();
        let blocker = tokio::task::spawn_blocking(move || {
            let _ = entered.send(());
            let _ = wait.recv();
        });
        timeout(Duration::from_secs(5), parked)
            .await
            .unwrap()
            .unwrap();
        assert!(
            future
                .as_mut()
                .poll(&mut Context::from_waker(&waker))
                .is_pending()
        );
        drop(release);
        blocker.await.unwrap();
        timeout(Duration::from_secs(5), signal.0.notified())
            .await
            .unwrap();
    }
}

/// A loopback TCP port that was free a moment ago.
pub fn free_port() -> u16 {
    std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

/// A loopback port, free for TCP and UDP, for a listener the code under test binds only later.
/// It lies below the range the OS hands out to `bind(0)` and to outgoing connections (from 32768
/// on Linux, 49152 on macOS), where [`free_port`]'s come from and where any socket the run opens
/// meanwhile could take it. Concurrent test processes coordinate through a locked cursor file in
/// the temp directory so two runs do not pick the same port while it sits unbound.
#[expect(
    clippy::disallowed_methods,
    reason = "a loopback probe is never protected"
)]
pub fn port_to_bind_later() -> u16 {
    const BASE: u16 = 20_000;
    const SPAN: u16 = 12_000;
    let is_free = |port: u16| {
        std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, port)).is_ok()
            && std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, port)).is_ok()
    };
    if let Some(port) = next_port_with_cursor(BASE, SPAN, is_free) {
        return port;
    }
    static NEXT: AtomicU16 = AtomicU16::new(0);
    let first =
        BASE + u16::try_from(u64::from(std::process::id()) * 397 % u64::from(SPAN)).unwrap_or(0);
    (0..SPAN)
        .map(|_| BASE + (first - BASE + NEXT.fetch_add(1, Ordering::Relaxed)) % SPAN)
        .find(|&port| is_free(port))
        .expect("no loopback port free below the ephemeral range")
}

fn next_port_with_cursor(base: u16, span: u16, is_free: impl Fn(u16) -> bool) -> Option<u16> {
    let cursor_path = std::env::temp_dir().join("concord-test-port-cursor");
    let mut file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(cursor_path)
        .ok()?;
    file.lock().ok()?;
    let mut text = String::new();
    let _ = file.read_to_string(&mut text);
    let start = text.trim().parse::<u16>().unwrap_or(0) % span;
    for step in 0..span {
        let offset = (start + step) % span;
        let port = base + offset;
        if is_free(port) {
            let next = (offset + 1) % span;
            let _ = file.seek(SeekFrom::Start(0));
            let _ = file.set_len(0);
            let _ = write!(file, "{next}");
            return Some(port);
        }
    }
    None
}

/// A connected loopback TCP pair: the dialing end, then the accepted end.
#[expect(
    clippy::disallowed_methods,
    reason = "a loopback test pair is never protected"
)]
pub async fn tcp_pair() -> (TcpStream, TcpStream) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let dialing = TcpStream::connect(listener.local_addr().unwrap());
    let (dialed, accepted) = tokio::join!(dialing, listener.accept());
    (dialed.unwrap(), accepted.unwrap().0)
}

/// The blocking form of [`tcp_pair`].
#[expect(
    clippy::disallowed_methods,
    reason = "a loopback test pair is never protected"
)]
pub fn std_tcp_pair() -> (std::net::TcpStream, std::net::TcpStream) {
    let listener = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let dialed = std::net::TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let (accepted, _) = listener.accept().unwrap();
    (dialed, accepted)
}

/// Dials a loopback test server.
#[expect(
    clippy::disallowed_methods,
    reason = "a loopback test peer is never protected"
)]
pub async fn tcp_connect(addr: SocketAddr) -> TcpStream {
    TcpStream::connect(addr).await.unwrap()
}

/// The value of the environment variable that names an external test peer. An ignored test
/// that needs the peer fails without it rather than passing silently.
pub fn peer(variable: &str) -> String {
    std::env::var(variable)
        .unwrap_or_else(|_| panic!("{variable} is not set; this test needs that peer"))
}

/// A loopback TCP server that sends every byte back and closes after the peer does.
pub async fn tcp_echo() -> SocketAddr {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let (mut read, mut write) = stream.split();
                let _ = tokio::io::copy(&mut read, &mut write).await;
            });
        }
    });
    addr
}

#[allow(
    clippy::disallowed_methods,
    reason = "a loopback test peer is never protected"
)]
pub async fn udp_echo() -> SocketAddr {
    let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = socket.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = vec![0u8; 65536];
        while let Ok((len, peer)) = socket.recv_from(&mut buf).await {
            let _ = socket.send_to(&buf[..len], peer).await;
        }
    });
    addr
}

/// Whether `check` holds within about five seconds, polling every 25 ms.
pub async fn eventually(mut check: impl FnMut() -> bool) -> bool {
    for _ in 0..200 {
        if check() {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    check()
}

/// Waits until `ready` holds or `limit` elapses, waking on `notify` without missing notifications
/// raised after a check returns `false`.
pub async fn notified_until(
    notify: &tokio::sync::Notify,
    limit: Duration,
    mut ready: impl FnMut() -> bool,
) -> bool {
    let deadline = tokio::time::Instant::now() + limit;
    loop {
        let notified = notify.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        if ready() {
            return true;
        }
        if tokio::time::timeout_at(deadline, notified).await.is_err() {
            return ready();
        }
    }
}

/// A rustls server for `localhost` on a fresh self-signed certificate, and a client that trusts
/// that certificate alone, both on `versions`: `rustls::DEFAULT_VERSIONS`, or TLS 1.3 for QUIC.
#[cfg(feature = "tls")]
pub fn localhost_tls(
    versions: &[&'static rustls::SupportedProtocolVersion],
) -> (rustls::ServerConfig, rustls::ClientConfig) {
    let made = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
    let cert = made.cert.der().clone();
    let key = rustls::pki_types::PrivatePkcs8KeyDer::from(made.signing_key.serialize_der());
    let provider = std::sync::Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let server = rustls::ServerConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(versions)
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert.clone()], key.into())
        .unwrap();
    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert).unwrap();
    let client = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(versions)
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    (server, client)
}

/// Poisons `mutex` as a task that panics while holding it does.
#[allow(
    clippy::disallowed_methods,
    reason = "only a panic inside a std lock call poisons the lock"
)]
pub fn poison<T: ?Sized + Send>(mutex: &Mutex<T>) {
    thread::scope(|scope| {
        let holder = scope.spawn(|| {
            let _held = mutex.lock();
            panic!("a lock holder panics");
        });
        assert!(holder.join().is_err());
    });
    assert!(mutex.is_poisoned());
}

/// Poisons `rwlock` as a writer that panics while holding it does.
#[allow(
    clippy::disallowed_methods,
    reason = "only a panic inside a std lock call poisons the lock"
)]
pub fn poison_rwlock<T: ?Sized + Send + Sync>(rwlock: &RwLock<T>) {
    thread::scope(|scope| {
        let holder = scope.spawn(|| {
            let _held = rwlock.write();
            panic!("a lock holder panics");
        });
        assert!(holder.join().is_err());
    });
    assert!(rwlock.is_poisoned());
}
