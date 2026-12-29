use std::io::{self, ErrorKind};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;

use concord_tun::testing::{FakeDevice, fake_device, start_fake_device};
use concord_tun::{Device, TunOptions};
use futures_util::FutureExt;
use tokio::sync::{Notify, mpsc};
use tokio::time::timeout;

use super::{android_initialized, setup_request};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Fault {
    Once(ErrorKind),
    Permanent,
    Poller,
}

#[derive(Default)]
struct Probe {
    armed: AtomicBool,
    hits: AtomicUsize,
    dropped: Notify,
}

struct DeviceWithFault {
    inner: FakeDevice,
    fault: Fault,
    probe: Arc<Probe>,
}

impl Drop for DeviceWithFault {
    fn drop(&mut self) {
        self.probe.dropped.notify_one();
    }
}

impl Device for DeviceWithFault {
    fn poll_recv(&self, cx: &mut Context<'_>, buf: &mut [u8]) -> Poll<io::Result<usize>> {
        if self.probe.armed.load(Ordering::SeqCst) {
            let kind = match self.fault {
                Fault::Once(kind) => {
                    self.probe.armed.store(false, Ordering::SeqCst);
                    kind
                }
                Fault::Permanent => ErrorKind::BrokenPipe,
                Fault::Poller => return self.inner.poll_recv(cx, buf),
            };
            self.probe.hits.fetch_add(1, Ordering::SeqCst);
            return Poll::Ready(Err(kind.into()));
        }
        self.inner.poll_recv(cx, buf)
    }

    fn poll_io(&self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.fault == Fault::Poller && self.probe.armed.load(Ordering::SeqCst) {
            self.probe.hits.fetch_add(1, Ordering::SeqCst);
            return Poll::Ready(Err(io::Error::other("poller failed")));
        }
        self.inner.poll_io(cx)
    }

    fn poll_send(&self, cx: &mut Context<'_>, packet: &[u8]) -> Poll<io::Result<usize>> {
        self.inner.poll_send(cx, packet)
    }
}

// IPv4 echo from 192.0.2.1 to 198.51.100.2. The fake sink leaves the reply to the stack.
const ECHO: [u8; 28] = [
    0x45, 0, 0, 28, 0, 0, 0, 0, 64, 1, 0x8e, 0xaa, 192, 0, 2, 1, 198, 51, 100, 2, 8, 0, 0xf7, 0xfd,
    0, 1, 0, 1,
];

async fn after_ready(fault: Fault) {
    let (engine, _home) = android_initialized("rules:\n  - MATCH,DIRECT\n").await;
    engine.setup(setup_request()).await.unwrap();
    let (inner, net) = fake_device(8, 2048);
    let probe = Arc::new(Probe::default());
    let device = DeviceWithFault {
        inner,
        fault,
        probe: probe.clone(),
    };
    let starting = start_fake_device(&TunOptions::default(), Default::default(), device).unwrap();
    let finished = starting.finished();
    engine.tun.lock().await.admit(starting).await.unwrap();

    let (tx, mut events) = mpsc::unbounded_channel();
    engine.observe_lifecycle(move || tx.send(()).unwrap());
    engine.start_listeners().await;
    assert!(engine.is_running());
    assert!(engine.tun_fault().is_none());
    assert_eq!(events.try_recv(), Ok(()));
    assert!(events.is_empty());

    let limit = Duration::from_secs(5);
    assert!(net.inject(&ECHO));
    let reply = timeout(limit, net.take_vec()).await.unwrap();
    assert_eq!(reply.get(20), Some(&0));
    assert_eq!(engine.tun.lock().await.stats().unwrap().icmp_echo, 1);

    probe.armed.store(true, Ordering::SeqCst);
    assert!(net.inject(&ECHO));
    let dropped = timeout(limit, async {
        tokio::select! {
            () = probe.dropped.notified() => true,
            reply = net.take_vec() => {
                assert_eq!(reply.get(20), Some(&0));
                false
            }
        }
    })
    .await
    .expect("neither an echo reply nor a device drop");
    let hits = probe.hits.load(Ordering::SeqCst);
    assert!(hits > 0, "fault never reached the driver");
    let notified = matches!(timeout(limit, events.recv()).await, Ok(Some(())));
    let detail = engine
        .extended_memory_stats(true)
        .await
        .unwrap()
        .detail
        .unwrap();
    let stats = engine.tun.lock().await.stats();
    assert_eq!(detail.tun, stats);
    let ended = finished.wait().now_or_never().is_some();
    let running = engine.is_running();
    let reported = engine.tun_fault().is_some();
    let observation = format!(
        "{fault:?}: hits={hits} device_dropped={dropped} tun={stats:?} generation_finished={ended} \
         engine_running={running} tun_fault={reported} lifecycle_notified={notified}"
    );

    let failure = engine.tun_fault();
    engine.stop_vpn_tun().await;
    assert!(engine.tun_fault().is_none());
    assert!(finished.wait().now_or_never().is_some());
    assert!(!engine.is_running());
    if running {
        assert_eq!(events.try_recv(), Ok(()), "explicit stop should notify");
    }
    engine.shutdown().await;

    match fault {
        Fault::Once(_) => {
            assert!(
                !dropped && stats.is_some_and(|s| s.icmp_echo == 2),
                "{observation}"
            );
            assert!(running && !reported && !ended, "{observation}");
        }
        Fault::Permanent | Fault::Poller => {
            assert!(dropped && stats.is_none(), "{observation}");
            assert!(notified && (reported || !running), "{observation}");
            let failure = failure.expect("missing TUN failure reason");
            let stage = match fault {
                Fault::Permanent => "device read",
                _ => "poller",
            };
            assert!(failure.message.contains(stage), "{failure:?}");
        }
    }
}

#[tokio::test(start_paused = true)]
async fn interrupted_read_keeps_answering() {
    after_ready(Fault::Once(ErrorKind::Interrupted)).await;
}

#[tokio::test(start_paused = true)]
async fn transient_read_error_keeps_answering() {
    after_ready(Fault::Once(ErrorKind::OutOfMemory)).await;
}

#[tokio::test(start_paused = true)]
async fn permanent_read_error_notifies_the_owner() {
    after_ready(Fault::Permanent).await;
}

#[tokio::test(start_paused = true)]
async fn poller_failure_notifies_the_owner() {
    after_ready(Fault::Poller).await;
}

#[tokio::test(start_paused = true)]
async fn a_late_failure_cannot_mark_a_replacement_tunnel() {
    let (engine, _home) = android_initialized("rules:\n  - MATCH,DIRECT\n").await;
    engine.setup(setup_request()).await.unwrap();
    engine.start_listeners().await;
    let (tx, mut events) = mpsc::unbounded_channel();
    engine.observe_lifecycle(move || tx.send(()).unwrap());
    let (inner, old) = fake_device(8, 2048);
    let probe = Arc::new(Probe::default());
    let device = DeviceWithFault {
        inner,
        fault: Fault::Permanent,
        probe: probe.clone(),
    };
    let start = |dev| start_fake_device(&TunOptions::default(), Default::default(), dev).unwrap();
    let mut slot = engine.tun.lock().await;
    slot.admit(start(device)).await.unwrap();
    probe.armed.store(true, Ordering::SeqCst);
    assert!(old.inject(&ECHO));
    let limit = Duration::from_secs(1);
    timeout(limit, probe.dropped.notified()).await.unwrap();
    slot.close().await;
    let (inner, fresh) = fake_device(8, 2048);
    slot.admit(start(DeviceWithFault {
        inner,
        fault: Fault::Permanent,
        probe: Arc::default(),
    }))
    .await
    .unwrap();
    drop(slot);
    assert!(fresh.inject(&ECHO));
    assert_eq!(
        timeout(limit, fresh.take_vec()).await.unwrap().get(20),
        Some(&0)
    );
    assert!(timeout(limit, events.recv()).await.is_err());
    assert!(engine.tun_fault().is_none());
    assert!(engine.is_running());
    engine.stop_vpn_tun().await;
    assert_eq!(events.try_recv(), Ok(()));
    assert!(timeout(limit, events.recv()).await.is_err());
    assert!(engine.tun_fault().is_none());
    engine.shutdown().await;
}
