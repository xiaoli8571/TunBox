//! One run of a node, from starting it in the library to the library confirming it has stopped:
//! its handles, its user-space stack and what it has reported. All of it goes at once when the
//! run is revoked; connections that outlive it find it closed.

use std::collections::HashMap;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock, Weak};

use concord_common::dial::{DnsHop, THROUGH};
use concord_common::sync::{lock, read, write};
use concord_common::{HostResolver, Initiator, IpVersion, Tasks};
use concord_easytier_host::{Event, Host, Io, Lookup, Notifier, Open};
use gotatun::packet::PacketBufPool;
use gotatun::tun::{IpRecv, IpSend};
use hickory_proto::op::{Message, Query};
use hickory_proto::rr::{Name, RData, RecordType};
use tokio::sync::{Notify, mpsc, watch};
use tokio::task::AbortHandle;

use super::handles::Handles;
use super::overlay::OverlayNode;
use super::underlay::Reach;
use crate::stack::{Stack, StackConfig, StackDriver, StackRecv, StackSend};

/// Packets from the node waiting for the stack to take them, one batch of the library's.
const INBOUND_PACKETS: usize = 128;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum Phase {
    Starting,
    Running([u8; 16]),
    Ended(Arc<str>),
}

struct Live {
    handles: Arc<Handles>,
    address: watch::Sender<Option<Ipv4Addr>>,
    lookups: Mutex<HashMap<i64, AbortHandle>>,
    to_stack: mpsc::Sender<Vec<u8>>,
    driver: StackDriver,
    peers: Mutex<Arc<[OverlayNode]>>,
    pumps: Mutex<Vec<AbortHandle>>,
}

pub(super) struct Generation {
    notifier: Notifier,
    tasks: Tasks,
    reach: Arc<Reach>,
    pub(super) stack: Arc<Stack>,
    phase: watch::Sender<Phase>,
    writable: Notify,
    packets_refused: AtomicBool,
    live: RwLock<Option<Live>>,
    me: Weak<Generation>,
}

impl Generation {
    pub(super) fn new(
        notifier: Notifier,
        reach: Arc<Reach>,
        mtu: usize,
        buffers: Option<crate::stack::TcpBufferCeilings>,
        ipv4: Option<Ipv4Addr>,
        tasks: &Tasks,
    ) -> (Arc<Generation>, StackRecv) {
        let wired = Stack::start_within(
            &StackConfig {
                addrs: ipv4.into_iter().map(Into::into).collect(),
                mtu,
                gso: false,
            },
            buffers,
            tasks,
        );
        let (to_stack, incoming) = mpsc::channel(INBOUND_PACKETS);
        let generation = Arc::new_cyclic(|me: &Weak<Generation>| {
            let pump = tasks.spawn(into_stack(me.clone(), incoming, wired.send));
            Generation {
                notifier,
                tasks: tasks.clone(),
                reach: reach.clone(),
                stack: wired.stack,
                phase: watch::Sender::new(Phase::Starting),
                writable: Notify::new(),
                packets_refused: AtomicBool::new(false),
                live: RwLock::new(Some(Live {
                    handles: Handles::new(notifier, reach, tasks.clone()),
                    address: watch::Sender::new(ipv4),
                    lookups: Mutex::default(),
                    to_stack,
                    driver: wired.driver,
                    peers: Mutex::new(Arc::from([])),
                    pumps: Mutex::new(vec![pump.abort_handle()]),
                })),
                me: me.clone(),
            }
        });
        (generation, wired.recv)
    }

    pub(super) fn phase(&self) -> watch::Receiver<Phase> {
        self.phase.subscribe()
    }

    /// Closed when the run is revoked, and absent once it has been.
    pub(super) fn address(&self) -> Option<watch::Receiver<Option<Ipv4Addr>>> {
        read(&self.live)
            .as_ref()
            .map(|live| live.address.subscribe())
    }

    pub(super) fn peers(&self) -> Arc<[OverlayNode]> {
        read(&self.live)
            .as_ref()
            .map_or_else(|| Arc::from([]), |live| lock(&live.peers).clone())
    }

    pub(super) fn is_live(&self) -> bool {
        read(&self.live).is_some()
    }

    pub(super) fn attach(self: &Arc<Self>, recv: StackRecv) {
        let live = read(&self.live);
        let Some(live) = live.as_ref() else { return };
        let pump = self
            .tasks
            .spawn(from_stack(Arc::downgrade(self), recv, self.notifier));
        lock(&live.pumps).push(pump.abort_handle());
    }

    /// Closes everything this run holds. Returns at once; the library is stopped separately.
    pub(super) fn revoke(&self) {
        let Some(live) = write(&self.live).take() else {
            return;
        };
        for task in lock(&live.pumps).drain(..) {
            task.abort();
        }
        for (_, lookup) in lock(&live.lookups).drain() {
            lookup.abort();
        }
        live.driver.stop();
        live.handles.close_all();
        self.writable.notify_waiters();
        self.notifier.packets_ready();
    }

    pub(super) fn handles(&self) -> Option<Arc<Handles>> {
        read(&self.live).as_ref().map(|live| live.handles.clone())
    }
}

impl Host for Generation {
    fn open(&self, what: Open, addr: SocketAddr) -> Option<(i64, SocketAddr)> {
        let live = read(&self.live);
        let handles = &live.as_ref()?.handles;
        let opened = match what {
            Open::Connect => return Some(handles.connect(addr)),
            Open::Listen { .. } if self.reach.via() => {
                tracing::warn!(
                    "[EasyTier]({}) listeners are unavailable through a dialer-proxy",
                    self.reach.name()
                );
                return None;
            }
            Open::Listen { shared } | Open::Reserve { shared } => handles.listen(addr, shared),
            Open::Udp => handles.udp(addr),
        };
        opened
            .inspect_err(|err| {
                tracing::warn!("[EasyTier]({}) can't bind {addr}: {err}", self.reach.name());
            })
            .ok()
    }

    fn connected(&self, handle: i64) -> Io<(SocketAddr, SocketAddr)> {
        let live = read(&self.live);
        live.as_ref()
            .map_or(Io::Closed, |live| live.handles.connected(handle))
    }

    fn accept(&self, handle: i64) -> Io<(i64, SocketAddr, SocketAddr)> {
        let live = read(&self.live);
        live.as_ref()
            .map_or(Io::Closed, |live| live.handles.accept(handle))
    }

    fn read(&self, handle: i64, buf: &mut [u8]) -> Io<(usize, Option<SocketAddr>)> {
        let live = read(&self.live);
        live.as_ref()
            .map_or(Io::Closed, |live| live.handles.read(handle, buf))
    }

    fn write(&self, handle: i64, data: &[u8], to: Option<SocketAddr>) -> Io<usize> {
        let live = read(&self.live);
        live.as_ref()
            .map_or(Io::Closed, |live| live.handles.write(handle, data, to))
    }

    fn flush(&self, handle: i64) -> Io<()> {
        let live = read(&self.live);
        live.as_ref()
            .map_or(Io::Closed, |live| live.handles.flush(handle))
    }

    fn shutdown(&self, handle: i64) -> Io<()> {
        let live = read(&self.live);
        live.as_ref()
            .map_or(Io::Closed, |live| live.handles.shutdown(handle))
    }

    fn release(&self, handle: i64) {
        if let Some(handles) = self.handles() {
            handles.release(handle);
        }
    }

    fn local_addr_for(&self, dest: SocketAddr) -> Option<SocketAddr> {
        let live = read(&self.live);
        live.as_ref()?;
        let _context = self.tasks.enter();
        self.reach.local_addr_for(dest).ok()
    }

    fn lookup(&self, request: i64, what: Lookup, name: &str) -> bool {
        let live = read(&self.live);
        let Some(live) = live.as_ref() else {
            return false;
        };
        let mut lookups = lock(&live.lookups);
        let owner = self.me.clone();
        let resolver = self.reach.resolver().clone();
        let path: Arc<[DnsHop]> = Arc::from([DnsHop::Outbound(self.reach.name().clone())]);
        let name = name.to_owned();
        let task = self.tasks.spawn(THROUGH.scope(path, async move {
            let answer = resolve(&*resolver, what, &name).await;
            let Some(owner) = owner.upgrade() else { return };
            let live = read(&owner.live);
            let Some(live) = live.as_ref() else { return };
            if lock(&live.lookups).remove(&request).is_none() {
                return;
            }
            match answer {
                Ok(text) => owner.notifier.answer(request, Ok(&text)),
                Err(why) => owner.notifier.answer(request, Err(&why.to_string())),
            }
        }));
        lookups.insert(request, task.abort_handle());
        true
    }

    fn cancel_lookup(&self, request: i64) {
        let live = read(&self.live);
        let Some(live) = live.as_ref() else { return };
        if let Some(task) = lock(&live.lookups).remove(&request) {
            task.abort();
        }
    }

    fn packets(&self, packets: &[&[u8]]) -> Io<usize> {
        let live = read(&self.live);
        let Some(live) = live.as_ref() else {
            return Io::Closed;
        };
        let mut taken = 0;
        for packet in packets {
            if live.to_stack.try_send(packet.to_vec()).is_err() {
                break;
            }
            taken += 1;
        }
        if taken > 0 || packets.is_empty() {
            return Io::Done(taken);
        }
        self.packets_refused.store(true, Ordering::SeqCst);
        // The pump may have made room between the refusal and the flag.
        if live.to_stack.capacity() > 0 && self.packets_refused.swap(false, Ordering::SeqCst) {
            self.notifier.packets_ready();
        }
        Io::Again
    }

    fn event(&self, event: Event<'_>) {
        let live = read(&self.live);
        let Some(live) = live.as_ref() else { return };
        match event {
            Event::Started(id) => {
                self.phase.send_replace(Phase::Running(id));
            }
            Event::Failed(why) => {
                self.phase.send_replace(Phase::Ended(Arc::from(why)));
            }
            Event::Ended => {
                self.phase
                    .send_replace(Phase::Ended(Arc::from("the node stopped")));
            }
            Event::Address(address) => {
                self.stack.set_v4(address);
                live.address.send_replace(address);
            }
            Event::Peers(text) => *lock(&live.peers) = OverlayNode::parse_all(text),
            Event::Writable => self.writable.notify_waiters(),
        }
    }
}

async fn resolve(resolver: &dyn HostResolver, what: Lookup, name: &str) -> std::io::Result<String> {
    let version = match what {
        Lookup::V4 => IpVersion::Ipv4,
        Lookup::V6 => IpVersion::Ipv6,
        Lookup::Both => IpVersion::Dual,
        Lookup::Txt => return txt(resolver, name).await,
        Lookup::Srv => return srv(resolver, name).await,
    };
    let found = resolver.lookup(name, version, Initiator::Proxy).await?;
    let ips = match version {
        IpVersion::Ipv4 => found.v4,
        IpVersion::Ipv6 => found.v6,
        _ => found.v4.into_iter().chain(found.v6).collect(),
    };
    let lines: Vec<String> = ips.iter().map(ToString::to_string).collect();
    Ok(lines.join("\n"))
}

async fn records(
    resolver: &dyn HostResolver,
    name: &str,
    kind: RecordType,
) -> std::io::Result<Vec<RData>> {
    let Some(server) = resolver.dns_server() else {
        return Err(std::io::Error::other(format!(
            "no DNS server answers {kind} queries"
        )));
    };
    let mut message = Message::query();
    message.metadata.recursion_desired = true;
    let owner = Name::from_utf8(format!("{}.", name.trim_end_matches('.')))
        .map_err(std::io::Error::other)?;
    message.add_query(Query::query(owner, kind));
    let query = message.to_vec().map_err(std::io::Error::other)?;
    let Some(reply) = server.answer(&query).await else {
        return Err(std::io::Error::other(format!("no answer for {name}")));
    };
    let reply = Message::from_vec(&reply).map_err(std::io::Error::other)?;
    Ok(reply
        .answers
        .into_iter()
        .map(|record| record.data)
        .collect())
}

async fn txt(resolver: &dyn HostResolver, name: &str) -> std::io::Result<String> {
    let records = records(resolver, name, RecordType::TXT).await?;
    records
        .iter()
        .find_map(|data| match data {
            RData::TXT(txt) => Some(
                txt.txt_data
                    .iter()
                    .map(|part| String::from_utf8_lossy(part))
                    .collect::<String>(),
            ),
            _ => None,
        })
        .ok_or_else(|| std::io::Error::other(format!("no TXT record for {name}")))
}

async fn srv(resolver: &dyn HostResolver, name: &str) -> std::io::Result<String> {
    let records = records(resolver, name, RecordType::SRV).await?;
    let lines: Vec<String> = records
        .iter()
        .filter_map(|data| match data {
            RData::SRV(srv) => Some(format!(
                "{} {} {} {}",
                srv.priority,
                srv.weight,
                srv.port,
                srv.target.to_utf8()
            )),
            _ => None,
        })
        .collect();
    if lines.is_empty() {
        return Err(std::io::Error::other(format!("no SRV record for {name}")));
    }
    Ok(lines.join("\n"))
}

async fn into_stack(
    owner: Weak<Generation>,
    mut incoming: mpsc::Receiver<Vec<u8>>,
    mut send: StackSend,
) {
    let pool: PacketBufPool = PacketBufPool::new(0);
    while let Some(payload) = incoming.recv().await {
        if let Some(owner) = owner.upgrade()
            && owner.packets_refused.swap(false, Ordering::SeqCst)
        {
            owner.notifier.packets_ready();
        }
        let mut buf = pool.get();
        buf.buf_mut().resize(payload.len(), 0);
        buf.copy_from_slice(&payload);
        let Ok(ip) = buf.try_into_ip() else { continue };
        if send.send(ip).await.is_err() {
            return;
        }
    }
}

async fn from_stack(owner: Weak<Generation>, mut recv: StackRecv, notifier: Notifier) {
    let mut pool = PacketBufPool::new(0);
    loop {
        let Ok(packets) = recv.recv(&mut pool).await else {
            return;
        };
        let packets: Vec<_> = packets.map(|packet| packet.into_bytes()).collect();
        let mut done = 0;
        while done < packets.len() {
            let Some(owner) = owner.upgrade() else { return };
            let mut writable = std::pin::pin!(owner.writable.notified());
            writable.as_mut().enable();
            let sent = {
                let rest: Vec<&[u8]> = packets.iter().skip(done).map(|p| &p[..]).collect();
                notifier.send(&rest)
            };
            match sent {
                Io::Done(taken) => done += taken,
                Io::Again => writable.await,
                _ => return,
            }
        }
    }
}
