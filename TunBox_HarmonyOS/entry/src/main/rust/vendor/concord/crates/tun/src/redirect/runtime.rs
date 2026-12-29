use std::io;
use std::net::SocketAddr;
use std::sync::Arc;

use concord_common::Tasks;
use concord_common::cidr::IpCidrSet;
use futures_util::{FutureExt, StreamExt, TryStreamExt};
use rtnetlink::packet_route::address::{AddressAttribute, AddressMessage};
use rtnetlink::{Handle, MulticastGroup};
use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

use super::docker;
use super::fw4;
use super::iptables;
use super::listener::{self, Handoff};
use super::netfilter::Netfilter;
use super::rules::{self, Inputs};
use super::wire::{self, Batch};
use super::{AddressSets, Backend, Redirect};
use crate::options::TunOptions;
use crate::route::Family;
use crate::stack::{DnsConfig, FlowSink};

fn delete_table(netfilter: &Netfilter) -> io::Result<()> {
    let mut batch = Batch::new();
    batch.delete_table();
    match netfilter.commit(batch) {
        Err(err) if err.raw_os_error() == Some(libc::ENOENT) => Ok(()),
        other => other,
    }
}

/// What a TUN with `auto-route` clears before it touches the host: what a killed run left, the
/// table included, which below Linux 5.12 has no owner to go with.
pub(crate) async fn take_over() {
    if let Err(err) = Netfilter::open().and_then(|netfilter| delete_table(&netfilter)) {
        tracing::debug!("no auto-redirect table was removed: {err}");
    }
    sweep().await;
}

/// Removes what a run that was killed left outside of the nftables table. The table is not
/// touched: below Linux 5.12 it has no owner, and only a TUN that takes the routes over may
/// remove it.
pub(crate) async fn remove_stale() {
    // Every init comes here, and what an init can remove takes root.
    if concord_platform::runs_as_root() {
        sweep().await;
    }
}

async fn sweep() {
    if let Err(err) = Netfilter::open().and_then(|netfilter| docker::remove(&netfilter, None)) {
        tracing::debug!("no Docker compatibility rule was removed: {err}");
    }
    if !concord_platform::runs_as_root() {
        return;
    }
    for err in [iptables::sweep().await, fw4::sweep().await]
        .into_iter()
        .filter_map(Result::err)
    {
        tracing::warn!("auto-redirect rules of an earlier run were not removed: {err}");
    }
}

pub(crate) fn backend() -> io::Result<Backend> {
    let disabled = std::env::var("DISABLE_NFTABLES").is_ok_and(|value| says_yes(&value));
    if !disabled && available()? {
        return Ok(Backend::Nftables);
    }
    Ok(if iptables::found() {
        Backend::Iptables
    } else {
        Backend::Unavailable
    })
}

/// Go's `strconv.ParseBool`, which is how mihomo reads the variable.
fn says_yes(value: &str) -> bool {
    matches!(value, "1" | "t" | "T" | "TRUE" | "true" | "True")
}

/// Whether the kernel has nf_tables. An error is a kernel that has it and refused.
pub(crate) fn available() -> io::Result<bool> {
    supported(Netfilter::open().and_then(|netfilter| netfilter.dump(&wire::table_query())))
}

fn supported(asked: io::Result<()>) -> io::Result<bool> {
    let absent = [
        libc::EPROTONOSUPPORT,
        libc::EINVAL,
        libc::EOPNOTSUPP,
        libc::EAFNOSUPPORT,
    ];
    match asked {
        Ok(()) => Ok(true),
        Err(err)
            if err
                .raw_os_error()
                .is_some_and(|code| absent.contains(&code)) =>
        {
            Ok(false)
        }
        Err(err) => Err(err),
    }
}

pub(crate) struct Start<'a> {
    pub options: &'a TunOptions,
    pub redirect: &'a Redirect,
    pub device: &'a str,
    pub device_index: u32,
    pub sink: Arc<dyn FlowSink>,
    pub dns: Option<Arc<DnsConfig>>,
    pub sets: Option<watch::Receiver<AddressSets>>,
    pub tasks: &'a Tasks,
}

pub(crate) struct AutoRedirect {
    stop: CancellationToken,
    task: JoinHandle<()>,
}

impl AutoRedirect {
    /// The ruleset is in the kernel when this returns, and the listener is accepting.
    pub(crate) async fn start(start: Start<'_>) -> io::Result<Self> {
        let listener = listener::bind()?;
        let port = listener.local_addr()?.port();
        // Subscribed before the addresses are read, so that no change between the two is missed.
        let (connection, handle, messages) = rtnetlink::new_multicast_connection(&[
            MulticastGroup::Ipv4Ifaddr,
            MulticastGroup::Ipv6Ifaddr,
        ])?;
        let connection = start.tasks.spawn(connection);
        let addresses = Addresses {
            handle,
            device_index: start.device_index,
        };
        let local = addresses.read().await;
        let local = local.inspect_err(|_| connection.abort())?;
        let mut sets = start.sets;
        let initial = sets
            .as_mut()
            .map(|sets| sets.borrow_and_update().clone())
            .unwrap_or_default();
        let shape = Shape {
            options: start.options.clone(),
            redirect: start.redirect.clone(),
            device: start.device.to_owned(),
            port,
            hijack: start
                .dns
                .as_deref()
                .map_or_else(Vec::new, |dns| dns.matcher.listed().to_vec()),
        };
        let inputs = shape.inputs(&local, &initial);
        let installing = match start.redirect {
            Redirect::Iptables => iptables::Installed::new(&inputs)
                .await
                .map(Installed::Iptables),
            Redirect::Nftables(_) => install_nftables(&inputs).await.map(Installed::Nftables),
        };
        let installed = installing.inspect_err(|_| connection.abort())?;
        let stop = CancellationToken::new();
        let task = Task {
            installed,
            shape,
            addresses,
            local,
            applied: initial,
        };
        let handoff = Handoff {
            sink: start.sink,
            dns: start.dns,
            tasks: start.tasks.clone(),
        };
        let task = task.spawn(listener, handoff, sets, messages, stop.clone(), connection);
        Ok(AutoRedirect { stop, task })
    }

    /// Returns once the table is gone and the listener closed.
    pub(crate) async fn close(mut self) {
        self.stop.cancel();
        if let Err(err) = (&mut self.task).await {
            tracing::error!("auto-redirect did not close: {err}");
        }
    }
}

impl Drop for AutoRedirect {
    fn drop(&mut self) {
        self.stop.cancel();
    }
}

async fn install_nftables(inputs: &Inputs<'_>) -> io::Result<Nftables> {
    let netfilter = install(&rules::ruleset(inputs))?;
    let fw4 = match fw4::install(&netfilter, inputs.device).await {
        Ok(fw4) => fw4,
        Err(err) => {
            if let Err(left) = delete_table(&netfilter) {
                tracing::error!("auto-redirect rules were not removed: {left}");
            }
            return Err(err);
        }
    };
    // Subscribed before the chain is read, so that no rebuild between the two is missed.
    let changes = docker::Changes::subscribe();
    docker::accept(&netfilter, inputs.device, &inputs.carried());
    Ok(Nftables {
        netfilter,
        changes,
        fw4,
    })
}

fn install(ruleset: &rules::Ruleset) -> io::Result<Netfilter> {
    let netfilter = Netfilter::open()?;
    delete_table(&netfilter)?;
    let create = |owned: bool| {
        let mut batch = Batch::new();
        batch.add_table(owned);
        netfilter.commit(batch)
    };
    match create(true) {
        // Table owners arrived in Linux 5.12, and before 5.11 an unknown table flag is EINVAL.
        Err(err) if matches!(err.raw_os_error(), Some(libc::EOPNOTSUPP | libc::EINVAL)) => {
            create(false)
        }
        created => created,
    }?;
    let mut batch = Batch::new();
    batch.add_ruleset(ruleset);
    if let Err(err) = netfilter.commit(batch) {
        let _ = delete_table(&netfilter);
        return Err(err);
    }
    Ok(netfilter)
}

enum Installed {
    Nftables(Nftables),
    Iptables(iptables::Installed),
}

struct Nftables {
    /// The socket that owns the table.
    netfilter: Netfilter,
    changes: docker::Changes,
    fw4: Option<fw4::Installed>,
}

impl Installed {
    /// Returns when Docker may have rebuilt the chain its rules go in.
    async fn disturbed(&self) {
        match self {
            Installed::Nftables(nftables) => nftables.changes.docker_chain().await,
            Installed::Iptables(_) => std::future::pending().await,
        }
    }
}

impl Installed {
    async fn remove(self, device: &str) {
        let removed = match self {
            Installed::Nftables(Nftables {
                netfilter,
                changes,
                fw4,
            }) => {
                drop(changes);
                let docker = docker::remove(&netfilter, Some(device));
                let table = delete_table(&netfilter);
                let fw4 = match fw4 {
                    Some(installed) => installed.remove().await,
                    None => Ok(()),
                };
                vec![docker, table, fw4]
            }
            Installed::Iptables(installed) => vec![installed.remove().await],
        };
        for err in removed.into_iter().filter_map(Result::err) {
            tracing::error!("auto-redirect rules were not removed: {err}");
        }
    }
}

struct Shape {
    options: TunOptions,
    redirect: Redirect,
    device: String,
    port: u16,
    hijack: Vec<SocketAddr>,
}

impl Shape {
    fn inputs<'a>(&'a self, local: &'a IpCidrSet, sets: &'a AddressSets) -> Inputs<'a> {
        Inputs {
            options: &self.options,
            marks: self.redirect.marks(),
            device: &self.device,
            port: self.port,
            local,
            sets,
            hijack: &self.hijack,
        }
    }
}

struct Addresses {
    handle: Handle,
    device_index: u32,
}

impl Addresses {
    async fn read(&self) -> io::Result<IpCidrSet> {
        let messages: Vec<AddressMessage> = self
            .handle
            .address()
            .get()
            .execute()
            .try_collect()
            .await
            .map_err(io::Error::other)?;
        let addresses = messages.iter().filter_map(|message| {
            let mut peer = None;
            let mut own = None;
            for attribute in &message.attributes {
                match attribute {
                    AddressAttribute::Local(address) => own = Some(*address),
                    AddressAttribute::Address(address) => peer = Some(*address),
                    _ => {}
                }
            }
            Some((
                message.header.index,
                own.or(peer)?,
                message.header.prefix_len,
            ))
        });
        Ok(rules::local_addresses(addresses, self.device_index))
    }
}

struct Task {
    installed: Installed,
    shape: Shape,
    addresses: Addresses,
    local: IpCidrSet,
    applied: AddressSets,
}

async fn changed(sets: &mut Option<watch::Receiver<AddressSets>>) -> AddressSets {
    if let Some(receiver) = sets {
        if receiver.changed().await.is_ok() {
            return receiver.borrow_and_update().clone();
        }
        *sets = None;
    }
    std::future::pending().await
}

impl Task {
    /// Not cancelled by the group's stop, which `run` watches itself: cancelling it from outside
    /// can drop it before it has deleted the table.
    fn spawn<M>(
        self,
        listener: TcpListener,
        handoff: Handoff,
        sets: Option<watch::Receiver<AddressSets>>,
        messages: M,
        stop: CancellationToken,
        connection: JoinHandle<()>,
    ) -> JoinHandle<()>
    where
        M: futures_util::Stream<Item: Send> + Unpin + Send + 'static,
    {
        let tasks = handoff.tasks.clone();
        tasks.spawn_to_end_join(async move {
            self.run(listener, handoff, sets, messages, stop).await;
            connection.abort();
        })
    }

    async fn run<M: futures_util::Stream + Unpin>(
        mut self,
        listener: TcpListener,
        handoff: Handoff,
        mut sets: Option<watch::Receiver<AddressSets>>,
        mut messages: M,
        stop: CancellationToken,
    ) {
        {
            let maintaining = async {
                loop {
                    tokio::select! {
                        Some(_) = messages.next() => {
                            while let Some(Some(_)) = messages.next().now_or_never() {}
                            self.refresh_local().await;
                        }
                        next = changed(&mut sets) => self.apply_sets(next),
                        () = self.installed.disturbed() => self.accept_again(),
                    }
                }
            };
            tokio::select! {
                () = stop.cancelled() => {}
                () = handoff.tasks.stopped() => {}
                () = listener::serve(&listener, &handoff) => {}
                () = maintaining => {}
            }
        }
        self.installed.remove(&self.shape.device).await;
    }

    fn accept_again(&self) {
        if let Installed::Nftables(Nftables { netfilter, .. }) = &self.installed {
            let inputs = self.shape.inputs(&self.local, &self.applied);
            docker::accept(netfilter, &self.shape.device, &inputs.carried());
        }
    }

    async fn refresh_local(&mut self) {
        let local = match self.addresses.read().await {
            Ok(local) => local,
            Err(err) => {
                tracing::warn!("auto-redirect could not list the local addresses: {err}");
                return;
            }
        };
        if local == self.local {
            return;
        }
        let refreshed = match &self.installed {
            Installed::Nftables(Nftables { netfilter, .. }) => {
                let mut batch = Batch::new();
                for family in [Family::V4, Family::V6] {
                    batch.replace_ranges(
                        rules::local_set(family),
                        family,
                        &rules::ranges_of(&local, family),
                    );
                }
                netfilter.commit(batch)
            }
            Installed::Iptables(installed) => {
                installed
                    .refresh(&self.shape.inputs(&local, &self.applied))
                    .await
            }
        };
        match refreshed {
            Ok(()) => self.local = local,
            Err(err) => tracing::warn!("auto-redirect local addresses were not updated: {err}"),
        }
    }

    fn apply_sets(&mut self, next: AddressSets) {
        let Installed::Nftables(Nftables { netfilter, .. }) = &self.installed else {
            return;
        };
        if next == self.applied {
            return;
        }
        let mut batch = Batch::new();
        for family in [Family::V4, Family::V6] {
            if let Some(include) = &next.include {
                batch.replace_ranges(
                    rules::include_set(family),
                    family,
                    &rules::ranges_of(include, family),
                );
            }
            if let Some(exclude) = &next.exclude {
                batch.replace_ranges(
                    rules::exclude_set(family),
                    family,
                    &rules::ranges_of(exclude, family),
                );
            }
        }
        match netfilter.commit(batch) {
            Ok(()) => self.applied = next,
            Err(err) => tracing::warn!("auto-redirect route sets were not updated: {err}"),
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, reason = "test setup and assertions")]
mod tests {
    use std::process::Command;
    use std::time::{Duration, Instant};

    use super::*;

    #[test]
    fn disable_nftables_reads_what_go_reads_as_true() {
        for value in ["1", "t", "T", "TRUE", "true", "True"] {
            assert!(says_yes(value), "{value}");
        }
        for value in ["", "0", "false", "yes", "on", "tRuE"] {
            assert!(!says_yes(value), "{value}");
        }
    }

    #[test]
    fn only_a_missing_protocol_means_no_nftables() {
        let asked = |code| supported(Err(io::Error::from_raw_os_error(code)));
        for code in [
            libc::EPROTONOSUPPORT,
            libc::EINVAL,
            libc::EOPNOTSUPP,
            libc::EAFNOSUPPORT,
        ] {
            assert!(!asked(code).unwrap(), "{code}");
        }
        for code in [libc::EPERM, libc::EACCES, libc::ENOBUFS, libc::EAGAIN] {
            assert_eq!(asked(code).unwrap_err().raw_os_error(), Some(code));
        }
        assert!(supported(Ok(())).unwrap());
    }

    fn nft(args: &[&str]) -> String {
        let output = Command::new("nft").args(args).output().unwrap();
        assert!(output.status.success(), "nft {args:?}");
        String::from_utf8(output.stdout).unwrap()
    }

    #[test]
    #[ignore = "needs root in a network namespace of its own, and nft"]
    fn asking_whether_the_kernel_has_nftables_changes_no_table() {
        let netns = |pid: &str| std::fs::read_link(format!("/proc/{pid}/ns/net")).unwrap();
        assert_ne!(netns("self"), netns("1"), "run under `unshare -n`");
        for table in ["concord", "concord-probe"] {
            nft(&["add", "table", "inet", table]);
            nft(&["add", "chain", "inet", table, "kept"]);
        }
        let before = nft(&["-a", "list", "ruleset"]);
        assert!(available().unwrap());
        assert_eq!(nft(&["-a", "list", "ruleset"]), before);
    }

    struct Unused;

    impl FlowSink for Unused {
        fn tcp(&self, _flow: concord_common::FlowKey, _stream: concord_common::BoxStream) {}

        fn udp(
            &self,
            _flow: concord_common::FlowKey,
            _payload: &[u8],
            _reply: &Arc<dyn concord_common::UdpReply>,
        ) {
        }
    }

    /// The group stops while the task is polling its branches, and `select!` picks their order
    /// anew each time, so one round proves nothing.
    #[tokio::test]
    #[ignore = "needs root in a network namespace of its own, and nft"]
    async fn a_group_that_stops_during_a_poll_still_gets_the_table_removed() {
        let netns = |pid: &str| std::fs::read_link(format!("/proc/{pid}/ns/net")).unwrap();
        assert_ne!(netns("self"), netns("1"), "run under `unshare -n`");
        for round in 0..128 {
            let netfilter = Netfilter::open().unwrap();
            let mut batch = Batch::new();
            batch.add_table(false);
            netfilter.commit(batch).unwrap();
            let group = CancellationToken::new();
            let (connection, handle, _) = rtnetlink::new_connection().unwrap();
            let task = Task {
                installed: Installed::Nftables(Nftables {
                    netfilter,
                    changes: docker::Changes::subscribe(),
                    fw4: None,
                }),
                shape: Shape {
                    options: TunOptions::default(),
                    redirect: Redirect::Nftables(super::super::RedirectOptions::Device),
                    device: String::new(),
                    port: 0,
                    hijack: Vec::new(),
                },
                addresses: Addresses {
                    handle,
                    device_index: 0,
                },
                local: IpCidrSet::default(),
                applied: AddressSets::default(),
            };
            let handoff = Handoff {
                sink: Arc::new(Unused),
                dns: None,
                tasks: Tasks::current(Default::default(), group.clone()),
            };
            let messages = futures_util::stream::poll_fn(move |_| {
                group.cancel();
                std::task::Poll::<Option<()>>::Pending
            });
            let running = task.spawn(
                listener::bind().unwrap(),
                handoff,
                None,
                messages,
                CancellationToken::new(),
                tokio::spawn(connection),
            );
            running.await.unwrap();
            assert!(!listed(), "the table outlived its task in round {round}");
        }
    }

    fn tables_created(watching: &Netfilter) -> usize {
        const NEWTABLE: u16 = 10 << 8;
        let mut created = 0;
        while let Ok(bytes) = watching.notification() {
            let mut rest = bytes.as_slice();
            while let Some(&[a, b, c, d, e, f]) = rest.first_chunk::<6>() {
                created += usize::from(u16::from_ne_bytes([e, f]) == NEWTABLE);
                let length = u32::from_ne_bytes([a, b, c, d]) as usize;
                rest = rest
                    .get(length.next_multiple_of(4).max(16)..)
                    .unwrap_or_default();
            }
        }
        created
    }

    /// A route chain can hook nothing but output, which the kernel answers with one of the errors it
    /// refuses an owner with.
    #[test]
    #[ignore = "needs root in a network namespace of its own, and nft"]
    fn a_refused_ruleset_is_not_offered_again_without_an_owner() {
        let netns = |pid: &str| std::fs::read_link(format!("/proc/{pid}/ns/net")).unwrap();
        assert_ne!(netns("self"), netns("1"), "run under `unshare -n`");
        let refused = rules::Ruleset {
            sets: Vec::new(),
            chains: vec![rules::Chain {
                name: "refused",
                kind: rules::ChainType::Route,
                hook: rules::Hook::Input,
                priority: 0,
                rules: Vec::new(),
            }],
        };
        let watching = Netfilter::subscribed().unwrap();
        let err = install(&refused).err().unwrap();
        let code = err.raw_os_error();
        assert!(
            matches!(code, Some(libc::EOPNOTSUPP | libc::EINVAL)),
            "{err}"
        );
        assert_eq!(tables_created(&watching), 1);
        assert!(!listed());
    }

    fn listed() -> bool {
        let nft = Command::new("nft")
            .args(["list", "table", "inet", rules::TABLE])
            .output();
        nft.unwrap().status.success()
    }

    /// Needs Linux 5.12, where table owners arrived.
    #[test]
    #[ignore = "needs root in a network namespace of its own, and nft"]
    fn the_installed_table_goes_with_its_socket() {
        let netns = |pid: &str| std::fs::read_link(format!("/proc/{pid}/ns/net")).unwrap();
        assert_ne!(netns("self"), netns("1"), "run under `unshare -n`");
        let empty = rules::Ruleset {
            sets: Vec::new(),
            chains: Vec::new(),
        };
        let netfilter = install(&empty).unwrap();
        assert!(listed());
        drop(netfilter);
        let deadline = Instant::now() + Duration::from_secs(5);
        while listed() {
            assert!(Instant::now() < deadline, "the table outlived its owner");
            std::thread::sleep(Duration::from_millis(20));
        }
    }
}
