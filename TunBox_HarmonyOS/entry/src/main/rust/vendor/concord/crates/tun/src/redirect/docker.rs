//! Docker sets the policy of iptables' forward chain to drop, which takes what the TUN forwards
//! with it. As sing-tun does (`redirect_nftables_docker.go`), the device is accepted at the head
//! of `DOCKER-USER`, and again whenever that chain changes, as Docker rebuilds it.

use std::io;
use tokio::io::Interest;
use tokio::io::unix::AsyncFd;

use super::netfilter::Netfilter;
use super::wire::{self, Batch, FilterRule};
use crate::route::Family;

const COMMENT: &str = "!concord: Docker compatibility ";
const DIRECTIONS: [(bool, &str); 2] = [(false, "output to "), (true, "input from ")];

/// One accept of a device, and the one definition of the comment that tells it apart later.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Accept<'a> {
    incoming: bool,
    device: &'a str,
}

impl<'a> Accept<'a> {
    fn new(incoming: bool, device: &'a str) -> Option<Self> {
        // Linux's `dev_valid_name`, whose `isspace` goes by bytes and counts 0xa0.
        let refused = |byte| matches!(byte, b'/' | b':' | b' ' | b'\t'..=b'\r' | 0xa0);
        let named = (1..16).contains(&device.len()) && !device.bytes().any(refused);
        named.then_some(Accept { incoming, device })
    }

    fn both(device: &'a str) -> Vec<Self> {
        let each = DIRECTIONS.into_iter();
        each.filter_map(|(incoming, _)| Self::new(incoming, device))
            .collect()
    }

    fn comment(self) -> String {
        let [(_, output), (_, input)] = DIRECTIONS;
        let words = if self.incoming { input } else { output };
        format!("{COMMENT}{words}{}", self.device)
    }

    fn read(comment: &'a str) -> Option<Self> {
        let rest = comment.strip_prefix(COMMENT)?;
        let mut each = DIRECTIONS.into_iter();
        each.find_map(|(incoming, words)| Self::new(incoming, rest.strip_prefix(words)?))
    }
}

/// The handles of the accepts whose device `of` says to delete.
fn handles(present: &[FilterRule], of: impl Fn(&str) -> bool) -> Vec<u64> {
    let owned = |rule: &&FilterRule| Accept::read(&rule.comment).is_some_and(|a| of(a.device));
    present
        .iter()
        .filter(owned)
        .map(|rule| rule.handle)
        .collect()
}

/// The handles to delete and the accepts to insert, given the chain's rules that carry a comment.
fn changes<'a>(present: &[FilterRule], wanted: &[Accept<'a>]) -> (Vec<u64>, Vec<Accept<'a>>) {
    let mut missing = wanted.to_vec();
    let mut stale = Vec::new();
    for rule in present {
        let Some(found) = Accept::read(&rule.comment) else {
            continue;
        };
        match missing.iter().position(|accept| *accept == found) {
            Some(at) => drop(missing.remove(at)),
            None => stale.push(rule.handle),
        }
    }
    (stale, missing)
}

fn accept_family(netfilter: &Netfilter, family: Family, device: &str) -> io::Result<()> {
    if !netfilter.has_docker_chain(family)? {
        return Ok(());
    }
    let (stale, missing) = changes(&netfilter.docker_rules(family)?, &Accept::both(device));
    if stale.is_empty() && missing.is_empty() {
        return Ok(());
    }
    let mut batch = Batch::new();
    for handle in stale {
        batch.delete_docker_rule(family, handle);
    }
    for accept in missing {
        batch.insert_docker_accept(family, device, accept.incoming, &accept.comment());
    }
    netfilter.commit(batch)
}

/// Makes `DOCKER-USER` accept `device`, and nothing of Concord's besides.
pub(crate) fn accept(netfilter: &Netfilter, device: &str, families: &[Family]) {
    for &family in families {
        if let Err(err) = accept_family(netfilter, family, device) {
            tracing::warn!("Docker's forward chain was not told to accept {device}: {err}");
        }
    }
}

/// Removes the accepts of `device`, or of every device.
pub(crate) fn remove(netfilter: &Netfilter, device: Option<&str>) -> io::Result<()> {
    for family in [Family::V4, Family::V6] {
        if !netfilter.has_docker_chain(family)? {
            continue;
        }
        let present = netfilter.docker_rules(family)?;
        let owned = handles(&present, |of| device.is_none_or(|device| of == device));
        if owned.is_empty() {
            continue;
        }
        let mut batch = Batch::new();
        for handle in owned {
            batch.delete_docker_rule(family, handle);
        }
        netfilter.commit(batch)?;
    }
    Ok(())
}

/// The kernel's notifications of nftables changes.
pub(crate) struct Changes(Option<AsyncFd<Netfilter>>);

impl Changes {
    /// Without the subscription the rules are still installed once.
    #[allow(
        unsafe_code,
        reason = "registering the owned netlink descriptor with Tokio"
    )]
    pub(crate) fn subscribe() -> Self {
        let subscribed = Netfilter::subscribed().and_then(|socket| {
            // SAFETY: the socket owns its descriptor, and `AsyncFd` keeps the socket until it
            // has deregistered the descriptor.
            let registered = unsafe { AsyncFd::register_with_interest(socket, Interest::READABLE) };
            registered.map_err(|error| error.into_parts().1)
        });
        match subscribed {
            Ok(socket) => Changes(Some(socket)),
            Err(err) => {
                tracing::warn!("Docker's forward chain will not be watched: {err}");
                Changes(None)
            }
        }
    }

    /// Returns when `DOCKER-USER` or its table may have changed.
    pub(crate) async fn docker_chain(&self) {
        let Some(socket) = &self.0 else {
            return std::future::pending().await;
        };
        loop {
            let Ok(mut ready) = socket.readable().await else {
                return std::future::pending().await;
            };
            let mut touched = false;
            loop {
                match ready.try_io(|socket| socket.get_ref().notification()) {
                    Ok(Ok(bytes)) => touched |= wire::touches_docker(&bytes),
                    // Notifications were dropped; one of them may have been Docker's.
                    Ok(Err(err)) if err.raw_os_error() == Some(libc::ENOBUFS) => touched = true,
                    Ok(Err(err)) => {
                        tracing::warn!("Docker's forward chain is no longer watched: {err}");
                        return std::future::pending().await;
                    }
                    Err(_would_block) => break,
                }
            }
            if touched {
                return;
            }
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, reason = "test setup and assertions")]
mod tests {
    use super::*;

    fn rule(handle: u64, comment: &str) -> FilterRule {
        FilterRule {
            handle,
            comment: comment.to_owned(),
        }
    }

    fn wanted(device: &str) -> Vec<Accept<'_>> {
        Accept::both(device)
    }

    fn written(device: &str) -> [String; 2] {
        let [output, input] = wanted(device).try_into().unwrap();
        [output.comment(), input.comment()]
    }

    #[test]
    fn both_directions_are_inserted_into_a_chain_without_them() {
        let (stale, missing) = changes(&[rule(4, "someone else's")], &wanted("tun7"));
        assert!(stale.is_empty());
        assert_eq!(missing, wanted("tun7"));
        assert_eq!(
            written("tun7"),
            [
                "!concord: Docker compatibility output to tun7",
                "!concord: Docker compatibility input from tun7"
            ]
        );
    }

    #[test]
    fn a_chain_that_has_them_is_left_alone() {
        let [output, input] = written("tun7");
        let present = [rule(5, &input), rule(6, &output)];
        assert_eq!(changes(&present, &wanted("tun7")), (vec![], vec![]));
    }

    #[test]
    fn duplicates_and_another_devices_rules_go() {
        let [output, _] = written("tun7");
        let [old, _] = written("tun6");
        let present = [rule(5, &output), rule(6, &output), rule(7, &old)];
        let input = wanted("tun7")[1];
        assert_eq!(
            changes(&present, &wanted("tun7")),
            (vec![6, 7], vec![input])
        );
    }

    #[test]
    fn an_installation_removes_its_own_devices_accepts_and_a_sweep_all_of_them() {
        let [output, input] = written("tun7");
        let [other, _] = written("tun6");
        let present = [
            rule(5, &output),
            rule(6, "kept"),
            rule(7, &input),
            rule(8, &other),
        ];
        assert_eq!(handles(&present, |device| device == "tun7"), [5, 7]);
        assert_eq!(handles(&present, |_| true), [5, 7, 8]);
    }

    #[test]
    fn a_comment_that_only_shares_the_prefix_is_someone_elses() {
        let present = [
            rule(5, "!concord: Docker compatibility kept by the admin"),
            rule(6, "!concord: Docker compatibility output to tun7 and eth0"),
            rule(7, "!concord: Docker compatibility input from "),
        ];
        assert!(handles(&present, |_| true).is_empty());
        assert_eq!(changes(&present, &wanted("tun7")), (vec![], wanted("tun7")));
    }

    /// U+2003 is white space to Unicode, and three bytes Linux allows in a name.
    #[test]
    fn a_device_whose_name_is_blank_only_to_unicode_is_read_back() {
        let device = "tun\u{2003}7";
        let [output, input] = written(device);
        let present = [rule(5, &output), rule(6, &input)];
        assert_eq!(changes(&present, &wanted(device)), (vec![], vec![]));
        assert_eq!(handles(&present, |of| of == device), [5, 6]);
        assert_eq!(handles(&present, |_| true), [5, 6]);
    }
}
