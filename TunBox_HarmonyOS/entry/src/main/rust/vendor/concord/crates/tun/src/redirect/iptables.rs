//! Runs the system's iptables for `auto-redirect` on a host without nftables. Unlike the
//! nftables table, nothing removes these rules with the process: the next start does.

use concord_platform::{Firewall, FirewallTable};
use std::io;

use super::rules::Inputs;
use super::rules::iptables::{OWNED, Owned};
use crate::route::Family;

const FAMILIES: [Family; 2] = [Family::V4, Family::V6];

fn installed_for_family(family: Family) -> bool {
    let ipv6 = family == Family::V6;
    let table = FirewallTable::Nat;
    Firewall::List { ipv6, table }.installed() && Firewall::Restore { ipv6, input: "" }.installed()
}

async fn listing(family: Family, owned: &Owned) -> io::Result<String> {
    let table = if owned.table == "nat" {
        FirewallTable::Nat
    } else {
        FirewallTable::Filter
    };
    let ipv6 = family == Family::V6;
    Firewall::List { ipv6, table }.run().await
}

async fn restore(family: Family, input: &str) -> io::Result<()> {
    let ipv6 = family == Family::V6;
    Firewall::Restore { ipv6, input }.run().await.map(drop)
}

async fn remove_family(family: Family) -> io::Result<()> {
    let mut outcome = Ok(());
    for owned in &OWNED {
        // A table this kernel does not have holds nothing of Concord's.
        let Ok(listing) = listing(family, owned).await else {
            continue;
        };
        if let Some(input) = owned.removal(&listing) {
            outcome = outcome.and(restore(family, &input).await);
        }
    }
    outcome
}

pub(crate) fn found() -> bool {
    FAMILIES.into_iter().any(installed_for_family)
}

/// Removes the rules of a run that was killed.
pub(crate) async fn sweep() -> io::Result<()> {
    let mut outcome = Ok(());
    for family in FAMILIES {
        if installed_for_family(family) {
            outcome = outcome.and(remove_family(family).await);
        }
    }
    outcome
}

pub(crate) struct Installed(Vec<Family>);

impl Installed {
    pub(crate) async fn new(inputs: &Inputs<'_>) -> io::Result<Self> {
        let mut installed = Installed(Vec::new());
        for family in inputs.carried() {
            let Err(err) = add(inputs, family).await else {
                installed.0.push(family);
                continue;
            };
            // Each table commits on its own, so a family that failed may hold part of its rules.
            if let Err(left) = remove_family(family).await {
                tracing::warn!("auto-redirect rules were not removed: {left}");
            }
            if family == Family::V6 && !installed.0.is_empty() {
                tracing::warn!("auto-redirect leaves IPv6 TCP to the TUN: {err}");
                continue;
            }
            if let Err(left) = installed.remove().await {
                tracing::warn!("auto-redirect rules were not removed: {left}");
            }
            return Err(err);
        }
        Ok(installed)
    }

    pub(crate) async fn refresh(&self, inputs: &Inputs<'_>) -> io::Result<()> {
        for &family in &self.0 {
            restore(family, &inputs.iptables_refresh(family)).await?;
        }
        Ok(())
    }

    pub(crate) async fn remove(self) -> io::Result<()> {
        let mut outcome = Ok(());
        for family in self.0 {
            outcome = outcome.and(remove_family(family).await);
        }
        outcome
    }
}

async fn add(inputs: &Inputs<'_>, family: Family) -> io::Result<()> {
    let input = inputs
        .iptables_install(family)
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidInput, err))?;
    restore(family, &input).await
}
