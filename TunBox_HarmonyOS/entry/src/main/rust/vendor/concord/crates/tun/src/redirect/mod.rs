//! `auto-redirect`: nftables, or iptables where the host has none, takes TCP to a local
//! listener, so it skips the TUN's stack.

#[cfg(linux_host)]
mod docker;
#[cfg(any(linux_host, test))]
#[cfg_attr(
    not(linux_host),
    allow(dead_code, reason = "only the tests run it off Linux")
)]
mod fw4;
#[cfg(linux_host)]
mod iptables;
#[cfg(linux_host)]
mod listener;
#[cfg(linux_host)]
#[allow(
    unsafe_code,
    reason = "nfnetlink is spoken over a raw socket, which has no safe wrapper here"
)]
mod netfilter;
#[cfg(any(linux_host, test))]
#[cfg_attr(
    not(linux_host),
    allow(dead_code, reason = "only the tests run it off Linux")
)]
mod rules;
#[cfg(linux_host)]
mod runtime;
#[cfg(any(linux_host, test))]
#[cfg_attr(
    not(linux_host),
    allow(dead_code, reason = "only the tests run it off Linux")
)]
mod wire;

use concord_common::cidr::IpCidrSet;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Backend {
    Nftables,
    Iptables,
    Unavailable,
}

/// Changes nothing on the host. A probe that fails says nftables: the start then reports the
/// failure.
pub fn redirect_backend() -> Backend {
    #[cfg(linux_host)]
    return runtime::backend().unwrap_or(Backend::Nftables);
    #[cfg(not(linux_host))]
    Backend::Nftables
}

/// Whether this build has `auto-redirect`; without it the key does nothing.
pub const AUTO_REDIRECT: bool = cfg!(linux_host);

/// Removes the `auto-redirect` rules that a process which was killed left on the host.
pub async fn remove_stale_redirect() {
    #[cfg(linux_host)]
    runtime::remove_stale().await;
}

/// What the log says of a TUN that was asked to redirect and does not.
pub const REDIRECT_OFF: &str = "[TUN] auto-redirect is off: it needs nftables, or iptables and no \
                                route address sets, and TCP goes through the TUN";

#[cfg(linux_host)]
pub(crate) use runtime::{AutoRedirect, Start, take_over};

/// How a TUN is asked to tell the TCP it redirects.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RedirectOptions {
    /// TCP whose route leads to the device is redirected.
    Device,
    /// Connections are told apart by firewall mark; the address sets need it, as they decide
    /// before any route does.
    Mark(Marks),
}

/// What a TUN that redirects runs as. Outside this crate only [`settle`] makes one, so its marks
/// have been checked against the owner's routing mark; a runner checks neither again.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Redirect {
    #[non_exhaustive]
    Nftables(RedirectOptions),
    /// As [`RedirectOptions::Device`], with the rules in iptables.
    #[non_exhaustive]
    Iptables,
}

impl Redirect {
    pub fn marks(&self) -> Option<&Marks> {
        match self {
            Redirect::Nftables(RedirectOptions::Mark(marks)) => Some(marks),
            Redirect::Nftables(RedirectOptions::Device) | Redirect::Iptables => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Marks {
    input: u32,
    output: u32,
    fallback_rule_index: u32,
}

impl Default for Marks {
    fn default() -> Self {
        Marks {
            input: 0x2023,
            output: 0x2024,
            fallback_rule_index: 32768,
        }
    }
}

impl Marks {
    /// A zero stands for the default, as in sing-tun.
    pub fn new(input: u32, output: u32, fallback_rule_index: u32) -> Result<Self, Refusal> {
        let defaults = Marks::default();
        let or = |value: u32, default: u32| if value == 0 { default } else { value };
        let marks = Marks {
            input: or(input, defaults.input),
            output: or(output, defaults.output),
            fallback_rule_index: or(fallback_rule_index, defaults.fallback_rule_index),
        };
        if marks.input == marks.output {
            return Err(Refusal::EqualMarks(marks.input));
        }
        Ok(marks)
    }

    pub(crate) fn input(&self) -> u32 {
        self.input
    }

    pub(crate) fn output(&self) -> u32 {
        self.output
    }

    pub(crate) fn fallback_rule_index(&self) -> u32 {
        self.fallback_rule_index
    }

    pub(crate) fn mask(&self) -> u32 {
        self.input | self.output
    }
}

#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum Refusal {
    #[error("auto-redirect needs auto-route")]
    NoAutoRoute,
    #[error(
        "auto-redirect-input-mark and auto-redirect-output-mark are both {0:#x}, and must differ"
    )]
    EqualMarks(u32),
    #[error(
        "routing-mark {routing:#x} conflicts with auto-redirect-output-mark {output:#x}: with route \
         address sets every connection of the core carries the output mark"
    )]
    RoutingMark { routing: u32, output: u32 },
}

/// What a TUN asked to `auto-redirect` runs as: `None` is a plain TUN. Route address sets are
/// matched in nftables only, so without it a request for them is a plain TUN, and nothing else
/// about the request is looked at. `routing_mark` is the mark the owner's own sockets ask for,
/// zero for none.
pub fn settle(
    auto_route: bool,
    routing_mark: u32,
    backend: impl FnOnce() -> Backend,
    requested: impl FnOnce() -> Result<RedirectOptions, Refusal>,
) -> Result<Option<Redirect>, Refusal> {
    if !auto_route {
        return Err(Refusal::NoAutoRoute);
    }
    match backend() {
        Backend::Unavailable => return Ok(None),
        Backend::Iptables => {
            let plain = matches!(requested(), Ok(RedirectOptions::Device));
            return Ok(plain.then_some(Redirect::Iptables));
        }
        Backend::Nftables => {}
    }
    match requested()? {
        RedirectOptions::Mark(marks) if routing_mark != 0 && routing_mark != marks.output => {
            Err(Refusal::RoutingMark {
                routing: routing_mark,
                output: marks.output,
            })
        }
        requested => Ok(Some(Redirect::Nftables(requested))),
    }
}

/// What the rule providers of `route-address-set` and `route-exclude-address-set` hold. `None`
/// is a key that names none; a named provider that has loaded nothing is an empty set.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AddressSets {
    pub include: Option<IpCidrSet>,
    pub exclude: Option<IpCidrSet>,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn settled(
        backend: Backend,
        requested: Result<RedirectOptions, Refusal>,
    ) -> Result<Option<Redirect>, Refusal> {
        settle(true, 0, || backend, || requested)
    }

    #[test]
    fn a_routing_mark_conflicts_only_with_a_generation_that_marks() {
        let marked = RedirectOptions::Mark(Marks::default());
        let beside = |routing_mark, backend, requested: &RedirectOptions| {
            settle(true, routing_mark, || backend, || Ok(requested.clone()))
        };
        assert_eq!(
            beside(6666, Backend::Nftables, &marked),
            Err(Refusal::RoutingMark {
                routing: 6666,
                output: 0x2024
            })
        );
        for (routing_mark, requested) in [
            (0, &marked),
            (0x2024, &marked),
            (6666, &RedirectOptions::Device),
        ] {
            let redirect = Some(Redirect::Nftables(requested.clone()));
            assert_eq!(
                beside(routing_mark, Backend::Nftables, requested),
                Ok(redirect)
            );
        }
        for routing_mark in [0, 6666] {
            assert_eq!(
                beside(routing_mark, Backend::Unavailable, &marked),
                Ok(None)
            );
        }
    }

    #[test]
    fn without_nftables_a_plain_request_is_redirected_by_iptables() {
        assert_eq!(
            settled(Backend::Iptables, Ok(RedirectOptions::Device)),
            Ok(Some(Redirect::Iptables))
        );
        assert_eq!(
            settled(Backend::Unavailable, Ok(RedirectOptions::Device)),
            Ok(None)
        );
    }

    #[test]
    fn route_address_sets_are_not_redirected_by_iptables() {
        let marked = Ok(RedirectOptions::Mark(Marks::default()));
        assert_eq!(settled(Backend::Iptables, marked), Ok(None));
        let refused = Err(Refusal::EqualMarks(7));
        assert_eq!(settled(Backend::Iptables, refused.clone()), Ok(None));
        assert_eq!(
            settled(Backend::Nftables, refused),
            Err(Refusal::EqualMarks(7))
        );
    }

    #[test]
    fn zero_marks_and_a_zero_rule_index_are_the_defaults() {
        assert_eq!(Marks::new(0, 0, 0), Ok(Marks::default()));
        assert_eq!(Marks::new(0x2023, 0x2024, 32768), Ok(Marks::default()));
        let custom = Marks::new(1, 2, 3).unwrap();
        assert_eq!(
            (
                custom.input(),
                custom.output(),
                custom.fallback_rule_index()
            ),
            (1, 2, 3)
        );
    }

    #[test]
    fn marks_that_are_equal_once_the_defaults_are_in_are_refused() {
        for (input, output, both) in [(7, 7, 7), (0, 0x2023, 0x2023), (0x2024, 0, 0x2024)] {
            assert_eq!(Marks::new(input, output, 0), Err(Refusal::EqualMarks(both)));
        }
    }
}
