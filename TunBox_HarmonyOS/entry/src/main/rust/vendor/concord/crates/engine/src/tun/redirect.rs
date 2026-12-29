//! The engine's side of `auto-redirect`: the rule providers its address sets are read from.

use std::sync::Arc;

use arc_swap::ArcSwapOption;
use concord_common::Tasks;
use concord_common::cidr::IpCidrSet;
use concord_config::tun::TunConfig;
use concord_tun::{AddressSets, Backend, Marks, Redirect, RedirectOptions, Refusal};
use tokio::sync::watch;

use crate::resources::RuleProviders;
use crate::route::RouteCounters;

#[derive(Debug, thiserror::Error, PartialEq)]
#[error("{key} names {name}, which is not a rule provider")]
pub(crate) struct UnknownProvider {
    key: &'static str,
    name: String,
}

/// What `auto-redirect` runs as on this host: `None` is a TUN that does not redirect.
pub(crate) fn resolved(tun: &TunConfig, routing_mark: u32) -> Result<Option<Redirect>, Refusal> {
    resolve(
        tun,
        routing_mark,
        concord_tun::AUTO_REDIRECT,
        concord_tun::redirect_backend,
    )
}

/// Refuses a config whose TUN could only fail to start once the running one is gone. A missing
/// `auto-route` stays a failed start.
pub(crate) fn admit(tun: &TunConfig, routing_mark: u32) -> Result<(), Refusal> {
    admitted(resolved(tun, routing_mark))
}

fn admitted(resolved: Result<Option<Redirect>, Refusal>) -> Result<(), Refusal> {
    match resolved {
        Ok(_) | Err(Refusal::NoAutoRoute) => Ok(()),
        Err(refusal) => Err(refusal),
    }
}

fn resolve(
    tun: &TunConfig,
    routing_mark: u32,
    supported: bool,
    backend: impl FnOnce() -> Backend,
) -> Result<Option<Redirect>, Refusal> {
    if !(supported && tun.enable && tun.auto_redirect) {
        return Ok(None);
    }
    concord_tun::settle(tun.auto_route, routing_mark, backend, || requested(tun))
}

fn requested(tun: &TunConfig) -> Result<RedirectOptions, Refusal> {
    if tun.route_address_set.is_empty() && tun.route_exclude_address_set.is_empty() {
        return Ok(RedirectOptions::Device);
    }
    let marks = Marks::new(
        tun.auto_redirect_input_mark,
        tun.auto_redirect_output_mark,
        tun.auto_redirect_iproute2_fallback_rule_index,
    )?;
    Ok(RedirectOptions::Mark(marks))
}

#[derive(Debug, Default, PartialEq)]
pub(crate) struct RouteSets {
    include: Vec<String>,
    exclude: Vec<String>,
}

/// `None` is a name no provider has; `Some(None)` a provider that holds no address ranges.
type Lookup<'a> = dyn Fn(&str) -> Option<Option<IpCidrSet>> + 'a;

fn ranges_in(providers: Option<&RuleProviders>) -> impl Fn(&str) -> Option<Option<IpCidrSet>> {
    move |name| {
        let set = providers?.get(name)?.handle.load();
        Some(set.ip_ranges().cloned())
    }
}

impl RouteSets {
    pub(crate) fn of(
        tun: &TunConfig,
        providers: Option<&RuleProviders>,
    ) -> Result<Self, UnknownProvider> {
        Self::checked(tun, concord_tun::AUTO_REDIRECT, |name| {
            providers.is_some_and(|all| all.get(name).is_some())
        })
    }

    fn checked(
        tun: &TunConfig,
        supported: bool,
        declared: impl Fn(&str) -> bool,
    ) -> Result<Self, UnknownProvider> {
        if !(supported && tun.enable && tun.auto_redirect && tun.auto_route) {
            return Ok(RouteSets::default());
        }
        let keyed = [
            ("route-address-set", &tun.route_address_set),
            ("route-exclude-address-set", &tun.route_exclude_address_set),
        ];
        for (key, names) in keyed {
            if let Some(name) = names.iter().find(|name| !declared(name)) {
                return Err(UnknownProvider {
                    key,
                    name: name.clone(),
                });
            }
        }
        Ok(RouteSets {
            include: tun.route_address_set.clone(),
            exclude: tun.route_exclude_address_set.clone(),
        })
    }

    /// `None` while any name is missing: a set read without it would let traffic past the core.
    /// An include set takes the whole of an address family it has no ranges for, for the same reason.
    fn read(&self, lookup: &Lookup<'_>) -> Option<AddressSets> {
        let union = |names: &[String]| -> Option<IpCidrSet> {
            let mut v4 = Vec::new();
            let mut v6 = Vec::new();
            for name in names {
                // As in mihomo, a provider of another behavior contributes nothing.
                if let Some(ranges) = lookup(name)? {
                    v4.extend_from_slice(ranges.v4_ranges());
                    v6.extend_from_slice(ranges.v6_ranges());
                }
            }
            Some(IpCidrSet::from_ranges(v4, v6))
        };
        let mut sets = AddressSets::default();
        if !self.include.is_empty() {
            sets.include = Some(with_empty_families_whole(union(&self.include)?));
        }
        if !self.exclude.is_empty() {
            sets.exclude = Some(union(&self.exclude)?);
        }
        Some(sets)
    }

    pub(crate) fn watch(
        self,
        providers: &Arc<ArcSwapOption<RuleProviders>>,
        route: &RouteCounters,
        tasks: &Tasks,
    ) -> Option<watch::Receiver<AddressSets>> {
        if self == RouteSets::default() {
            return None;
        }
        let mut changes = route.rule_sets();
        let providers = Arc::clone(providers);
        let first = self
            .read(&ranges_in(providers.load().as_deref()))
            .unwrap_or_else(|| AddressSets {
                include: (!self.include.is_empty()).then(everything),
                exclude: (!self.exclude.is_empty()).then(IpCidrSet::default),
            });
        let (sender, receiver) = watch::channel(first);
        drop(tasks.spawn(async move {
            loop {
                tokio::select! {
                    () = sender.closed() => return,
                    changed = changes.changed() => {
                        if changed.is_err() {
                            return;
                        }
                    }
                }
                let Some(next) = self.read(&ranges_in(providers.load().as_deref())) else {
                    continue;
                };
                sender.send_if_modified(|held| {
                    let differs = *held != next;
                    if differs {
                        *held = next;
                    }
                    differs
                });
            }
        }));
        Some(receiver)
    }
}

fn with_empty_families_whole(set: IpCidrSet) -> IpCidrSet {
    let all = everything();
    let v4 = if set.v4_ranges().is_empty() {
        &all
    } else {
        &set
    };
    let v6 = if set.v6_ranges().is_empty() {
        &all
    } else {
        &set
    };
    IpCidrSet::from_ranges(v4.v4_ranges().to_vec(), v6.v6_ranges().to_vec())
}

fn everything() -> IpCidrSet {
    IpCidrSet::from_ranges(vec![(0, u32::MAX)], vec![(0, u128::MAX)])
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tun() -> TunConfig {
        TunConfig {
            enable: true,
            auto_route: true,
            auto_redirect: true,
            route_exclude_address_set: vec!["cn".into()],
            ..TunConfig::default()
        }
    }

    type Edit = fn(&mut TunConfig);

    fn marking(edit: Edit) -> TunConfig {
        let mut config = TunConfig {
            enable: true,
            auto_route: true,
            auto_redirect: true,
            route_exclude_address_set: vec!["cn".into()],
            ..TunConfig::default()
        };
        edit(&mut config);
        config
    }

    fn settled(backend: Backend, requested: RedirectOptions) -> Result<Option<Redirect>, Refusal> {
        concord_tun::settle(true, 0, || backend, || Ok(requested))
    }

    fn on_linux(config: &TunConfig, routing_mark: u32) -> Result<Option<Redirect>, Refusal> {
        resolve(config, routing_mark, true, || Backend::Nftables)
    }

    #[test]
    fn a_route_set_of_either_kind_selects_the_mark_mode() {
        let marked = settled(Backend::Nftables, RedirectOptions::Mark(Marks::default()));
        assert_eq!(on_linux(&marking(|_| {}), 0), marked);
        let including = marking(|tun| {
            tun.route_address_set = std::mem::take(&mut tun.route_exclude_address_set);
        });
        assert_eq!(on_linux(&including, 0), marked);
        let device = marking(|tun| {
            tun.route_exclude_address_set.clear();
            tun.auto_redirect_input_mark = 7;
            tun.auto_redirect_output_mark = 7;
        });
        let by_device = settled(Backend::Nftables, RedirectOptions::Device);
        assert_eq!(on_linux(&device, 6666), by_device);
    }

    #[test]
    fn with_iptables_only_a_tun_without_route_sets_redirects() {
        let on_iptables = |config: &TunConfig| resolve(config, 6666, true, || Backend::Iptables);
        assert_eq!(on_iptables(&marking(|_| {})), Ok(None));
        let plain = marking(|tun| tun.route_exclude_address_set.clear());
        let by_device = settled(Backend::Iptables, RedirectOptions::Device);
        assert!(matches!(by_device, Ok(Some(Redirect::Iptables { .. }))));
        assert_eq!(on_iptables(&plain), by_device);
    }

    #[test]
    fn marks_no_tun_could_run_with_refuse_the_config() {
        let cases: [(Edit, u32, Refusal); 4] = [
            (
                |tun| {
                    tun.auto_redirect_input_mark = 7;
                    tun.auto_redirect_output_mark = 7;
                },
                0,
                Refusal::EqualMarks(7),
            ),
            (
                |tun| tun.auto_redirect_output_mark = 0x2023,
                0,
                Refusal::EqualMarks(0x2023),
            ),
            (
                |tun| tun.auto_redirect_input_mark = 0x2024,
                0,
                Refusal::EqualMarks(0x2024),
            ),
            (
                |_| {},
                6666,
                Refusal::RoutingMark {
                    routing: 6666,
                    output: 0x2024,
                },
            ),
        ];
        for (edit, routing_mark, refusal) in cases {
            let resolved = on_linux(&marking(edit), routing_mark);
            assert_eq!(resolved, Err(refusal.clone()));
            assert_eq!(admitted(resolved), Err(refusal));
        }
    }

    #[test]
    fn a_missing_auto_route_fails_the_start_and_leaves_the_config_accepted() {
        let resolved = on_linux(&marking(|tun| tun.auto_route = false), 0);
        assert_eq!(resolved, Err(Refusal::NoAutoRoute));
        assert_eq!(admitted(resolved), Ok(()));
    }

    #[test]
    fn nothing_is_refused_where_the_tun_does_not_redirect() {
        let equal: Edit = |tun| {
            tun.auto_redirect_input_mark = 7;
            tun.auto_redirect_output_mark = 7;
        };
        let config = marking(equal);
        assert_eq!(
            resolve(&config, 6666, true, || Backend::Unavailable),
            Ok(None)
        );
        assert_eq!(
            resolve(&config, 6666, false, || Backend::Nftables),
            Ok(None)
        );
        for off in [
            TunConfig {
                enable: false,
                ..config.clone()
            },
            TunConfig {
                auto_redirect: false,
                ..config.clone()
            },
        ] {
            let resolved = resolve(&off, 6666, true, || panic!("nothing asks the kernel"));
            assert_eq!(resolved, Ok(None));
        }
    }

    #[test]
    fn without_route_sets_redirect_or_desktop_linux_nothing_is_read() {
        let off = TunConfig {
            auto_redirect: false,
            ..tun()
        };
        let unrouted = TunConfig {
            auto_route: false,
            ..tun()
        };
        let disabled = TunConfig {
            enable: false,
            ..tun()
        };
        for config in [off, unrouted, disabled] {
            let sets = RouteSets::checked(&config, true, |_| false);
            assert_eq!(sets.unwrap(), RouteSets::default());
        }
        let elsewhere = RouteSets::checked(&tun(), false, |_| false);
        assert_eq!(elsewhere.unwrap(), RouteSets::default());
    }

    #[test]
    fn a_name_that_is_no_rule_provider_is_refused() {
        let names = |names: &[&str]| names.iter().map(|n| (*n).to_owned()).collect::<Vec<_>>();
        for (include, exclude, key) in [
            (&["cn", "gone"][..], &[][..], "route-address-set"),
            (&[], &["gone"], "route-exclude-address-set"),
            (&["cn"], &["cn", "gone"], "route-exclude-address-set"),
        ] {
            let config = TunConfig {
                route_address_set: names(include),
                route_exclude_address_set: names(exclude),
                ..tun()
            };
            assert_eq!(
                RouteSets::checked(&config, true, |name| name == "cn").unwrap_err(),
                UnknownProvider {
                    key,
                    name: "gone".into()
                }
            );
        }
    }

    fn named(include: &[&str], exclude: &[&str]) -> RouteSets {
        let owned = |names: &[&str]| names.iter().map(|name| (*name).to_owned()).collect();
        RouteSets {
            include: owned(include),
            exclude: owned(exclude),
        }
    }

    fn lookup(name: &str) -> Option<Option<IpCidrSet>> {
        match name {
            "cn" => Some(Some(IpCidrSet::from_ranges(vec![(10, 20)], vec![]))),
            "cn6" => Some(Some(IpCidrSet::from_ranges(vec![], vec![(30, 40)]))),
            "domains" => Some(None),
            "loading" => Some(Some(IpCidrSet::default())),
            _ => None,
        }
    }

    #[test]
    fn a_provider_that_left_the_registry_publishes_nothing() {
        assert_eq!(named(&["gone"], &[]).read(&lookup), None);
        assert_eq!(named(&["cn", "gone"], &[]).read(&lookup), None);
        assert_eq!(named(&["cn"], &["gone"]).read(&lookup), None);
    }

    #[test]
    fn an_include_set_without_ranges_takes_everything() {
        for names in [&["loading"][..], &["domains"], &["loading", "domains"]] {
            let sets = named(names, &[]).read(&lookup).unwrap();
            assert_eq!(sets.include, Some(everything()), "{names:?}");
        }
    }

    #[test]
    fn an_include_set_takes_the_whole_of_a_family_it_has_no_ranges_for() {
        let cases = [
            (&["cn", "loading"][..], vec![(10, 20)], vec![(0, u128::MAX)]),
            (&["cn6", "domains"], vec![(0, u32::MAX)], vec![(30, 40)]),
            (&["cn", "cn6"], vec![(10, 20)], vec![(30, 40)]),
        ];
        for (names, v4, v6) in cases {
            let sets = named(names, &[]).read(&lookup).unwrap();
            assert_eq!(
                sets.include,
                Some(IpCidrSet::from_ranges(v4, v6)),
                "{names:?}"
            );
        }
    }

    #[test]
    fn an_exclude_set_without_ranges_excludes_nothing() {
        let sets = named(&[], &["loading"]).read(&lookup).unwrap();
        assert_eq!(sets.exclude, Some(IpCidrSet::default()));
        assert_eq!(sets.include, None);
        let one_family = named(&[], &["cn"]).read(&lookup).unwrap();
        assert_eq!(
            one_family.exclude,
            Some(IpCidrSet::from_ranges(vec![(10, 20)], vec![]))
        );
    }
}
