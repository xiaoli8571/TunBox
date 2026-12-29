use super::ranges::auto_route_ranges;
use super::{IfaceInfo, InterfaceBinding, Os, Plan, RouteSpec, RouteUndo, Step, StrictRoute};
use crate::options::{Prefix, TunOptions};

/// Routes for macOS and Windows: one entry per range pointing at the interface. macOS routes by
/// interface alone, Windows through the address after the interface's own.
pub fn plan_desktop(os: Os, options: &TunOptions, iface: &IfaceInfo) -> Plan {
    let mut plan = Plan::default();
    let darwin = os == Os::MacOs;
    if !options.auto_route && (!darwin || options.route_address.is_empty()) {
        return plan;
    }
    // sing-tun deletes its macOS routes only once all of them went in (`tun_darwin.go:558`,
    // `:565-567`) and leaves its Windows ones to the adapter (`tun_windows.go:676-701`).
    plan.route_undo = if darwin {
        RouteUndo::Installed
    } else {
        RouteUndo::WithDevice
    };
    let next = |addresses: &[Prefix]| {
        addresses
            .first()
            .and_then(|first| first.next_host().or(Some(first.addr())))
    };
    let ranges = auto_route_ranges(options, os);
    // Ahead of the routes, which would take in what an interface that ignores binding sends
    // (sing-tun `611d83b7` `tun_windows.go:204-205`).
    if !darwin {
        plan.steps
            .push(Step::InterfaceBinding(InterfaceBinding::new(
                iface, &ranges,
            )));
    }
    for dest in ranges {
        let gateway = if darwin {
            None
        } else if dest.is_ipv4() {
            next(&options.inet4_address)
        } else {
            next(&options.inet6_address)
        };
        plan.steps.push(Step::Route(RouteSpec {
            dest,
            gateway,
            if_index: iface.index,
            table: None,
        }));
    }
    if darwin && options.auto_route {
        let servers: Vec<_> = [&options.inet4_address, &options.inet6_address]
            .into_iter()
            .filter_map(|addresses| addresses.first().and_then(Prefix::next_host))
            .collect();
        if !servers.is_empty() {
            plan.steps.push(Step::Dns {
                ifname: iface.name.clone(),
                if_index: iface.index,
                servers,
            });
        }
    }
    if options.strict_route {
        if darwin {
            plan.warnings
                .push("strict-route has no effect on this platform".into());
        } else {
            plan.steps.push(Step::StrictRoute(StrictRoute {
                if_index: iface.index,
                inet4: !options.inet4_address.is_empty(),
                inet6: !options.inet6_address.is_empty(),
                block_dns: true,
            }));
        }
    }
    if !options.include_interface.is_empty()
        || !options.exclude_interface.is_empty()
        || !options.include_uid.is_empty()
        || !options.exclude_uid.is_empty()
        || !options.exclude_src_port.is_empty()
        || !options.exclude_dst_port.is_empty()
    {
        plan.warnings
            .push("interface, uid and port route filters are only applied on Linux".into());
    }
    plan
}

#[cfg(any(target_os = "macos", target_os = "windows"))]
pub use manager::ManagerBackend;

#[cfg(not(any(target_os = "macos", target_os = "windows")))]
pub use stub::ManagerBackend;

#[cfg(not(any(target_os = "macos", target_os = "windows")))]
mod stub {
    use std::io;

    use async_trait::async_trait;

    use super::super::{Op, RouteBackend, Step};

    /// Placeholder so the module tree is the same everywhere; only macOS and Windows use it.
    #[derive(Default)]
    pub struct ManagerBackend;

    #[async_trait]
    impl RouteBackend for ManagerBackend {
        async fn apply(&mut self, _op: Op, _step: &Step) -> io::Result<()> {
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "route manager backend is not built for this platform",
            ))
        }
    }
}

#[cfg(any(target_os = "macos", target_os = "windows"))]
mod manager {
    use std::io;

    use async_trait::async_trait;
    use route_manager::{Route, RouteManager};

    use super::super::{Op, RouteBackend, RouteSpec, Step};

    #[derive(Default)]
    pub struct ManagerBackend {
        #[cfg(windows)]
        wfp: Option<super::super::wfp::Wfp>,
        #[cfg(windows)]
        binding: Option<super::super::ip_helper::Enforcement>,
        #[cfg(target_os = "macos")]
        dns: Option<super::super::system_dns::Registration>,
    }

    /// sing-tun replaces a route already there (`tun_darwin.go:543-551`).
    fn add(manager: &mut RouteManager, route: &Route) -> io::Result<()> {
        match manager.add(route) {
            #[cfg(target_os = "macos")]
            Err(err) if err.raw_os_error() == Some(libc::EEXIST) => {
                manager.delete(route)?;
                manager.add(route)
            }
            other => other,
        }
    }

    /// sing-tun's delete names the prefix and gateway (`tun_darwin.go:597-622`) and so reaches
    /// whatever holds the prefix unscoped; this one goes ahead only while that is still the
    /// interface the route was added on. `Ok(false)` when the route is already gone.
    #[cfg(target_os = "macos")]
    pub(super) fn still_ours(listed: &[Route], route: &Route) -> io::Result<bool> {
        let holder = listed.iter().find(|held| {
            !held.if_scope()
                && held.destination() == route.destination()
                && held.prefix() == route.prefix()
        });
        match holder.and_then(Route::if_index) {
            Some(index) if Some(index) == route.if_index() => Ok(true),
            Some(index) => Err(io::Error::other(format!(
                "interface {index} holds it now, so it is left in place"
            ))),
            None => Ok(false),
        }
    }

    pub(super) fn route_of(spec: &RouteSpec) -> Route {
        let mut route = Route::new(spec.dest.addr(), spec.dest.len()).with_if_index(spec.if_index);
        if let Some(gateway) = spec.gateway {
            route = route.with_gateway(gateway);
        }
        // Windows ranks a route by its metric plus its interface's, and gives one added
        // without a metric a high enough one to lose to a physical interface's default
        // route. sing-tun adds each with 0 (`tun_windows.go:205`, `:736`).
        #[cfg(windows)]
        {
            route = route.with_metric(0);
        }
        route
    }

    #[async_trait]
    impl RouteBackend for ManagerBackend {
        async fn apply(&mut self, op: Op, step: &Step) -> io::Result<()> {
            match step {
                Step::Route(spec) => {
                    let route = route_of(spec);
                    tokio::task::spawn_blocking(move || {
                        let mut manager = RouteManager::new()?;
                        match op {
                            Op::Add => add(&mut manager, &route),
                            #[cfg(target_os = "macos")]
                            Op::Delete => match still_ours(&manager.list()?, &route)? {
                                true => manager.delete(&route),
                                false => Ok(()),
                            },
                            #[cfg(windows)]
                            Op::Delete => manager.delete(&route),
                        }
                    })
                    .await
                    .map_err(io::Error::other)?
                }
                #[cfg(windows)]
                Step::StrictRoute(strict) => {
                    match op {
                        Op::Add => {
                            let strict = strict.clone();
                            let wfp = tokio::task::spawn_blocking(move || {
                                super::super::wfp::install(&strict)
                            })
                            .await
                            .map_err(io::Error::other)??;
                            self.wfp = Some(wfp);
                        }
                        Op::Delete => self.wfp = None,
                    }
                    Ok(())
                }
                #[cfg(windows)]
                Step::InterfaceBinding(binding) => {
                    match op {
                        Op::Add => {
                            let binding = binding.clone();
                            let enforcement = tokio::task::spawn_blocking(move || {
                                super::super::ip_helper::enforce(binding)
                            })
                            .await
                            .map_err(io::Error::other)??;
                            self.binding = Some(enforcement);
                        }
                        Op::Delete => {
                            let enforcement = self.binding.take();
                            tokio::task::spawn_blocking(move || drop(enforcement))
                                .await
                                .map_err(io::Error::other)?;
                        }
                    }
                    Ok(())
                }
                #[cfg(target_os = "macos")]
                Step::Dns {
                    ifname, servers, ..
                } => {
                    match op {
                        Op::Add => {
                            let (ifname, servers) = (ifname.clone(), servers.clone());
                            let registration = tokio::task::spawn_blocking(move || {
                                super::super::system_dns::register(&ifname, &servers)
                            })
                            .await
                            .map_err(io::Error::other)??;
                            self.dns = Some(registration);
                        }
                        Op::Delete => self.dns = None,
                    }
                    let _ =
                        concord_platform::run_quiet("/usr/bin/dscacheutil", &["-flushcache"]).await;
                    Ok(())
                }
                // No plan of this platform holds these.
                #[cfg(target_os = "macos")]
                Step::StrictRoute(_) | Step::InterfaceBinding(_) => Ok(()),
                #[cfg(windows)]
                Step::Dns { .. } => Ok(()),
                Step::Rule(_) | Step::RpFilter { .. } => Ok(()),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::Family;
    use super::*;

    fn options() -> TunOptions {
        TunOptions {
            auto_route: true,
            inet4_address: vec![Prefix::parse("198.18.0.1/30").unwrap()],
            ..TunOptions::default()
        }
    }

    fn iface() -> IfaceInfo {
        IfaceInfo {
            name: "utun9".into(),
            index: 14,
        }
    }

    fn dests(plan: &Plan) -> Vec<String> {
        plan.steps
            .iter()
            .filter_map(|step| match step {
                Step::Route(route) => Some(route.dest.to_string()),
                _ => None,
            })
            .collect()
    }

    #[test]
    fn macos_uses_eight_split_routes_without_a_gateway() {
        let plan = plan_desktop(Os::MacOs, &options(), &iface());
        assert_eq!(dests(&plan).len(), 8);
        assert_eq!(dests(&plan)[0], "1.0.0.0/8");
        assert_eq!(dests(&plan)[7], "128.0.0.0/1");
        assert!(plan.steps[..8].iter().all(|step| matches!(
            step,
            Step::Route(RouteSpec {
                gateway: None,
                if_index: 14,
                ..
            })
        )));
    }

    #[test]
    fn macos_points_the_system_resolver_at_the_next_addresses_last() {
        let mut o = options();
        o.inet6_address = vec![Prefix::parse("fdfe:dcba:9876::1/126").unwrap()];
        let plan = plan_desktop(Os::MacOs, &o, &iface());
        assert_eq!(
            plan.steps.last(),
            Some(&Step::Dns {
                ifname: "utun9".into(),
                if_index: 14,
                servers: vec![
                    "198.18.0.2".parse().unwrap(),
                    "fdfe:dcba:9876::2".parse().unwrap(),
                ],
            })
        );
        assert!(
            plan_desktop(Os::Windows, &o, &iface())
                .steps
                .iter()
                .all(|step| !matches!(step, Step::Dns { .. }))
        );
    }

    #[test]
    fn windows_uses_the_default_route_through_the_next_address() {
        let plan = plan_desktop(Os::Windows, &options(), &iface());
        assert_eq!(dests(&plan), ["0.0.0.0/0"]);
        assert!(matches!(
            &plan.steps[1],
            Step::Route(RouteSpec { gateway: Some(gateway), .. }) if gateway.to_string() == "198.18.0.2"
        ));
    }

    #[test]
    fn no_auto_route_plans_nothing_and_filters_warn() {
        let mut o = options();
        o.auto_route = false;
        assert!(plan_desktop(Os::MacOs, &o, &iface()).steps.is_empty());
        o.auto_route = true;
        o.exclude_uid = vec![crate::options::IdRange::single(1)];
        o.strict_route = true;
        assert_eq!(plan_desktop(Os::MacOs, &o, &iface()).warnings.len(), 2);
        assert_eq!(plan_desktop(Os::Windows, &o, &iface()).warnings.len(), 1);
    }

    #[test]
    fn windows_strict_route_adds_the_firewall_step_last() {
        let mut o = options();
        o.strict_route = true;
        let plan = plan_desktop(Os::Windows, &o, &iface());
        assert!(plan.warnings.is_empty());
        assert_eq!(
            plan.steps.last(),
            Some(&Step::StrictRoute(StrictRoute {
                if_index: 14,
                inet4: true,
                inet6: false,
                block_dns: true,
            }))
        );
        assert!(
            plan_desktop(Os::MacOs, &o, &iface())
                .steps
                .iter()
                .all(|step| !matches!(step, Step::StrictRoute(_)))
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_deletes_a_route_only_while_its_interface_holds_the_prefix() {
        use route_manager::Route;
        let at = |len, index, scoped| {
            Route::new("1.0.0.0".parse().unwrap(), len)
                .with_if_index(index)
                .with_if_scope(scoped)
        };
        let ours = at(8, 14, false);
        assert!(manager::still_ours(&[at(8, 4, true), at(8, 14, false)], &ours).unwrap());
        let taken = manager::still_ours(&[at(8, 14, true), at(8, 4, false)], &ours);
        assert!(taken.is_err(), "another interface took the prefix over");
        let gone = manager::still_ours(&[at(8, 14, true), at(9, 14, false)], &ours);
        assert!(!gone.unwrap(), "a route already gone is not a failure");
    }

    #[cfg(windows)]
    #[test]
    fn windows_adds_every_route_with_metric_zero() {
        let mut o = options();
        o.inet6_address = vec![Prefix::parse("fdfe:dcba:9876::1/126").unwrap()];
        o.route_exclude_address = vec![
            Prefix::parse("10.0.0.0/8").unwrap(),
            Prefix::parse("fc00::/7").unwrap(),
        ];
        let routes: Vec<_> = plan_desktop(Os::Windows, &o, &iface())
            .steps
            .iter()
            .filter_map(|step| match step {
                Step::Route(spec) => Some(manager::route_of(spec)),
                _ => None,
            })
            .collect();
        assert!(routes.iter().any(|route| route.destination().is_ipv4()));
        assert!(routes.iter().any(|route| route.destination().is_ipv6()));
        for route in &routes {
            assert_eq!(route.metric(), Some(0), "{route}");
        }
    }

    #[test]
    fn a_tunnel_address_with_no_next_host_is_its_own_gateway_on_windows() {
        let mut o = options();
        o.inet4_address = vec![Prefix::parse("198.18.0.1/32").unwrap()];
        let plan = plan_desktop(Os::Windows, &o, &iface());
        assert!(matches!(
            &plan.steps[1],
            Step::Route(RouteSpec { gateway: Some(gateway), .. }) if gateway.to_string() == "198.18.0.1"
        ));
    }

    #[test]
    fn windows_enforces_interface_binding_in_the_routed_families_before_any_route() {
        let binding = |options: &TunOptions| {
            let plan = plan_desktop(Os::Windows, options, &iface());
            match plan.steps.first() {
                Some(Step::InterfaceBinding(binding)) => binding.clone(),
                other => panic!("the first step is {other:?}"),
            }
        };
        let mut o = options();
        let v4 = binding(&o);
        assert_eq!((v4.tun_index, v4.tun_name.as_str()), (14, "utun9"));
        assert_eq!(v4.families, [Family::V4]);
        o.inet6_address = vec![Prefix::parse("fdfe:dcba:9876::1/126").unwrap()];
        assert_eq!(binding(&o).families, [Family::V4, Family::V6]);
        o.route_exclude_address = vec![Prefix::parse("0.0.0.0/0").unwrap()];
        assert_eq!(binding(&o).families, [Family::V6]);
        assert!(
            plan_desktop(Os::MacOs, &o, &iface())
                .steps
                .iter()
                .all(|step| !matches!(step, Step::InterfaceBinding(_)))
        );
    }

    #[test]
    fn windows_without_auto_route_plans_nothing_even_with_route_address() {
        let mut o = options();
        o.auto_route = false;
        o.strict_route = true;
        o.route_address = vec![Prefix::parse("8.8.0.0/16").unwrap()];
        assert_eq!(plan_desktop(Os::Windows, &o, &iface()), Plan::default());
        assert_eq!(
            dests(&plan_desktop(Os::MacOs, &o, &iface())),
            ["8.8.0.0/16", "198.18.0.0/30"]
        );
    }
}
