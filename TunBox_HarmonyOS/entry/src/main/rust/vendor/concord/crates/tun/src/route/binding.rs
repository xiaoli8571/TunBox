use std::io;

use super::{Family, IfaceInfo};
use crate::options::Prefix;

/// What the Windows interfaces beside the TUN's must not have for the core's bound sockets to
/// stay off it: tcpip.sys ignores `IP_UNICAST_IF` and `IPV6_UNICAST_IF` for unicast
/// destinations on an interface with forwarding or weak host send enabled for that family. As
/// sing-tun `611d83b7` `tun_bind_windows.go:35-89`, weak host send is turned off while the TUN
/// runs, and forwarding, which a hotspot depends on, is only warned about. The TUN's own
/// default route is kept in use besides.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InterfaceBinding {
    pub tun_index: u32,
    pub tun_name: String,
    /// The families the TUN has routes of.
    pub families: Vec<Family>,
}

impl InterfaceBinding {
    pub(super) fn new(tun: &IfaceInfo, routes: &[Prefix]) -> Self {
        let families = [Family::V4, Family::V6]
            .into_iter()
            .filter(|family| {
                routes
                    .iter()
                    .any(|route| route.is_ipv4() == (*family == Family::V4))
            })
            .collect();
        InterfaceBinding {
            tun_index: tun.index,
            tun_name: tun.name.clone(),
            families,
        }
    }
}

/// One family's settings of one interface.
#[derive(Clone, Copy, Debug)]
pub(super) struct IpInterface {
    pub luid: u64,
    pub index: u32,
    pub forwarding: bool,
    pub weak_host_send: bool,
    pub default_route: DefaultRoute,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct DefaultRoute {
    pub disabled: bool,
    pub automatic_metric: bool,
    pub metric: u32,
}

impl DefaultRoute {
    /// The metric is the one `device::build` creates the TUN with.
    pub(super) const OF_TUN: Self = DefaultRoute {
        disabled: false,
        automatic_metric: false,
        metric: 0,
    };
}

pub(super) trait IpInterfaces {
    fn list(&mut self, family: Family) -> io::Result<Vec<IpInterface>>;

    /// The index of the interface the default route leaves by, `excluded` aside.
    fn default_index(&mut self, excluded: &str) -> Option<u32>;

    fn name(&mut self, interface: IpInterface) -> String;

    fn exists(&mut self, luid: u64, family: Family) -> bool;

    /// Leaves every other setting of the interface as it is.
    fn set_weak_host_send(&mut self, luid: u64, family: Family, enabled: bool) -> io::Result<()>;

    /// Sets [`DefaultRoute::OF_TUN`] and leaves every other setting of the interface as it is.
    fn restore_default_route(&mut self, luid: u64, family: Family) -> io::Result<()>;
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum Notice {
    Disabled(Family, String),
    Forwarding(Family, String),
    /// With what the TUN was found to have.
    Restored(Family, DefaultRoute),
    Failed(String),
}

impl Notice {
    pub(super) fn log(&self) {
        match self {
            Notice::Disabled(family, name) => tracing::info!(
                "disabled {} weak host send on {name} while the TUN is running, as it makes \
                 Windows ignore interface binding",
                label(*family)
            ),
            Notice::Forwarding(family, name) => tracing::warn!(
                "{} forwarding is enabled on {name}, which makes Windows ignore interface \
                 binding and route outbound connections back into the TUN; if it is enabled by \
                 Mobile Hotspot or Internet Connection Sharing, share the TUN interface instead",
                label(*family)
            ),
            Notice::Restored(family, found) => tracing::info!(
                "restored {} default route options of the TUN (disable default routes: {}, \
                 automatic metric: {}, metric: {})",
                label(*family),
                found.disabled,
                found.automatic_metric,
                found.metric
            ),
            Notice::Failed(what) => tracing::error!("{what}"),
        }
    }
}

fn label(family: Family) -> &'static str {
    match family {
        Family::V4 => "IPv4",
        Family::V6 => "IPv6",
    }
}

struct Disabled {
    luid: u64,
    family: Family,
    name: String,
}

/// Dropping it turns weak host send back on wherever it turned it off.
pub(super) struct Enforcer<T: IpInterfaces> {
    binding: InterfaceBinding,
    interfaces: T,
    warned: Vec<(u64, Family)>,
    disabled: Vec<Disabled>,
}

impl<T: IpInterfaces> Enforcer<T> {
    pub(super) fn new(binding: InterfaceBinding, interfaces: T) -> Self {
        Enforcer {
            binding,
            interfaces,
            warned: Vec::new(),
            disabled: Vec::new(),
        }
    }

    pub(super) fn enforce(&mut self) -> Vec<Notice> {
        let mut notices = Vec::new();
        let default = self.interfaces.default_index(&self.binding.tun_name);
        for &family in &self.binding.families {
            let listed = match self.interfaces.list(family) {
                Ok(listed) => listed,
                Err(err) => {
                    notices.push(Notice::Failed(format!(
                        "list {} interfaces: {err}",
                        label(family)
                    )));
                    continue;
                }
            };
            for interface in listed {
                if interface.index == self.binding.tun_index {
                    notices.extend(keep_default_route(&mut self.interfaces, family, interface));
                    continue;
                }
                let key = (interface.luid, family);
                if interface.forwarding
                    && Some(interface.index) == default
                    && !self.warned.contains(&key)
                {
                    self.warned.push(key);
                    let name = self.interfaces.name(interface);
                    notices.push(Notice::Forwarding(family, name));
                }
                if !interface.weak_host_send {
                    continue;
                }
                let name = self.interfaces.name(interface);
                if let Err(err) = self
                    .interfaces
                    .set_weak_host_send(interface.luid, family, false)
                {
                    notices.push(Notice::Failed(format!(
                        "disable {} weak host send on {name}: {err}",
                        label(family)
                    )));
                    continue;
                }
                let known = self
                    .disabled
                    .iter()
                    .any(|held| (held.luid, held.family) == key);
                if !known {
                    notices.push(Notice::Disabled(family, name.clone()));
                    self.disabled.push(Disabled {
                        luid: interface.luid,
                        family,
                        name,
                    });
                }
            }
        }
        notices
    }

    fn restore(&mut self) -> Vec<Notice> {
        let mut notices = Vec::new();
        for Disabled { luid, family, name } in std::mem::take(&mut self.disabled) {
            if !self.interfaces.exists(luid, family) {
                continue;
            }
            if let Err(err) = self.interfaces.set_weak_host_send(luid, family, true) {
                notices.push(Notice::Failed(format!(
                    "restore {} weak host send on {name}: {err}",
                    label(family)
                )));
            }
        }
        notices
    }
}

/// A RAS connection that uses the default gateway of the remote network disables the default
/// routes of every other interface, those made later too, and redialing it makes their
/// metrics automatic again (sing-tun `95b95fdbf4fc` `tun_interface_windows.go:46-70`).
fn keep_default_route(
    interfaces: &mut impl IpInterfaces,
    family: Family,
    tun: IpInterface,
) -> Option<Notice> {
    if tun.default_route == DefaultRoute::OF_TUN {
        return None;
    }
    Some(match interfaces.restore_default_route(tun.luid, family) {
        Ok(()) => Notice::Restored(family, tun.default_route),
        Err(err) => Notice::Failed(format!(
            "restore {} default route options of the TUN: {err}",
            label(family)
        )),
    })
}

impl<T: IpInterfaces> Drop for Enforcer<T> {
    fn drop(&mut self) {
        self.restore().iter().for_each(Notice::log);
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use concord_common::sync::lock;

    use super::*;

    const TUN: u32 = 14;
    const ETHERNET: u32 = 5;
    const WIFI: u32 = 7;

    #[derive(Default)]
    struct Host {
        interfaces: Vec<(Family, IpInterface)>,
        default: Option<u32>,
        refuses: Option<u32>,
        writes: Vec<(u32, Family, bool)>,
        restored: Vec<(u32, Family)>,
    }

    impl Host {
        fn with(&mut self, index: u32, family: Family) -> &mut IpInterface {
            let found = self
                .interfaces
                .iter()
                .position(|(held, it)| *held == family && it.index == index);
            let at = found.unwrap_or_else(|| {
                let interface = IpInterface {
                    luid: u64::from(index) << 32,
                    index,
                    forwarding: false,
                    weak_host_send: false,
                    default_route: if index == TUN {
                        DefaultRoute::OF_TUN
                    } else {
                        DefaultRoute {
                            disabled: false,
                            automatic_metric: true,
                            metric: 25,
                        }
                    },
                };
                self.interfaces.push((family, interface));
                self.interfaces.len() - 1
            });
            &mut self.interfaces.get_mut(at).unwrap().1
        }
    }

    #[derive(Clone, Default)]
    struct Fake(Arc<Mutex<Host>>);

    impl IpInterfaces for Fake {
        fn list(&mut self, family: Family) -> io::Result<Vec<IpInterface>> {
            Ok(lock(&self.0)
                .interfaces
                .iter()
                .filter(|(held, _)| *held == family)
                .map(|(_, interface)| *interface)
                .collect())
        }

        fn default_index(&mut self, excluded: &str) -> Option<u32> {
            assert_eq!(excluded, "tun0");
            lock(&self.0).default
        }

        fn name(&mut self, interface: IpInterface) -> String {
            format!("if{}", interface.index)
        }

        fn exists(&mut self, luid: u64, family: Family) -> bool {
            lock(&self.0)
                .interfaces
                .iter()
                .any(|(held, it)| *held == family && it.luid == luid)
        }

        fn set_weak_host_send(
            &mut self,
            luid: u64,
            family: Family,
            enabled: bool,
        ) -> io::Result<()> {
            let mut host = lock(&self.0);
            let index = (luid >> 32) as u32;
            if host.refuses == Some(index) {
                return Err(io::Error::from(io::ErrorKind::PermissionDenied));
            }
            host.writes.push((index, family, enabled));
            host.with(index, family).weak_host_send = enabled;
            Ok(())
        }

        fn restore_default_route(&mut self, luid: u64, family: Family) -> io::Result<()> {
            let mut host = lock(&self.0);
            let index = (luid >> 32) as u32;
            if host.refuses == Some(index) {
                return Err(io::Error::from(io::ErrorKind::PermissionDenied));
            }
            host.restored.push((index, family));
            host.with(index, family).default_route = DefaultRoute::OF_TUN;
            Ok(())
        }
    }

    fn enforcer(host: &Fake, routes: &[&str]) -> Enforcer<Fake> {
        let tun = IfaceInfo {
            name: "tun0".into(),
            index: TUN,
        };
        let routes: Vec<_> = routes
            .iter()
            .map(|route| Prefix::parse(route).unwrap())
            .collect();
        Enforcer::new(InterfaceBinding::new(&tun, &routes), host.clone())
    }

    fn writes(host: &Fake) -> Vec<(u32, Family, bool)> {
        std::mem::take(&mut lock(&host.0).writes)
    }

    #[test]
    fn weak_host_send_goes_off_beside_the_tun_in_the_routed_families() {
        let host = Fake::default();
        for (index, family) in [
            (TUN, Family::V4),
            (ETHERNET, Family::V4),
            (ETHERNET, Family::V6),
        ] {
            lock(&host.0).with(index, family).weak_host_send = true;
        }
        lock(&host.0).with(WIFI, Family::V4);
        let mut enforcer = enforcer(&host, &["0.0.0.0/0"]);

        assert_eq!(
            enforcer.enforce(),
            [Notice::Disabled(Family::V4, "if5".into())]
        );
        assert_eq!(writes(&host), [(ETHERNET, Family::V4, false)]);
        assert_eq!(enforcer.enforce(), []);
        assert_eq!(writes(&host), []);

        lock(&host.0).with(ETHERNET, Family::V4).weak_host_send = true;
        assert_eq!(enforcer.enforce(), [], "said once");
        assert_eq!(writes(&host), [(ETHERNET, Family::V4, false)]);
    }

    #[test]
    fn both_families_are_covered_when_both_are_routed() {
        let host = Fake::default();
        lock(&host.0).with(ETHERNET, Family::V4).weak_host_send = true;
        lock(&host.0).with(WIFI, Family::V6).weak_host_send = true;
        enforcer(&host, &["0.0.0.0/0", "::/0"]).enforce();
        assert_eq!(
            writes(&host).get(..2),
            Some(&[(ETHERNET, Family::V4, false), (WIFI, Family::V6, false)][..])
        );
    }

    #[test]
    fn forwarding_on_the_default_interface_is_warned_about_once_and_left_on() {
        let host = Fake::default();
        for index in [TUN, ETHERNET, WIFI] {
            lock(&host.0).with(index, Family::V4).forwarding = true;
        }
        lock(&host.0).default = Some(ETHERNET);
        let mut enforcer = enforcer(&host, &["0.0.0.0/0"]);

        assert_eq!(
            enforcer.enforce(),
            [Notice::Forwarding(Family::V4, "if5".into())]
        );
        assert_eq!(enforcer.enforce(), []);

        lock(&host.0).default = Some(WIFI);
        assert_eq!(
            enforcer.enforce(),
            [Notice::Forwarding(Family::V4, "if7".into())]
        );
        lock(&host.0).default = Some(ETHERNET);
        assert_eq!(enforcer.enforce(), []);
        assert_eq!(writes(&host), []);
    }

    #[test]
    fn dropping_it_restores_what_it_turned_off_and_is_still_there() {
        let host = Fake::default();
        for index in [ETHERNET, WIFI] {
            lock(&host.0).with(index, Family::V4).weak_host_send = true;
        }
        let mut enforcer = enforcer(&host, &["0.0.0.0/0"]);
        enforcer.enforce();
        writes(&host);
        lock(&host.0)
            .interfaces
            .retain(|(_, interface)| interface.index != WIFI);

        drop(enforcer);
        assert_eq!(writes(&host), [(ETHERNET, Family::V4, true)]);
    }

    #[test]
    fn an_interface_that_refuses_is_reported_and_not_restored() {
        let host = Fake::default();
        lock(&host.0).with(ETHERNET, Family::V4).weak_host_send = true;
        lock(&host.0).refuses = Some(ETHERNET);
        let mut enforcer = enforcer(&host, &["0.0.0.0/0"]);

        assert!(matches!(
            enforcer.enforce().as_slice(),
            [Notice::Failed(what)] if what.starts_with("disable IPv4 weak host send on if5")
        ));
        lock(&host.0).refuses = None;
        drop(enforcer);
        assert_eq!(writes(&host), []);
    }

    #[test]
    fn the_tun_gets_its_default_route_back_whatever_was_changed() {
        let host = Fake::default();
        lock(&host.0).with(TUN, Family::V4);
        lock(&host.0).with(TUN, Family::V6).default_route.disabled = true;
        lock(&host.0)
            .with(ETHERNET, Family::V4)
            .default_route
            .disabled = true;
        let mut enforcer = enforcer(&host, &["0.0.0.0/0"]);
        assert_eq!(enforcer.enforce(), []);

        let kept = DefaultRoute::OF_TUN;
        for found in [
            DefaultRoute {
                disabled: true,
                ..kept
            },
            DefaultRoute {
                automatic_metric: true,
                ..kept
            },
            DefaultRoute { metric: 25, ..kept },
        ] {
            lock(&host.0).with(TUN, Family::V4).default_route = found;
            assert_eq!(enforcer.enforce(), [Notice::Restored(Family::V4, found)]);
            assert_eq!(enforcer.enforce(), []);
        }
        assert_eq!(lock(&host.0).restored, [(TUN, Family::V4); 3]);
        assert_eq!(writes(&host), []);
    }

    #[test]
    fn a_tun_that_refuses_its_default_route_is_reported_and_tried_again() {
        let host = Fake::default();
        lock(&host.0).with(TUN, Family::V4).default_route.disabled = true;
        lock(&host.0).refuses = Some(TUN);
        let mut enforcer = enforcer(&host, &["0.0.0.0/0"]);

        assert!(matches!(
            enforcer.enforce().as_slice(),
            [Notice::Failed(what)]
                if what.starts_with("restore IPv4 default route options of the TUN")
        ));
        lock(&host.0).refuses = None;
        assert!(matches!(
            enforcer.enforce().as_slice(),
            [Notice::Restored(Family::V4, _)]
        ));
    }
}
