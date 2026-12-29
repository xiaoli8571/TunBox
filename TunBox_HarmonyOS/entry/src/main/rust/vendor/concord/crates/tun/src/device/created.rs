//! Targets on which the core creates the interface and configures it.

use std::io;

use super::TunDevice;
#[cfg(windows)]
use super::windows::{set_windows_dns, wintun_path};
use crate::options::TunOptions;

pub(super) fn identity(device: &tun_rs::AsyncDevice) -> (String, Option<u32>) {
    (device.name().unwrap_or_default(), device.if_index().ok())
}

impl TunOptions {
    /// A macOS utun is named by its kernel unit, so any other name is left for the kernel to pick,
    /// as mihomo picks one itself.
    pub(crate) fn device_name(&self, os: crate::route::Os) -> Option<&str> {
        let name = self.device.as_deref().filter(|name| !name.is_empty())?;
        let named_by_unit = name
            .strip_prefix("utun")
            .is_some_and(|unit| !unit.is_empty() && unit.bytes().all(|byte| byte.is_ascii_digit()));
        (os != crate::route::Os::MacOs || named_by_unit).then_some(name)
    }
}

impl TunDevice {
    /// Creates the interface with every address of `options`, except further IPv4 addresses on
    /// Linux, which take netlink and are added by `TunRunner::start`. The builder takes the
    /// first of each family and the rest are added once it exists, as sing-tun `611d83b7` sets
    /// each prefix (`tun_linux.go:181-194`, `tun_darwin.go:269`, `:305`, `tun_windows.go:91`,
    /// `:112`). On Linux an address already there is skipped (`tun_linux.go:185`, `:194`). A
    /// failure drops the device, and the interface with the addresses already added
    /// goes with it.
    pub fn create(options: &TunOptions) -> io::Result<Self> {
        #[cfg(linux_host)]
        match Self::build(options, true) {
            Ok(device) => return Ok(device),
            Err(err) => {
                tracing::warn!("tun offload unavailable, reading packets one by one: {err}")
            }
        }
        Self::build(options, false)
    }

    #[cfg_attr(
        not(linux_host),
        allow(unused_variables, reason = "offload is Linux-only")
    )]
    fn build(options: &TunOptions, offload: bool) -> io::Result<Self> {
        let mtu = options.effective_mtu() as u16;
        #[cfg(not(windows))]
        let mut builder = tun_rs::DeviceBuilder::new().mtu(mtu);
        // Windows keeps an MTU per family and a system with IPv6 disabled gives the adapter no
        // IPv6 interface, so that one is set only with an IPv6 address, as sing-tun `611d83b7`
        // does (`tun_windows.go:155-164`).
        #[cfg(windows)]
        let mut builder = tun_rs::DeviceBuilder::new().mtu_v4(mtu);
        #[cfg(linux_host)]
        let queues = concord_common::task::runtime_workers().unwrap_or_else(|| {
            std::thread::available_parallelism().map_or(1, std::num::NonZero::get)
        });
        #[cfg(linux_host)]
        {
            builder = builder.offload(offload).multi_queue(queues > 1);
        }
        match options.device_name(crate::route::Os::current()) {
            Some(name) => builder = builder.name(name),
            None => {
                if let Some(name) = options.device.as_deref().filter(|name| !name.is_empty()) {
                    tracing::info!(
                        "tun device name {name} is not a utun unit; the system names it"
                    );
                }
            }
        }
        #[cfg(windows)]
        {
            builder = builder
                .device_guid_of(super::guid::of_name)
                .wintun_file(wintun_path(options)?);
            if options.auto_route {
                builder = builder.metric(0);
            }
        }
        if let Some(first) = options.inet4_address.first()
            && let std::net::IpAddr::V4(addr) = first.addr()
        {
            builder = builder.ipv4(addr, first.len(), None);
        }
        if let Some(first) = options.inet6_address.first()
            && let std::net::IpAddr::V6(addr) = first.addr()
        {
            builder = builder.ipv6(addr, first.len());
            #[cfg(windows)]
            {
                builder = builder.mtu_v6(mtu);
            }
        }
        let device = builder.build_async()?;
        for prefix in options.inet6_address.iter().skip(1) {
            if let std::net::IpAddr::V6(addr) = prefix.addr() {
                match device.add_address_v6(addr, prefix.len()) {
                    #[cfg(linux_host)]
                    Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {}
                    other => other?,
                }
            }
        }
        #[cfg(windows)]
        super::windows::add_ipv4_addresses(device.if_index()?, &options.inet4_address)?;
        #[cfg(not(any(linux_host, windows)))]
        for prefix in options.inet4_address.iter().skip(1) {
            if let std::net::IpAddr::V4(addr) = prefix.addr() {
                device.add_address_v4(addr, prefix.len())?;
            }
        }
        #[cfg(windows)]
        set_windows_dns(&device, options)?;
        #[cfg_attr(not(linux_host), allow(unused_mut, reason = "offload is Linux-only"))]
        let mut tun = Self::wrap(device);
        #[cfg(linux_host)]
        if offload {
            use std::os::fd::AsRawFd;

            crate::vnet::restrict_to_tcp(tun.inner.as_raw_fd())?;
            tun.offload.vnet = true;
            if tun.inner.tcp_gso() {
                tun.offload.segment_limit = crate::vnet::SEGMENT_LIMIT;
            }
        }
        #[cfg(linux_host)]
        {
            tun.offload.queues = queues;
        }
        Ok(tun)
    }
}

#[cfg(test)]
mod tests {
    use crate::options::TunOptions;

    #[test]
    fn macos_leaves_a_name_that_is_not_a_utun_unit_to_the_kernel() {
        use crate::route::Os;

        let named = |device: &str| TunOptions {
            device: Some(device.to_owned()),
            ..TunOptions::default()
        };
        for name in ["FlClash", "utun", "utunX", "Meta", "utun-1"] {
            assert_eq!(named(name).device_name(Os::MacOs), None, "{name}");
            assert_eq!(named(name).device_name(Os::Linux), Some(name), "{name}");
        }
        assert_eq!(named("utun7").device_name(Os::MacOs), Some("utun7"));
        assert_eq!(named("").device_name(Os::Windows), None);
        assert_eq!(TunOptions::default().device_name(Os::MacOs), None);
    }
}
