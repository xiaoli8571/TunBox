//! Targets on which the host's VPN service creates the interface and hands the core its
//! descriptor. The service also names and configures it, so the core knows neither its name
//! nor its index.

use std::io;

use super::TunDevice;
use crate::options::TunOptions;

pub(super) fn identity(_device: &tun_rs::AsyncDevice) -> (String, Option<u32>) {
    (String::new(), None)
}

impl TunDevice {
    pub fn create(_options: &TunOptions) -> io::Result<Self> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "the host's VPN service creates the interface; adopt its descriptor",
        ))
    }
}
