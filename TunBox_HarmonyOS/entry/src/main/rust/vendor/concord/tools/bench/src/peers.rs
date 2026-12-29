//! Cases served by a peer implementation's own binaries, which join an overlay network.

use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::process::Stdio;

use serde_json::json;
use tokio::process::Child;

use crate::cases::{Case, Spec};
use crate::isolate::{self, Placement};

#[derive(Clone, Debug, Default, clap::Args)]
pub struct Tools {
    #[arg(
        long,
        env = "CONCORD_TAILSCALE",
        help = "Directory with headscale, tailscale and tailscaled, serving the tailscale case."
    )]
    pub tailscale: Option<PathBuf>,
    // A flag as well as a variable: sudo resets the environment, and the case needs root.
    #[arg(
        long,
        env = "CONCORD_EASYTIER",
        help = "An official easytier-core, serving the easytier case."
    )]
    pub easytier: Option<PathBuf>,
}

const EASYTIER: &str = "easytier";

pub fn case(spec: Spec, host: &str, port: u16) -> Option<Case> {
    if spec.name != EASYTIER {
        return crate::tailscale::case(spec, host, port);
    }
    Some(Case {
        proxy: Some(json!({
            "name": spec.name, "type": "easytier", "network-name": "bench",
            "network-secret": "bench-secret", "peers": [format!("tcp://{host}:{port}")], "udp": true,
        })),
        ..Case::bare(spec)
    })
}

pub async fn start(
    cases: &mut [Case],
    ip: IpAddr,
    tools: &Tools,
    dir: &Path,
    placement: &Placement,
) -> std::io::Result<Vec<(String, Child)>> {
    let mut children =
        crate::tailscale::start(cases, ip, tools.tailscale.as_deref(), dir, placement).await?;
    for case in cases.iter().filter(|case| case.name() == EASYTIER) {
        let fail = |why: String| std::io::Error::other(why);
        if ip.is_loopback() {
            return Err(fail(
                "easytier needs --link: the peer routes the far origin".into(),
            ));
        }
        let binary = tools.easytier.as_deref().ok_or_else(|| {
            fail("easytier needs --easytier (or CONCORD_EASYTIER) pointing to easytier-core".into())
        })?;
        let listener = case
            .proxy
            .as_ref()
            .and_then(|proxy| proxy["peers"][0].as_str())
            .ok_or_else(|| fail("easytier case without a peer address".into()))?;
        let log = std::fs::File::create(dir.join(format!("logs/{EASYTIER}-server.log")))?;
        let mut command = isolate::command(binary, placement);
        command
            .args(server_args(listener, ip))
            .stdin(Stdio::null())
            .stdout(log.try_clone()?)
            .stderr(log);
        let child = isolate::spawn(&mut command, placement)
            .map_err(|error| fail(format!("spawn easytier-core: {error}")))?;
        children.push((case.name().to_string(), child));
    }
    Ok(children)
}

/// The origin's address is the server's proxy network, so every client reaches the origin through
/// the overlay and the server's kernel TUN.
fn server_args(listener: &str, origin: IpAddr) -> Vec<String> {
    let origin = format!("{origin}/32");
    // easytier-core binds a listener with a specific address to the device holding it, and the far
    // namespace holds the origin's address on `lo`, where packets from the veth are not accepted.
    let port = listener.rsplit_once(':').map_or(listener, |(_, port)| port);
    let listen = format!("tcp://0.0.0.0:{port}");
    [
        "--network-name",
        "bench",
        "--network-secret",
        "bench-secret",
        "--hostname",
        "bench-server",
        "--ipv4",
        "10.144.0.1",
        "--listeners",
        &listen,
        "--proxy-networks",
        &origin,
    ]
    .map(String::from)
    .to_vec()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_server_listens_on_every_device_at_the_port_the_case_dials() {
        let spec = *crate::cases::ALL
            .iter()
            .find(|spec| spec.name == EASYTIER)
            .unwrap();
        let built = case(spec, "10.77.0.2", 23456).unwrap();
        let dialed = built.proxy.unwrap()["peers"][0]
            .as_str()
            .unwrap()
            .to_string();
        let args = server_args(&dialed, "10.77.0.2".parse().unwrap());
        let after = |flag: &str| &args[args.iter().position(|arg| arg == flag).unwrap() + 1];
        assert_eq!(after("--listeners"), "tcp://0.0.0.0:23456");
        assert_eq!(after("--proxy-networks"), "10.77.0.2/32");
    }
}
