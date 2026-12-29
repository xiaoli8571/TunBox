use super::{R, non_reality_security, skip};
use crate::error::ConfigError;
use crate::lenient::Fields;
use crate::listener::{SimpleObfsMode, SnellServer};
use crate::protocol::snell_v6;

pub(super) fn snell_server(f: &mut Fields<'_>) -> R<SnellServer> {
    f.require("psk");
    let psk = f.string("psk")?;
    if psk.is_empty() {
        return Err(ConfigError::new("snell inbound requires psk").into());
    }
    let version = match f.loose("version", 0)? {
        0 => 4u8,
        v @ 1..=6 => v as u8,
        other => return skip(format!("snell inbound version {other} is not supported")),
    };
    let mode = f.string("mode")?;
    if version != 6 && !mode.is_empty() {
        return skip("snell inbound mode is only supported on version 6");
    }
    let udp = f.opt_bool("udp")?.unwrap_or(true);
    let simple_obfs = match f.sub("obfs-opts")? {
        Some(mut opts) => {
            let obfs_mode = opts.string("mode")?;
            let _host = opts.string("host")?;
            opts.finish()?;
            match obfs_mode.as_str() {
                "" => None,
                "http" => Some(SimpleObfsMode::Http),
                "tls" => Some(SimpleObfsMode::Tls),
                other => return skip(format!("snell inbound obfs mode error: {other}")),
            }
        }
        None => None,
    };
    if version == 6 {
        if let Some(obfs_mode) = simple_obfs {
            let label = match obfs_mode {
                SimpleObfsMode::Http => "http",
                SimpleObfsMode::Tls => "tls",
            };
            return skip(format!(
                "snell inbound version 6 does not support obfs mode {label}"
            ));
        }
        if let Err(reason) = snell_v6(&psk, &mode) {
            return skip(reason.to_string());
        }
    }
    let security = non_reality_security(f)?;
    Ok(SnellServer {
        psk,
        version,
        mode,
        udp,
        simple_obfs,
        security,
    })
}
