//! OpenWrt's fw4 drops what no zone of its own accepts, the TUN's traffic included. As sing-tun
//! does (`redirect_nftables_rules_openwrt.go`), the device is accepted in fw4's own chains through
//! a file fw4 includes into its table.

#[cfg(linux_host)]
use std::io;

#[cfg(linux_host)]
use concord_platform::Firewall;

#[cfg(linux_host)]
use super::netfilter::Netfilter;

const RULES: &str = "/etc/nftables.d/0-concord-auto-redirect.nft";
const TABLE: &str = "fw4";

/// `None` for a name that would be read as anything but one interface inside an nftables string.
fn rules_for(device: &str) -> Option<String> {
    let literal = !device.is_empty()
        && !device
            .chars()
            .any(|c| c.is_control() || matches!(c, '"' | '\\' | '*'));
    if !literal {
        return None;
    }
    let rule = |key: &str| {
        format!(
            "\t{key} \"{device}\" counter accept comment \"!concord: Accept traffic from tun\"\n"
        )
    };
    Some(format!(
        "chain input {{\n\
         \ttype filter hook input priority filter; policy accept;\n\
         {from}\
         }}\n\
         chain forward {{\n\
         \ttype filter hook forward priority filter; policy accept;\n\
         {from}{to}\
         }}\n",
        from = rule("iifname"),
        to = rule("oifname"),
    ))
}

#[cfg(linux_host)]
async fn reload() -> io::Result<()> {
    Firewall::ReloadFw4.run().await.map(drop)
}

/// The include file an installation wrote.
#[cfg(linux_host)]
pub(crate) struct Installed(());

#[cfg(linux_host)]
impl Installed {
    pub(crate) async fn remove(self) -> io::Result<()> {
        sweep().await
    }
}

/// `None` on a host that does not run fw4, where nothing is written.
#[cfg(linux_host)]
pub(crate) async fn install(netfilter: &Netfilter, device: &str) -> io::Result<Option<Installed>> {
    if !Firewall::ReloadFw4.installed() || !netfilter.has_table(TABLE)? {
        return Ok(None);
    }
    let Some(rules) = rules_for(device) else {
        tracing::warn!("fw4 was not told to accept {device:?}: the name cannot stand in its rules");
        return Ok(None);
    };
    std::fs::write(RULES, rules)
        .map_err(|err| io::Error::new(err.kind(), format!("write {RULES}: {err}")))?;
    let installed = Installed(());
    if let Err(err) = reload().await {
        if let Err(left) = installed.remove().await {
            tracing::warn!("fw4 rules were not removed: {left}");
        }
        return Err(err);
    }
    Ok(Some(installed))
}

/// Removes the include file a run that was killed left.
#[cfg(linux_host)]
pub(crate) async fn sweep() -> io::Result<()> {
    match std::fs::remove_file(RULES) {
        Ok(()) => {}
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(err) => return Err(io::Error::new(err.kind(), format!("remove {RULES}: {err}"))),
    }
    if Firewall::ReloadFw4.installed() {
        reload().await
    } else {
        Ok(())
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, reason = "test setup and assertions")]
mod tests {
    use super::*;

    #[test]
    fn the_device_is_accepted_into_and_out_of_fw4s_chains() {
        let comment = "counter accept comment \"!concord: Accept traffic from tun\"";
        assert_eq!(
            rules_for("tun7").unwrap(),
            format!(
                "chain input {{\n\
                 \ttype filter hook input priority filter; policy accept;\n\
                 \tiifname \"tun7\" {comment}\n\
                 }}\n\
                 chain forward {{\n\
                 \ttype filter hook forward priority filter; policy accept;\n\
                 \tiifname \"tun7\" {comment}\n\
                 \toifname \"tun7\" {comment}\n\
                 }}\n"
            )
        );
    }

    #[test]
    fn a_name_that_would_be_read_as_rules_is_not_written() {
        for name in ["", "a\"accept", "a\\", "tun*", "a\nb"] {
            assert_eq!(rules_for(name), None, "{name:?}");
        }
    }
}
