//! The typed fields of the sections a profile has decoded as it is read, so a value of the wrong
//! type refuses the profile before a host saves it, as mihomo's `UnmarshalRawConfig` does. Loading
//! builds the definitions from these, and keeps the checks that need more than the type.

use serde_json::Value;

use crate::Map;
use crate::dns::DnsFields;
use crate::error::{ConfigError, Result};
use crate::general::General;
use crate::lenient::{Fields, Ignored, MihomoType};
use crate::ntp::NtpFields;
use crate::raw::RawConfig;
use crate::sniffer::SnifferFields;
use crate::tun::TunFields;

#[derive(Clone, Debug)]
pub(crate) struct Shapes {
    pub general: (General, Vec<Ignored>),
    pub dns: DnsFields,
    pub tun: TunFields,
    pub sniffer: SnifferFields,
    pub ntp: NtpFields,
}

impl Shapes {
    pub fn decode(raw: &RawConfig) -> Result<Shapes> {
        let as_written = !raw.tagged();
        Ok(Shapes {
            general: General::read(raw.general())
                .map_err(|err| err.prefixed("yaml: unmarshal errors: "))?,
            dns: DnsFields::decode(raw.dns(), as_written).map_err(|err| err.within("dns"))?,
            tun: TunFields::decode(raw.tun(), as_written).map_err(|err| err.within("tun"))?,
            sniffer: SnifferFields::decode(raw.sniffer(), as_written)
                .map_err(|err| err.within("sniffer"))?,
            ntp: NtpFields::decode(raw.ntp(), as_written)?,
        })
    }
}

/// A decoded value whose error, if it has one, is the apply's to raise.
pub(crate) type Deferred<T> = Result<T>;

/// Whether FlClash replaces `section.key` in the profile it applies whenever the value written
/// there is unusable. Refusing the profile on read for such a value would refuse subscriptions
/// that run there. The places named are in FlClash's `lib/common/task.dart`.
///
/// Three more are replaced and are not decoded on read at all: `geox-url`, which
/// `_applyProviders` writes whole, and `listeners` and `tunnels`, which `_disableInbounds` empties
/// in a subscription whose inbounds the user has not trusted.
fn host_replaces(section: &str, key: &str, map: &Map) -> bool {
    match (section, key) {
        // `_applyTunConfig`, from its own values and the app's `TunExt.coreJson`.
        ("tun", "enable" | "device" | "auto-route" | "auto-detect-interface" | "dns-hijack") => {
            true
        }
        // `_applyDnsAndNtp` merges `baselineDns` into a section whose `enable` is not `true`.
        ("dns", "enable") => true,
        ("dns", "enhanced-mode" | "nameserver") => map.get("enable") != Some(&Value::Bool(true)),
        // `_disableSystemEffects`, in a subscription.
        ("ntp", "write-to-system") => true,
        _ => false,
    }
}

/// Reads the keys of one section. A value refuses the profile as it is read when mihomo's decoder
/// refuses it and no host replaces it; the error of any other is kept for the apply.
pub(crate) struct Judge<'m> {
    section: &'static str,
    map: &'m Map,
    mihomo_reads: bool,
    deferred: Option<ConfigError>,
}

impl<'m> Judge<'m> {
    /// `mihomo_reads` is false where mihomo may not read this map as it stands here, which leaves
    /// every error in it to the apply.
    pub fn new(section: &'static str, map: &'m Map, mihomo_reads: bool) -> Judge<'m> {
        Judge {
            section,
            map,
            mihomo_reads,
            deferred: None,
        }
    }

    /// What `get` reads from `key`, or the default where its error is kept for the apply.
    pub fn read<'a, T: Default>(
        &mut self,
        f: &mut Fields<'a>,
        key: &str,
        expected: MihomoType,
        get: impl FnOnce(&mut Fields<'a>, &str) -> Result<T>,
    ) -> Result<T> {
        let err = match get(f, key) {
            Ok(value) => return Ok(value),
            Err(err) => err,
        };
        if self.mihomo_reads
            && f.mihomo_refuses(key, expected)
            && !host_replaces(self.section, key, self.map)
        {
            return Err(err);
        }
        self.deferred.get_or_insert(err);
        Ok(T::default())
    }

    pub fn finish(self) -> Option<ConfigError> {
        self.deferred
    }
}
