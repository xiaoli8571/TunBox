use std::collections::BTreeSet;

use concord_api::{ConfigTunUpdate, ConfigUpdate, IpCidr};
use concord_common::{FindProcessMode, LogLevel, TunnelMode};
use serde::de::{Error, IgnoredAny, MapAccess};

use crate::http::{ObjectFields, OptionalObject, fold_field};

const FIXED_KEYS: [&str; 12] = [
    "port",
    "socks-port",
    "redir-port",
    "tproxy-port",
    "tuic-server",
    "ss-config",
    "vmess-config",
    "tcptun-config",
    "udptun-config",
    "skip-auth-prefixes",
    "interface-name",
    "sniffing",
];

#[derive(Default)]
pub(crate) struct Patch {
    update: ConfigUpdate,
    tun: Option<Tun>,
    refused: BTreeSet<String>,
}

impl ObjectFields for Patch {
    fn read_field<'de, M: MapAccess<'de>>(
        &mut self,
        key: &str,
        fields: &mut M,
    ) -> Result<(), M::Error> {
        let update = &mut self.update.general;
        match fold_field(key).as_str() {
            "mode" => update.mode = read_name(fields, TunnelMode::parse)?,
            "find-process-mode" => {
                update.find_process_mode = read_name(fields, FindProcessMode::parse)?
            }
            "log-level" => update.log_level = read_name(fields, LogLevel::parse)?,
            "allow-lan" => update.allow_lan = fields.next_value()?,
            "bind-address" => update.bind_address = fields.next_value()?,
            "lan-allowed-ips" => update.lan_allowed_ips = read_prefixes(fields)?,
            "lan-disallowed-ips" => update.lan_disallowed_ips = read_prefixes(fields)?,
            "ipv6" => update.ipv6 = fields.next_value()?,
            "tcp-concurrent" => update.tcp_concurrent = fields.next_value()?,
            "mixed-port" => update.mixed_port = fields.next_value()?,
            "tun" => self.tun = fields.next_value_seed(OptionalObject(self.tun.take()))?,
            key if FIXED_KEYS.contains(&key) => note_refused(&mut self.refused, key, fields)?,
            _ => {
                fields.next_value::<IgnoredAny>()?;
            }
        }
        Ok(())
    }
}

impl Patch {
    pub(crate) fn into_update(mut self, host_owned: bool) -> Result<ConfigUpdate, Vec<String>> {
        let mut refused: Vec<_> = FIXED_KEYS
            .iter()
            .filter(|key| self.refused.contains(**key))
            .map(|key| (*key).to_string())
            .collect();
        if let Some(tun) = self.tun {
            if host_owned {
                refused.push("tun".to_string());
            } else {
                refused.extend(tun.refused.into_iter().map(|key| format!("tun.{key}")));
                self.update.general.tun = Some(ConfigTunUpdate {
                    enable: tun.enable,
                    device: tun.device,
                    auto_route: tun.auto_route,
                });
            }
        }
        if refused.is_empty() {
            Ok(self.update)
        } else {
            Err(refused)
        }
    }
}

#[derive(Default)]
struct Tun {
    enable: bool,
    device: Option<String>,
    auto_route: Option<bool>,
    refused: BTreeSet<String>,
}

impl ObjectFields for Tun {
    fn read_field<'de, M: MapAccess<'de>>(
        &mut self,
        key: &str,
        fields: &mut M,
    ) -> Result<(), M::Error> {
        match fold_field(key).as_str() {
            "enable" => {
                if let Some(enable) = fields.next_value::<Option<bool>>()? {
                    self.enable = enable;
                }
            }
            "device" => self.device = fields.next_value()?,
            "auto-route" => self.auto_route = fields.next_value()?,
            "stack" => {
                fields.next_value::<IgnoredAny>()?;
            }
            _ => note_refused(&mut self.refused, key, fields)?,
        }
        Ok(())
    }
}

fn read_name<'de, M: MapAccess<'de>, T>(
    fields: &mut M,
    parse: fn(&str) -> Option<T>,
) -> Result<Option<T>, M::Error> {
    fields
        .next_value::<Option<String>>()?
        .map(|text| parse(&text).ok_or_else(|| M::Error::custom(format!("unknown value {text:?}"))))
        .transpose()
}

fn read_prefixes<'de, M: MapAccess<'de>>(fields: &mut M) -> Result<Option<Vec<IpCidr>>, M::Error> {
    fields
        .next_value::<Option<Vec<String>>>()?
        .map(|texts| {
            texts
                .iter()
                .map(|text| text.parse().map_err(M::Error::custom))
                .collect()
        })
        .transpose()
}

fn note_refused<'de, M: MapAccess<'de>>(
    refused: &mut BTreeSet<String>,
    key: &str,
    fields: &mut M,
) -> Result<(), M::Error> {
    if fields.next_value::<Option<IgnoredAny>>()?.is_some() {
        refused.insert(key.to_string());
    } else {
        refused.remove(key);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::http::Object;
    use serde_json::{Value, json};

    #[derive(Debug)]
    enum Refusal {
        Invalid,
        Unsupported(Vec<String>),
    }

    fn patch_params(body: Value, host_owned: bool) -> Result<ConfigUpdate, Refusal> {
        let Object(patch) =
            serde_json::from_value::<Object<Patch>>(body).map_err(|_| Refusal::Invalid)?;
        patch.into_update(host_owned).map_err(Refusal::Unsupported)
    }

    #[test]
    fn a_patch_maps_what_concord_changes_live() {
        let body = json!({
            "mode": "Global",
            "log-level": "warning",
            "allow-lan": true,
            "mixed-port": 7891,
            "unknown-key": 1,
        });
        let params = patch_params(body, true).ok().unwrap();
        assert_eq!(params.general.mode, Some(TunnelMode::Global));
        assert_eq!(params.general.log_level, Some(LogLevel::Warning));
        assert_eq!(params.general.allow_lan, Some(true));
        assert_eq!(params.general.mixed_port, Some(7891));
    }

    #[test]
    fn a_patch_carries_the_lan_keys() {
        let body = json!({
            "bind-address": "192.168.1.2",
            "lan-allowed-ips": ["192.168.0.0/16"],
            "lan-disallowed-ips": [],
        });
        let params = patch_params(body, true).ok().unwrap();
        assert_eq!(params.general.bind_address.as_deref(), Some("192.168.1.2"));
        assert_eq!(
            params.general.lan_allowed_ips,
            Some(vec!["192.168.0.0/16".parse().unwrap()])
        );
        assert_eq!(params.general.lan_disallowed_ips, Some(Vec::new()));
        let body = json!({ "lan-allowed-ips": "192.168.0.0/16" });
        assert!(matches!(patch_params(body, true), Err(Refusal::Invalid)));
    }

    #[test]
    fn a_patch_with_a_field_out_of_reach_changes_nothing() {
        let body = json!({ "mode": "rule", "port": 7890, "sniffing": true });
        match patch_params(body, false) {
            Err(Refusal::Unsupported(keys)) => assert_eq!(keys, ["port", "sniffing"]),
            _ => panic!("the patch must be refused"),
        }
    }

    #[test]
    fn tun_is_the_hosts_when_a_host_owns_the_core() {
        let body = json!({ "tun": { "enable": true } });
        assert!(matches!(
            patch_params(body, true),
            Err(Refusal::Unsupported(keys)) if keys == ["tun"]
        ));
        let params = patch_params(json!({ "tun": { "enable": true } }), false)
            .ok()
            .unwrap();
        assert_eq!(params.general.tun.map(|tun| tun.enable), Some(true));
    }

    #[test]
    fn a_tun_stack_patches_nothing() {
        for stack in [
            json!("System"),
            json!("bogus"),
            json!(""),
            json!(1),
            json!({}),
        ] {
            let body = json!({ "tun": { "enable": true, "stack": stack } });
            let tun = patch_params(body, false).unwrap().general.tun.unwrap();
            assert_eq!(
                (tun.enable, tun.device, tun.auto_route),
                (true, None, None),
                "{stack}"
            );
        }
    }

    #[test]
    fn a_bad_value_is_a_bad_body() {
        for body in [
            json!({ "mode": 1 }),
            json!({ "log-level": "everything" }),
            json!({ "ipv6": "yes" }),
            json!({ "mixed-port": 70000 }),
            json!({ "tun": { "enable": "yes" } }),
            json!({ "tun": { "enable": true, "device": 1 } }),
            json!({ "tun": { "enable": true, "auto-route": "no" } }),
        ] {
            assert!(matches!(patch_params(body, false), Err(Refusal::Invalid)));
        }
    }
}
