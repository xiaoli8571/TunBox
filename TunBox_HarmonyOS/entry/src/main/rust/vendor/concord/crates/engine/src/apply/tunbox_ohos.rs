use concord_config::RawConfig;
use serde_json::Value;

pub(super) fn restrict(raw: &mut RawConfig) {
    let general = raw.general_mut();
    // The app controls the engine over an authenticated loopback endpoint only.
    if let Some(address) = general.get_mut("external-controller") {
        let port = address.as_str().and_then(|s| s.rsplit_once(':'))
            .and_then(|(_, p)| p.parse::<u16>().ok()).filter(|p| *p != 0);
        *address = Value::String(port.map_or_else(String::new, |p| format!("127.0.0.1:{p}")));
    }
    for key in ["external-ui", "external-ui-url", "external-ui-name", "external-controller-cors"] {
        general.remove(key);
    }
    let tun = raw.tun_mut();
    for key in ["auto-detect-interface", "auto-route", "auto-redirect"] {
        tun.insert(key.into(), Value::Bool(false));
    }

    // Old app profiles and imported YAML cannot turn interception back on.
    raw.mitm.clear();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn app_profile_cannot_enable_mitm_or_override_network_guards() {
        let input = br#"external-controller: 0.0.0.0:9090
external-ui: example-ui
tun:
  auto-route: true
  auto-redirect: true
  auto-detect-interface: true
mitm:
  enable: true
  hostname: ['*']
  module: [not-allowed]
  url-rewrite: ['.* https://unexpected.example 302']
  decrypt-tls: true
"#;
        let mut raw = concord_config::parse_raw(input).unwrap();
        restrict(&mut raw);
        assert!(raw.mitm.is_empty());
        assert_eq!(raw.general()["external-controller"], "127.0.0.1:9090");
        assert!(!raw.general().contains_key("external-ui"));
        for key in ["auto-route", "auto-redirect", "auto-detect-interface"] {
            assert_eq!(raw.tun_mut()[key], false);
        }
    }
}
