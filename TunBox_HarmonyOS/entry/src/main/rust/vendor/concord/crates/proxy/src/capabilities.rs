use concord_config::{Capabilities, ProxyParse, parse_proxy};
use concord_tls::TrustStore;
use serde_json::{Value, json};

use crate::{BuildCtx, build_outbound};

fn minimal(kind: &str) -> Value {
    let base = json!({"name": "n", "type": kind, "server": "127.0.0.1", "port": 1});
    let extra = match kind {
        "rematch" => json!({"target-rematch-name": "next"}),
        "ss" => json!({"cipher": "aes-128-gcm", "password": "p"}),
        "vmess" => {
            json!({"uuid": "b831381d-6324-4d53-ad4f-8cda48b30811", "cipher": "auto", "alterId": 0})
        }
        "vless" => json!({"uuid": "b831381d-6324-4d53-ad4f-8cda48b30811"}),
        "trojan" | "anytls" => json!({"password": "p"}),
        "hysteria" => json!({"up": "10", "down": "10"}),
        "hysteria2" => json!({"password": "p"}),
        "tuic" => json!({"uuid": "b831381d-6324-4d53-ad4f-8cda48b30811", "password": "p"}),
        "masque" => {
            json!({"private-key": "invalid", "public-key": "invalid", "ip": "10.0.0.2"})
        }
        "openvpn" => json!({"ca": "invalid", "username": "u"}),
        "wireguard" => json!({
            "private-key": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
            "public-key": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
            "ip": "10.0.0.2"
        }),
        "ssr" => json!({
            "cipher": "aes-128-cfb", "password": "p", "obfs": "plain", "protocol": "origin"
        }),
        "snell" => json!({"psk": "p"}),
        "ssh" => json!({"username": "u", "password": "p"}),
        "mieru" => json!({"transport": "TCP", "username": "u", "password": "p"}),
        "easytier" => json!({"network-name": "n", "peers": ["tcp://127.0.0.1:1"]}),
        _ => json!({}),
    };
    let mut merged = base;
    if let (Some(merged), Some(extra)) = (merged.as_object_mut(), extra.as_object()) {
        merged.extend(extra.clone());
    }
    merged
}

#[test]
fn every_advertised_type_gets_past_unsupported() {
    let ctx = BuildCtx::new(
        TrustStore::new(b"", Vec::new()),
        crate::testing::test_tasks(),
    );
    let caps = Capabilities::full();
    for &kind in &caps.proxy_types {
        let value = minimal(kind);
        let Some(map) = value.as_object() else {
            continue;
        };
        let Ok(ProxyParse::Ok(def)) = parse_proxy(map, &caps) else {
            panic!("{kind}: the minimal config does not parse");
        };
        assert_eq!(def.kind.type_name(), kind);
        if let Err(err) = build_outbound(&def, &ctx) {
            assert!(!err.is_unsupported(), "{kind}: {err}");
        }
    }
}

#[test]
fn smux_shadow_tls_and_ech_are_advertised() {
    let caps = Capabilities::full();
    assert!(caps.smux);
    assert!(caps.ss_plugins.contains(&"shadow-tls"));
    assert!(caps.transports.contains(&"xhttp"));
    assert!(caps.ech);
}
