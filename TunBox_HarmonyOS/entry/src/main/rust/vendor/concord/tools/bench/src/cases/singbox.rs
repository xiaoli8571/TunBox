use std::path::Path;

use serde_json::json;

use super::{Case, Spec, UUID};

/// A case whose server is sing-box: Hysteria v1, which mihomo cannot serve, NaiveProxy, and
/// VLESS over HTTP/2, which mihomo's VLESS inbound does not offer.
pub(super) fn case(spec: Spec, host: &str, port: u16, certs: &Path) -> Option<Case> {
    if spec.name == "hysteria-brutal" {
        return Some(Case {
            singbox_listener: Some(json!({
                "type": "hysteria", "tag": spec.name, "listen": host, "listen_port": port,
                "up_mbps": 100, "down_mbps": 100,
                "users": [{"name": "bench", "auth_str": "hy1-pw"}],
                "tls": {"enabled": true, "alpn": ["hysteria"],
                    "certificate_path": certs.join("cert.pem"), "key_path": certs.join("key.pem")}
            })),
            proxy: Some(json!({
                "name": spec.name, "type": "hysteria", "server": host, "port": port,
                "udp": true, "auth-str": "hy1-pw", "up": "100", "down": "100",
                "sni": "localhost", "skip-cert-verify": true
            })),
            ..Case::bare(spec)
        });
    }
    if spec.name == "vless-h2-tls" {
        return Some(Case {
            singbox_listener: Some(json!({
                "type": "vless", "tag": spec.name, "listen": host, "listen_port": port,
                "users": [{"uuid": UUID}],
                "tls": {"enabled": true, "alpn": ["h2"],
                    "certificate_path": certs.join("cert.pem"), "key_path": certs.join("key.pem")},
                "transport": {"type": "http", "path": "/h2"}
            })),
            proxy: Some(json!({
                "name": spec.name, "type": "vless", "server": host, "port": port, "uuid": UUID,
                "tls": true, "servername": "localhost", "skip-cert-verify": true,
                "network": "h2", "h2-opts": {"path": "/h2"}
            })),
            ..Case::bare(spec)
        });
    }
    if matches!(spec.name, "naive" | "naive-quic") {
        let quic = spec.name == "naive-quic";
        return Some(Case {
            singbox_listener: Some(json!({
                "type": "naive", "tag": spec.name, "listen": host, "listen_port": port,
                "network": if quic { "udp" } else { "tcp" },
                "users": [{"username": "bench", "password": "naive-pw"}],
                "tls": {"enabled": true,
                    "certificate_path": certs.join("cert.pem"), "key_path": certs.join("key.pem")}
            })),
            proxy: Some(json!({
                "name": spec.name, "type": "naive", "server": host, "port": port, "quic": quic,
                "username": "bench", "password": "naive-pw", "udp": true, "udp-over-tcp": true,
                "sni": "localhost", "skip-cert-verify": true
            })),
            ..Case::bare(spec)
        });
    }
    None
}
