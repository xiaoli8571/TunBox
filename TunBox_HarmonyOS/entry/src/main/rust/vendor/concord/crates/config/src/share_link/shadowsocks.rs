use std::collections::HashMap;

use serde_json::{Value, json};

use super::decode::{insert_text, into_map, text};
use super::urlx::{
    Link, decode_base64_std, decode_base64_url, query_pairs, try_decode_base64, unique_name,
};
use crate::Map;

const SS_CIPHERS: &[&str] = &[
    "aes-128-gcm",
    "aes-192-gcm",
    "aes-256-gcm",
    "chacha20-ietf-poly1305",
    "xchacha20-ietf-poly1305",
    "2022-blake3-aes-128-gcm",
    "2022-blake3-aes-256-gcm",
    "2022-blake3-chacha20-poly1305",
    "aes-128-ctr",
    "aes-192-ctr",
    "aes-256-ctr",
    "aes-128-cfb",
    "aes-192-cfb",
    "aes-256-cfb",
    "rc4-md5",
    "chacha20-ietf",
    "xchacha20",
    "none",
    "plain",
    "dummy",
];

fn valid_ss_method(cipher: &str) -> bool {
    SS_CIPHERS.contains(&cipher.to_ascii_lowercase().as_str())
}

pub(super) fn decode_ss(
    scheme: &str,
    line: &str,
    names: &mut HashMap<String, u32>,
    out: &mut Vec<Map>,
) {
    let Some(mut link) = Link::parse(line) else {
        return;
    };
    let name = unique_name(names, &link.fragment);
    if link.port.is_empty() {
        let Some(decoded) = decode_base64_std(link.host.trim_end_matches('='))
            .and_then(|b| String::from_utf8(b).ok())
        else {
            return;
        };
        let Some(reparsed) = Link::parse(&format!("ss://{decoded}")) else {
            return;
        };
        link = reparsed;
    }
    let cipher_raw = link.username().to_string();
    let (mut cipher, mut password) = (cipher_raw.clone(), String::new());
    match &link.password {
        Some(pass) => password.clone_from(pass),
        None => {
            let decoded = decode_base64_url(&cipher_raw)
                .or_else(|| decode_base64_std(&cipher_raw))
                .unwrap_or_default();
            let decoded = String::from_utf8_lossy(&decoded).into_owned();
            let Some((c, p)) = decoded.split_once(':') else {
                return;
            };
            cipher = c.to_string();
            password = p.to_string();
            if !valid_ss_method(&cipher) {
                let alt = decode_base64_std(&cipher_raw).unwrap_or_default();
                let alt = String::from_utf8_lossy(&alt).into_owned();
                if let Some((c, p)) = alt.split_once(':') {
                    cipher = c.to_string();
                    password = p.to_string();
                }
            }
        }
    }
    let mut map = into_map(json!({
        "name": name,
        "type": scheme,
        "server": link.host,
        "port": link.port,
        "cipher": cipher,
        "password": password,
        "udp": true,
    }));
    if link.get("udp-over-tcp") == "true" || link.get("uot") == "1" {
        map.insert("udp-over-tcp".into(), Value::Bool(true));
    }
    let plugin = link.get("plugin");
    if plugin.contains(';') {
        let pairs: Vec<_> = query_pairs(&format!("pluginName={}", plugin.replace(';', "&")))
            .flatten()
            .collect();
        let get = |key: &str| {
            pairs
                .iter()
                .find(|(k, _)| k == key)
                .map(|(_, v)| v.clone())
                .unwrap_or_default()
        };
        let plugin_name = get("pluginName");
        if plugin_name.contains("obfs") {
            map.insert("plugin".into(), text("obfs"));
            map.insert(
                "plugin-opts".into(),
                json!({"mode": get("obfs"), "host": get("obfs-host")}),
            );
        } else if plugin_name.contains("v2ray-plugin") {
            let mode = if get("mode").is_empty() {
                get("obfs")
            } else {
                get("mode")
            };
            let host = if get("host").is_empty() {
                get("obfs-host")
            } else {
                get("host")
            };
            map.insert("plugin".into(), text("v2ray-plugin"));
            map.insert(
                "plugin-opts".into(),
                json!({"mode": mode, "host": host, "path": get("path"), "tls": plugin.contains("tls")}),
            );
        }
    }
    out.push(map);
}

fn url_safe(data: &str) -> String {
    data.replace('+', "-").replace('/', "_")
}

fn decode_url_safe(data: &str) -> String {
    decode_base64_url(data)
        .and_then(|b| String::from_utf8(b).ok())
        .unwrap_or_default()
}

pub(super) fn decode_ssr(
    scheme: &str,
    body: &str,
    names: &mut HashMap<String, u32>,
    out: &mut Vec<Map>,
) {
    let Some(decoded) = try_decode_base64(body).and_then(|b| String::from_utf8(b).ok()) else {
        return;
    };
    let Some((before, after)) = decoded.split_once("/?") else {
        return;
    };
    let parts: Vec<&str> = before.split(':').collect();
    if parts.len() != 6 {
        return;
    }
    let field = |i: usize| parts.get(i).copied().unwrap_or_default();
    let Some(query) = query_pairs(&url_safe(after)).collect::<Option<Vec<_>>>() else {
        return;
    };
    let get = |key: &str| {
        query
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| decode_url_safe(v))
            .unwrap_or_default()
    };
    let mut map = into_map(json!({
        "name": unique_name(names, &get("remarks")),
        "type": scheme,
        "server": field(0),
        "port": field(1),
        "cipher": field(3),
        "password": decode_url_safe(&url_safe(field(5))),
        "obfs": field(4),
        "protocol": field(2),
        "udp": true,
    }));
    insert_text(&mut map, "obfs-param", &get("obfsparam"));
    insert_text(&mut map, "protocol-param", &get("protoparam"));
    out.push(map);
}
