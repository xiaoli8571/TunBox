//! Bridge Concord subscription decoding to the existing N-API result and YAML export format.
use concord_config::{Map, share_link::decode_subscription_with_stats};
use serde::{Deserialize, Serialize};
use serde_json::Value as JsonValue;

const ERR_FORMAT_INVALID: &str = "convert v2ray subscribe error: format invalid";

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct SubConvertOutcome {
    pub yaml: String,
    pub count: usize,
    pub skipped: usize,
    pub error: String,
}

pub fn convert(text: &str) -> SubConvertOutcome {
    let (proxies, skipped) = decode_subscription_with_stats(text.as_bytes());
    if proxies.is_empty() {
        return SubConvertOutcome {
            skipped,
            error: ERR_FORMAT_INVALID.into(),
            ..Default::default()
        };
    }
    SubConvertOutcome {
        count: proxies.len(),
        yaml: emit_proxies(proxies),
        skipped,
        error: String::new(),
    }
}

pub fn convert_to_json(text: &str) -> String {
    let (proxies, _) = decode_subscription_with_stats(text.as_bytes());
    serde_json::to_string(&proxies).unwrap_or_else(|_| "[]".into())
}

pub fn count(text: &str) -> usize {
    decode_subscription_with_stats(text.as_bytes()).0.len()
}

fn emit_proxies(mut proxies: Vec<Map>) -> String {
    // Keep numeric ports in exported profiles without coercing passwords or names.
    for proxy in &mut proxies {
        if let Some(port) = proxy
            .get("port")
            .and_then(JsonValue::as_str)
            .and_then(|s| s.parse::<u16>().ok())
        {
            proxy.insert("port".into(), port.into());
        }
    }
    let mut yaml = String::new();
    concord_config::yaml::write_map_list(&mut yaml, "proxies", &proxies);
    yaml
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine;
    use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD};

    fn query_escape(s: &str) -> String {
        s.bytes().map(|b| format!("%{b:02X}")).collect()
    }

    fn parse_json_array(text: &str) -> Vec<JsonValue> {
        let json_str = convert_to_json(text);
        serde_json::from_str::<Vec<JsonValue>>(&json_str).expect("valid JSON array")
    }

    #[test]
    fn empty_blank_junk_and_oversized_inputs() {
        let empty = convert("");
        assert_eq!(empty.count, 0);
        assert_eq!(empty.skipped, 0);
        assert_eq!(empty.yaml, "");
        assert_eq!(empty.error, ERR_FORMAT_INVALID);

        let blank = convert("   \n\n  \r\n");
        assert_eq!(blank.count, 0);
        assert_eq!(blank.error, ERR_FORMAT_INVALID);

        let junk = convert("hello world\nnot-a-link\nss://!!!");
        assert_eq!(junk.count, 0);
        assert_eq!(junk.skipped, 3);
        assert_eq!(junk.error, ERR_FORMAT_INVALID);
        assert_eq!(convert_to_json("hello world"), "[]");
        assert_eq!(count("hello world"), 0);

        // Unsupported schemes (wireguard, snell, unknown) are ignored and counted as skipped.
        let unsupported = convert(
            "wireguard://privkey@1.2.3.4:51820?publickey=pub#WG\n\
             snell://psk@1.2.3.4:443?version=4#SN\n\
             unknown://a.b:1#U",
        );
        assert_eq!(unsupported.count, 0);
        assert_eq!(unsupported.skipped, 3);
        assert_eq!(unsupported.error, ERR_FORMAT_INVALID);

        // Very long single line must not panic.
        let long_line = "a".repeat(200_000);
        let res = convert(&long_line);
        assert_eq!(res.count, 0);
        assert_eq!(res.skipped, 1);
        assert_eq!(res.error, ERR_FORMAT_INVALID);
    }

    #[test]
    fn outcome_serializes_camel_case() {
        let out = convert("trojan://pw@t.example.com:443#T");
        let v = serde_json::to_value(&out).expect("serialize outcome");
        assert_eq!(v["count"], 1);
        assert_eq!(v["skipped"], 0);
        assert_eq!(v["error"], "");
        assert!(
            v["yaml"]
                .as_str()
                .unwrap()
                .starts_with("proxies:\n  - name: T\n")
        );
    }

    #[test]
    fn ss_variants_preserve_decoded_password() {
        // Plain userinfo
        let plain = parse_json_array("ss://aes-256-gcm:pw123456@5.6.7.8:8388#SS-Plain");
        assert_eq!(plain.len(), 1);
        assert_eq!(plain[0]["type"], "ss");
        assert_eq!(plain[0]["cipher"], "aes-256-gcm");
        assert_eq!(plain[0]["password"], "pw123456");
        assert_eq!(plain[0]["server"], "5.6.7.8");
        assert_eq!(plain[0]["port"], "8388");
        assert_eq!(plain[0]["udp"], true);

        // Base64 padded & unpadded userinfo
        let pad = parse_json_array("ss://YWVzLTI1Ni1nY206cHcxMjM0NTY=@1.2.3.4:8388#SS-B64");
        assert_eq!(pad[0]["cipher"], "aes-256-gcm");
        assert_eq!(pad[0]["password"], "pw123456");

        let nopad = parse_json_array("ss://YWVzLTEyOC1nY206cGFzcw@5.6.7.8:8388#SS-B64NP");
        assert_eq!(nopad[0]["cipher"], "aes-128-gcm");
        assert_eq!(nopad[0]["password"], "pass");

        // Whole-body base64
        let whole =
            parse_json_array("ss://Y2hhY2hhMjAtaWV0Zi1wb2x5MTMwNTpwdzlAOS45LjkuOTo4NDQz#SS-Whole");
        assert_eq!(whole[0]["server"], "9.9.9.9");
        assert_eq!(whole[0]["port"], "8443");
        assert_eq!(whole[0]["cipher"], "chacha20-ietf-poly1305");
        assert_eq!(whole[0]["password"], "pw9");

        // SS-2022 valid whole-body base64
        let ss2022 = parse_json_array(
            "ss://MjAyMi1ibGFrZTMtYWVzLTEyOC1nY206WVdKalpHVm1aMmhwYW10c2JXNXZjQT09QDkuOS45Ljk6ODQ0Mw#SS-2022",
        );
        assert_eq!(ss2022[0]["cipher"], "2022-blake3-aes-128-gcm");
        assert_eq!(ss2022[0]["password"], "YWJjZGVmZ2hpamtsbW5vcA==");

        // Concord preserves the full decoded value. Cipher validation belongs to the core.
        let partial = parse_json_array(
            "ss://MjAyMi1ibGFrZTMtYWVzLTEyOC1nY206cGxhaW5wdw==@a.example.com:8388#ss-partial",
        );
        assert_eq!(partial[0]["cipher"], "2022-blake3-aes-128-gcm");
        assert_eq!(partial[0]["password"], "plainpw");

        // Plugin obfs + udp-over-tcp
        let obfs = parse_json_array(
            "ss://YWVzLTEyOC1nY206cHc=@h1.example.com:8388?plugin=obfs-local%3Bobfs%3Dhttp%3Bobfs-host%3Dbing.com&udp-over-tcp=true#SS-Obfs",
        );
        assert_eq!(obfs[0]["plugin"], "obfs");
        assert_eq!(obfs[0]["plugin-opts"]["mode"], "http");
        assert_eq!(obfs[0]["plugin-opts"]["host"], "bing.com");
        assert_eq!(obfs[0]["udp-over-tcp"], true);

        // Plugin v2ray-plugin
        let v2p = parse_json_array(
            "ss://YWVzLTEyOC1nY206cHc=@h2.example.com:8389?plugin=v2ray-plugin%3Bmode%3Dwebsocket%3Bhost%3Dcdn.example.com%3Bpath%3D%2Fws%3Btls#SS-V2P",
        );
        assert_eq!(v2p[0]["plugin"], "v2ray-plugin");
        assert_eq!(v2p[0]["plugin-opts"]["mode"], "websocket");
        assert_eq!(v2p[0]["plugin-opts"]["host"], "cdn.example.com");
        assert_eq!(v2p[0]["plugin-opts"]["path"], "/ws");
        assert_eq!(v2p[0]["plugin-opts"]["tls"], true);
    }

    #[test]
    fn ssr_conversion() {
        let ssr = parse_json_array(
            "ssr://c3NyLmV4YW1wbGUuY29tOjgzODg6YXV0aF9hZXMxMjhfbWQ1OmFlcy0yNTYtY2ZiOnRsczEuMl90aWNrZXRfYXV0aDpjM055Y0dGemN3Lz9vYmZzcGFyYW09YjJKbWN5NWxlR0Z0Y0d4bExtTnZiUSZwcm90b3BhcmFtPU16STZZV0pqJnJlbWFya3M9VTFOU0lPaUtndWVDdVEmZ3JvdXA9WjNKdw",
        );
        assert_eq!(ssr.len(), 1);
        assert_eq!(ssr[0]["type"], "ssr");
        assert_eq!(ssr[0]["name"], "SSR 节点");
        assert_eq!(ssr[0]["server"], "ssr.example.com");
        assert_eq!(ssr[0]["port"], "8388");
        assert_eq!(ssr[0]["cipher"], "aes-256-cfb");
        assert_eq!(ssr[0]["protocol"], "auth_aes128_md5");
        assert_eq!(ssr[0]["obfs"], "tls1.2_ticket_auth");
        assert_eq!(ssr[0]["obfs-param"], "obfs.example.com");
        assert_eq!(ssr[0]["protocol-param"], "32:abc");
        assert_eq!(ssr[0]["password"], "ssrpass");
        assert_eq!(ssr[0]["udp"], true);
    }

    #[test]
    fn vmess_json_and_aead_variants() {
        // V2RayN JSON ws + tls + sni + alpn + ed=2048
        let vm_ws = parse_json_array(
            "vmess://eyJ2IjoiMiIsInBzIjoiVk0tV1MiLCJhZGQiOiJ2MS5leGFtcGxlLmNvbSIsInBvcnQiOiI0NDMiLCJpZCI6IjExMTExMTExLTIyMjItNDMzMy04NDQ0LTU1NTU1NTU1NTU1NSIsImFpZCI6IjAiLCJuZXQiOiJ3cyIsInR5cGUiOiJub25lIiwiaG9zdCI6ImNkbi5leGFtcGxlLmNvbSIsInBhdGgiOiIvd3M/ZWQ9MjA0OCIsInRscyI6InRscyIsInNuaSI6InNuaS5leGFtcGxlLmNvbSIsImFscG4iOiJoMixodHRwLzEuMSIsInNjeSI6ImF1dG8ifQ==",
        );
        assert_eq!(vm_ws[0]["type"], "vmess");
        assert_eq!(vm_ws[0]["name"], "VM-WS");
        assert_eq!(vm_ws[0]["port"], "443");
        assert_eq!(vm_ws[0]["alterId"], "0");
        assert_eq!(vm_ws[0]["tls"], true);
        assert_eq!(vm_ws[0]["alpn"], serde_json::json!(["h2", "http/1.1"]));
        assert_eq!(vm_ws[0]["ws-opts"]["path"], "/ws");
        assert_eq!(vm_ws[0]["ws-opts"]["max-early-data"], 2048);
        assert_eq!(
            vm_ws[0]["ws-opts"]["early-data-header-name"],
            "Sec-WebSocket-Protocol"
        );
        assert_eq!(vm_ws[0]["ws-opts"]["headers"]["Host"], "cdn.example.com");

        // V2RayN JSON net=http -> h2, numeric port, missing aid defaults to 0
        let vm_h2 = parse_json_array(
            "vmess://eyJ2IjoiMiIsInBzIjoiVk0tSDIiLCJhZGQiOiJ2Mi5leGFtcGxlLmNvbSIsInBvcnQiOjg0NDMsImlkIjoiYWFhYWFhYWEtYmJiYi00Y2NjLThkZGQtZWVlZWVlZWVlZWVlIiwibmV0IjoiaHR0cCIsInR5cGUiOiJub25lIiwiaG9zdCI6ImgyLmV4YW1wbGUuY29tIiwicGF0aCI6Ii9oMiIsInRscyI6InRscyIsInNjeSI6ImFlcy0xMjgtZ2NtIn0=",
        );
        assert_eq!(vm_h2[0]["network"], "h2");
        assert_eq!(vm_h2[0]["port"], 8443);
        assert_eq!(vm_h2[0]["alterId"], 0);
        assert_eq!(vm_h2[0]["h2-opts"]["path"], "/h2");
        assert_eq!(
            vm_h2[0]["h2-opts"]["host"],
            serde_json::json!(["h2.example.com"])
        );

        // V2RayN JSON httpupgrade + ed
        let vm_hu = parse_json_array(
            "vmess://eyJ2IjoiMiIsInBzIjoiVk0tSFUiLCJhZGQiOiJ2NC5leGFtcGxlLmNvbSIsInBvcnQiOiI0NDMiLCJpZCI6IjExMTExMTExLTIyMjItNDMzMy04NDQ0LTU1NTU1NTU1NTU1NSIsIm5ldCI6Imh0dHB1cGdyYWRlIiwiaG9zdCI6Imh1LmV4YW1wbGUuY29tIiwicGF0aCI6Ii9odT9lZD0xMDI0IiwidGxzIjoidGxzIiwiYWxwbiI6ImgyIn0=",
        );
        assert_eq!(vm_hu[0]["network"], "ws");
        assert_eq!(vm_hu[0]["ws-opts"]["v2ray-http-upgrade"], true);
        assert_eq!(vm_hu[0]["ws-opts"]["path"], "/hu");
        assert_eq!(vm_hu[0]["ws-opts"]["v2ray-http-upgrade-fast-open"], true);

        // V2RayN JSON missing ps -> dropped
        let no_ps = convert(
            "vmess://eyJ2IjoiMiIsImFkZCI6IngiLCJwb3J0IjoiMSIsImlkIjoiMTExMTExMTEtMjIyMi00MzMzLTg0NDQtNTU1NTU1NTU1NTU1In0=",
        );
        assert_eq!(no_ps.count, 0);
        assert_eq!(no_ps.skipped, 1);

        // VMess AEAD share link
        let aead = parse_json_array(
            "vmess://11111111-2222-4333-8444-555555555555@aead.example.com:443?encryption=auto&security=tls&sni=s.example.com&type=grpc&serviceName=gs&fp=chrome#VM-AEAD",
        );
        assert_eq!(aead[0]["alterId"], 0);
        assert_eq!(aead[0]["cipher"], "auto");
        assert_eq!(aead[0]["network"], "grpc");
        assert_eq!(aead[0]["grpc-opts"]["grpc-service-name"], "gs");
    }

    #[test]
    fn vless_reality_xhttp_xmux_download_settings_and_grpc() {
        // Reality + ws + ed + mlkem
        let vl_r = parse_json_array(
            "vless://11111111-2222-4333-8444-555555555555@r.example.com:443?encryption=none&security=reality&sni=sni.example.com&fp=chrome&pbk=jNXHt1yRo0vDuchQlIP6Z0ZvjT3KtzVI-T4E7RoLJS0&sid=ab12&support-x25519mlkem768=true&type=ws&host=hh.example.com&path=%2Fws&ed=2048#VL-R",
        );
        assert_eq!(vl_r[0]["type"], "vless");
        assert_eq!(vl_r[0]["tls"], true);
        assert_eq!(vl_r[0]["client-fingerprint"], "chrome");
        assert_eq!(
            vl_r[0]["reality-opts"]["public-key"],
            "jNXHt1yRo0vDuchQlIP6Z0ZvjT3KtzVI-T4E7RoLJS0"
        );
        assert_eq!(vl_r[0]["reality-opts"]["short-id"], "ab12");
        assert_eq!(vl_r[0]["reality-opts"]["support-x25519mlkem768"], true);
        assert_eq!(vl_r[0]["ws-opts"]["max-early-data"], 2048);
        assert!(
            vl_r[0]["ws-opts"]["headers"]["User-Agent"]
                .as_str()
                .unwrap()
                .starts_with("Mozilla/5.0")
        );

        // xhttp + xmux + downloadSettings
        let extra = r#"{"headers":{"X-Test":"1"},"noGRPCHeader":true,"xPaddingBytes":"100-1000","xPaddingObfsMode":false,"sessionIDLength":32,"uplinkChunkSize":8192,"xmux":{"maxConnections":4,"hKeepAlivePeriod":30},"downloadSettings":{"address":"dl.example.com","port":8443,"security":"reality","tlsSettings":{"serverName":"dl.sni","fingerprint":"firefox","alpn":["h2"],"allowInsecure":true},"realitySettings":{"publicKey":"dlpk","shortId":"dlsid"},"xhttpSettings":{"path":"/dl","host":"dl.host","extra":{"xmux":{"maxConcurrency":"8"}}}}}"#;
        let line = format!(
            "vless://11111111-2222-4333-8444-555555555555@x.example.com:443?security=tls&type=xhttp&path=%2Fx&host=x.example.com&mode=packet-up&extra={}#VL-X",
            query_escape(extra)
        );
        let vl_x = parse_json_array(&line);
        let xopts = &vl_x[0]["xhttp-opts"];
        assert_eq!(vl_x[0]["network"], "xhttp");
        assert_eq!(xopts["mode"], "packet-up");
        assert_eq!(xopts["no-grpc-header"], true);
        assert_eq!(xopts["x-padding-bytes"], "100-1000");
        assert_eq!(xopts["x-padding-obfs-mode"], false);
        assert_eq!(xopts["session-length"], "32");
        assert_eq!(xopts["uplink-chunk-size"], 8192);
        assert_eq!(xopts["headers"]["X-Test"], "1");
        assert_eq!(xopts["reuse-settings"]["max-connections"], "4");
        assert_eq!(xopts["reuse-settings"]["h-keep-alive-period"], 30);
        let ds = &xopts["download-settings"];
        assert_eq!(ds["server"], "dl.example.com");
        assert_eq!(ds["port"], 8443);
        assert_eq!(ds["tls"], true);
        assert_eq!(ds["servername"], "dl.sni");
        assert_eq!(ds["client-fingerprint"], "firefox");
        assert_eq!(ds["alpn"], serde_json::json!(["h2"]));
        assert_eq!(ds["skip-cert-verify"], true);
        assert_eq!(ds["reality-opts"]["public-key"], "dlpk");
        assert_eq!(ds["reality-opts"]["short-id"], "dlsid");
        assert_eq!(ds["path"], "/dl");
        assert_eq!(ds["host"], "dl.host");
        assert_eq!(ds["reuse-settings"]["max-concurrency"], "8");

        // splithttp alias + string ranges + realitySettings.serverName/fingerprint
        let extra2 = r#"{"xPaddingBytes":256,"sessionTable":"Base62","sessionLength":"16-24","uplinkChunkSize":"2048-4096","scMaxEachPostBytes":"100000-1000000","scMinPostsIntervalMs":"20-50","downloadSettings":{"address":"dl2.example.com","port":8443,"security":"reality","realitySettings":{"serverName":"dl2.sni","fingerprint":"safari","publicKey":"dlpk2","shortId":"abcd"}}}"#;
        let line2 = format!(
            "vless://11111111-2222-4333-8444-555555555555@x.example.com:443?security=tls&type=splithttp&path=%2Fsh&host=sh.example.com&mode=stream-up&extra={}#VL-SH",
            query_escape(extra2)
        );
        let vl_sh = parse_json_array(&line2);
        assert_eq!(vl_sh[0]["network"], "xhttp");
        let sh_opts = &vl_sh[0]["xhttp-opts"];
        assert_eq!(sh_opts["x-padding-bytes"], "256");
        assert_eq!(sh_opts["session-table"], "Base62");
        assert_eq!(sh_opts["session-length"], "16-24");
        assert_eq!(sh_opts["uplink-chunk-size"], "2048-4096");
        assert_eq!(sh_opts["sc-max-each-post-bytes"], "100000-1000000");
        assert_eq!(sh_opts["sc-min-posts-interval-ms"], "20-50");
        assert_eq!(sh_opts["download-settings"]["servername"], "dl2.sni");
        assert_eq!(sh_opts["download-settings"]["client-fingerprint"], "safari");

        // VMess JSON with net=splithttp -> network=xhttp + xhttp-opts
        let vm_json = r#"{"v":"2","ps":"VM-SH","add":"vm.example.com","port":"443","id":"11111111-2222-4333-8444-555555555555","aid":"0","scy":"auto","net":"splithttp","type":"packet-up","host":"cdn.example.com","path":"/vmxh","tls":"tls","sni":"cdn.example.com"}"#;
        let vm_b64 = base64::engine::general_purpose::STANDARD.encode(vm_json.as_bytes());
        let vm_sh = parse_json_array(&format!("vmess://{vm_b64}"));
        assert_eq!(vm_sh[0]["network"], "xhttp");
        assert_eq!(vm_sh[0]["xhttp-opts"]["path"], "/vmxh");
        assert_eq!(vm_sh[0]["xhttp-opts"]["host"], "cdn.example.com");
        assert_eq!(vm_sh[0]["xhttp-opts"]["mode"], "packet-up");

        // grpc + flow lowercasing + packetEncoding=packet
        let vl_g = parse_json_array(
            "vless://11111111-2222-4333-8444-555555555555@g.example.com:443?security=tls&flow=XTLS-RPRX-VISION&type=grpc&serviceName=gsvc&alpn=h2&packetEncoding=packet#VL-G",
        );
        assert_eq!(vl_g[0]["flow"], "xtls-rprx-vision");
        assert_eq!(vl_g[0]["packet-addr"], true);
        assert!(vl_g[0].get("xudp").is_none());
        assert_eq!(vl_g[0]["grpc-opts"]["grpc-service-name"], "gsvc");
    }

    #[test]
    fn trojan_hysteria_hysteria2_tuic_anytls_mierus_socks_http() {
        // Trojan with unencoded '/' in password + insecure=1
        let tj = parse_json_array(
            "trojan://mOP7HYb9Kkm3/E%2Bbj2HJjw@18.182.64.110:8888?insecure=1&sni=s.example.com#TJ-Slash",
        );
        assert_eq!(tj.len(), 1);
        assert_eq!(tj[0]["password"], "mOP7HYb9Kkm3/E+bj2HJjw");
        assert_eq!(tj[0]["server"], "18.182.64.110");
        assert_eq!(tj[0]["port"], "8888");
        assert_eq!(tj[0]["skip-cert-verify"], true);

        // Hysteria v1
        let hy = parse_json_array(
            "hysteria://hy.example.com:443?peer=p.example.com&obfs=xplus&alpn=h2,http%2F1.1&auth=abc&protocol=udp&up=100&down=200&insecure=1#HY",
        );
        assert_eq!(hy[0]["sni"], "p.example.com");
        assert_eq!(hy[0]["auth_str"], "abc");
        assert_eq!(hy[0]["alpn"], serde_json::json!(["h2", "http/1.1"]));
        assert_eq!(hy[0]["skip-cert-verify"], true);

        // Hysteria2 port hopping + default 443 + realm
        let hy2_ports =
            parse_json_array("hy2://authpw@h3.example.com:443,8443-8445/?sni=s.example.com#HY2-P");
        assert_eq!(hy2_ports[0]["type"], "hysteria2");
        assert_eq!(hy2_ports[0]["port"], "443");
        assert_eq!(hy2_ports[0]["ports"], "443,8443-8445");

        let hy2_realm = parse_json_array(
            "hysteria2+realm://realm-token@r.example.com:443/realm-1?stun=stun1.example.com&stun=stun2.example.com&auth=pw&sni=s.example.com#HY2-R",
        );
        assert_eq!(hy2_realm[0]["password"], "pw");
        assert_eq!(hy2_realm[0]["realm-opts"]["enable"], true);
        assert_eq!(
            hy2_realm[0]["realm-opts"]["server-url"],
            "https://r.example.com:443"
        );
        assert_eq!(hy2_realm[0]["realm-opts"]["realm-id"], "realm-1");
        assert_eq!(hy2_realm[0]["realm-opts"]["token"], "realm-token");
        assert_eq!(
            hy2_realm[0]["realm-opts"]["stun-servers"],
            serde_json::json!(["stun1.example.com", "stun2.example.com"])
        );

        // TUIC v5 & v4
        let tu5 = parse_json_array(
            "tuic://11111111-2222-4333-8444-555555555555:tpass@tu.example.com:443?congestion_control=bbr&alpn=h3&sni=s.example.com&disable_sni=1&udp_relay_mode=native#TU5",
        );
        assert_eq!(tu5[0]["uuid"], "11111111-2222-4333-8444-555555555555");
        assert_eq!(tu5[0]["password"], "tpass");
        assert_eq!(tu5[0]["congestion-controller"], "bbr");
        assert_eq!(tu5[0]["disable-sni"], true);
        assert_eq!(tu5[0]["udp-relay-mode"], "native");

        let tu4 = parse_json_array("tuic://tokentoken@tu2.example.com:443?sni=s.example.com#TU4");
        assert_eq!(tu4[0]["token"], "tokentoken");
        assert!(tu4[0].get("uuid").is_none());

        // AnyTLS with & without password
        let at1 = parse_json_array(
            "anytls://atuser:atpass@at.example.com:443?sni=s.example.com&insecure=1&hpkp=deadbeef#AT",
        );
        assert_eq!(at1[0]["username"], "atuser");
        assert_eq!(at1[0]["password"], "atpass");
        assert_eq!(at1[0]["fingerprint"], "deadbeef");
        assert_eq!(at1[0]["skip-cert-verify"], true);

        let at2 = parse_json_array("anytls://onlyuser@at2.example.com:8443#AT2");
        assert_eq!(at2[0]["username"], "onlyuser");
        assert_eq!(at2[0]["password"], "onlyuser");

        // Mierus multi-port & port-range
        let mi = parse_json_array(
            "mierus://muser:mpass@m.example.com?port=2090&protocol=TCP&port=9999&protocol=UDP&port=2090-2099&protocol=TCP#M",
        );
        assert_eq!(mi.len(), 3);
        assert_eq!(mi[0]["type"], "mieru");
        assert_eq!(mi[0]["name"], "M:2090/TCP");
        assert_eq!(mi[0]["port"], 2090);
        assert_eq!(mi[1]["name"], "M:9999/UDP");
        assert_eq!(mi[1]["port"], 9999);
        assert_eq!(mi[2]["name"], "M:2090-2099/TCP");
        assert_eq!(mi[2]["port-range"], "2090-2099");

        // Socks5 / HTTP / HTTPS
        let sh = parse_json_array(
            "socks5://c3U6c3A=@sk.example.com:1080#SK\n\
             socks5h://sk2.example.com:1080#SK2\n\
             http://hu:hp@ht.example.com:8080#HT\n\
             https://hts.example.com:443#HTS\n\
             http://noport.example.com#HT-NP",
        );
        assert_eq!(sh.len(), 4);
        assert_eq!(sh[0]["type"], "socks5");
        assert_eq!(sh[0]["username"], "su");
        assert_eq!(sh[0]["password"], "sp");
        assert_eq!(sh[1]["type"], "socks5");
        assert_eq!(sh[2]["type"], "http");
        assert_eq!(sh[3]["type"], "http");
        assert_eq!(sh[3]["tls"], true);
    }

    #[test]
    fn duplicate_names_unicode_emoji_and_base64_bundles() {
        // Duplicate names with CJK + Emoji
        let dup_input = [
            "trojan://pw@d1.example.com:443#%F0%9F%87%AD%F0%9F%87%B0%20%E9%A6%99%E6%B8%AF%2001",
            "trojan://pw@d2.example.com:443#%F0%9F%87%AD%F0%9F%87%B0%20%E9%A6%99%E6%B8%AF%2001",
            "trojan://pw@d3.example.com:443#%F0%9F%87%AD%F0%9F%87%B0%20%E9%A6%99%E6%B8%AF%2001",
        ]
        .join("\n");
        let dups = parse_json_array(&dup_input);
        let names: Vec<&str> = dups.iter().map(|n| n["name"].as_str().unwrap()).collect();
        assert_eq!(names, vec!["🇭🇰 香港 01", "🇭🇰 香港 01-01", "🇭🇰 香港 01-02"]);

        // Failed vless line still consumes name counter before host/port validation
        let consumed = parse_json_array(
            "vless://11111111-2222-4333-8444-555555555555@noport.example.com#Same\n\
             vless://11111111-2222-4333-8444-555555555555@ok.example.com:443#Same",
        );
        assert_eq!(consumed.len(), 1);
        assert_eq!(consumed[0]["name"], "Same-01");

        // Whole-body padded & raw base64 bundles
        let raw_bundle =
            "ss://YWVzLTI1Ni1nY206cHcx@1.1.1.1:8388#N1\r\n\r\ntrojan://pw2@2.2.2.2:443#N2\r\n";
        let b64_pad = STANDARD.encode(raw_bundle);
        let b64_raw = STANDARD_NO_PAD.encode(raw_bundle);
        assert_eq!(count(&b64_pad), 2);
        assert_eq!(count(&b64_raw), 2);
        assert_eq!(convert(&b64_pad).yaml, convert(&b64_raw).yaml);
    }

    #[test]
    fn yaml_formatting_and_quoting_contract() {
        let out = convert(
            "ss://aes-256-gcm:pw@1.2.3.4:8388#节点 A\n\
             trojan://pw@t.example.com:443#a: b \"c\" \\d\n\
             trojan://pw@t.example.com:443#12345\n\
             hysteria2://pw@h.example.com:443?alpn=h3,h2#true",
        );
        assert_eq!(out.count, 4);
        assert_eq!(out.skipped, 0);
        assert_eq!(out.error, "");
        assert!(out.yaml.starts_with("proxies:\n  - name: 节点 A\n"));
        assert!(out.yaml.contains("\n    type: ss\n"));
        assert!(out.yaml.contains("\n    port: 8388\n"));
        assert!(out.yaml.contains("  - name: \"a: b \\\"c\\\" \\\\d\"\n"));
        assert!(out.yaml.contains("  - name: \"12345\"\n"));
        assert!(out.yaml.contains("  - name: \"true\"\n"));
        let doc = concord_config::yaml::parse_document(&out.yaml).unwrap();
        let nodes = doc.root["proxies"].as_array().unwrap();
        assert!(
            nodes
                .iter()
                .any(|node| node["alpn"] == serde_json::json!(["h3", "h2"]))
        );
        assert!(out.yaml.ends_with('\n'));
        assert!(!out.yaml.contains('\t'));
    }

    #[test]
    fn bad_port_and_bad_escape_are_rejected() {
        let out = convert(
            "trojan://pw@a.example.com:abc#badport\n\
             trojan://pw@a.example.com:443#a%b\n\
             trojan://pw@ok.example.com:443#good",
        );
        assert_eq!(out.count, 1);
        assert_eq!(out.skipped, 2);
        let parsed = parse_json_array(
            "trojan://pw@a.example.com:abc#badport\n\
             trojan://pw@a.example.com:443#a%b\n\
             trojan://pw@ok.example.com:443#good",
        );
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0]["name"], "good");
    }

    #[test]
    fn vless_and_trojan_ws_path_embedded_early_data() {
        let vl = parse_json_array(
            "vless://11111111-2222-4333-8444-555555555555@edge.example.com:443?encryption=none&security=tls&sni=app.example.com&type=ws&host=app.example.com&path=%2Fvl-path%3Fed%3D2048#VL-ED",
        );
        assert_eq!(vl.len(), 1);
        assert_eq!(vl[0]["ws-opts"]["path"], "/vl-path");
        assert_eq!(vl[0]["ws-opts"]["max-early-data"], 2048);
        assert_eq!(
            vl[0]["ws-opts"]["early-data-header-name"],
            "Sec-WebSocket-Protocol"
        );
        assert_eq!(vl[0]["ws-opts"]["headers"]["Host"], "app.example.com");

        let vl_keep = parse_json_array(
            "vless://11111111-2222-4333-8444-555555555555@edge.example.com:443?security=tls&type=ws&host=app.example.com&path=%2Fvl%3Ffoo%3Dbar%26ed%3D1024%26eh%3DX-ED#VL-KEEP",
        );
        assert_eq!(vl_keep.len(), 1);
        assert_eq!(vl_keep[0]["ws-opts"]["path"], "/vl?foo=bar");
        assert_eq!(vl_keep[0]["ws-opts"]["max-early-data"], 1024);
        assert_eq!(vl_keep[0]["ws-opts"]["early-data-header-name"], "X-ED");

        let tj = parse_json_array(
            "trojan://secret@edge.example.com:443?security=tls&sni=app.example.com&type=ws&host=app.example.com&path=%2Ftr-path%3Fed%3D2048#TJ-ED",
        );
        assert_eq!(tj.len(), 1);
        assert_eq!(tj[0]["ws-opts"]["path"], "/tr-path");
        assert_eq!(tj[0]["ws-opts"]["max-early-data"], 2048);
        assert_eq!(
            tj[0]["ws-opts"]["early-data-header-name"],
            "Sec-WebSocket-Protocol"
        );

        let tj_no_sni = parse_json_array(
            "trojan://secret@edge.example.com:443?type=ws&host=front.example.com&path=%2Ftr%3Fed%3D2048#TJ-HOST",
        );
        assert_eq!(tj_no_sni.len(), 1);
        assert_eq!(tj_no_sni[0]["ws-opts"]["path"], "/tr");
        assert_eq!(
            tj_no_sni[0]["ws-opts"]["headers"]["Host"],
            "front.example.com"
        );
        assert_eq!(tj_no_sni[0]["ws-opts"]["max-early-data"], 2048);

        let vl_bad_ed = parse_json_array(
            "vless://11111111-2222-4333-8444-555555555555@edge.example.com:443?security=tls&type=ws&path=%2Fvl%3Fed%3Dabc#VL-BAD",
        );
        assert_eq!(vl_bad_ed.len(), 1);
        assert_eq!(vl_bad_ed[0]["ws-opts"]["path"], "/vl?ed=abc");
        assert!(vl_bad_ed[0]["ws-opts"].get("max-early-data").is_none());
    }
}
