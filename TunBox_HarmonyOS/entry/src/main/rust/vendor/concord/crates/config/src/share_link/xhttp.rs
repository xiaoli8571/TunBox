use serde_json::{Value, json};

use crate::Map;

const TEXT_FIELDS: &[(&str, &str)] = &[
    ("sessionPlacement", "session-placement"),
    ("sessionKey", "session-key"),
    ("xPaddingKey", "x-padding-key"),
    ("xPaddingHeader", "x-padding-header"),
    ("xPaddingPlacement", "x-padding-placement"),
    ("xPaddingMethod", "x-padding-method"),
    ("uplinkHTTPMethod", "uplink-http-method"),
    ("sessionIDPlacement", "session-placement"),
    ("sessionIDKey", "session-key"),
    ("sessionTable", "session-table"),
    ("sessionIDTable", "session-table"),
    ("seqPlacement", "seq-placement"),
    ("seqKey", "seq-key"),
    ("uplinkDataPlacement", "uplink-data-placement"),
    ("uplinkDataKey", "uplink-data-key"),
];

const NUMBER_FIELDS: &[(&str, &str)] = &[
    ("uplinkChunkSize", "uplink-chunk-size"),
    ("scMaxEachPostBytes", "sc-max-each-post-bytes"),
    ("scMinPostsIntervalMs", "sc-min-posts-interval-ms"),
];

fn non_empty(extra: &Map, key: &str) -> Option<String> {
    match extra.get(key) {
        Some(Value::String(text)) if !text.is_empty() => Some(text.clone()),
        _ => None,
    }
}

fn whole(value: &Value) -> Option<i64> {
    value.as_f64().map(|f| f as i64)
}

fn whole_text(value: Option<&Value>) -> Option<String> {
    match value {
        Some(Value::String(text)) if !text.is_empty() => Some(text.clone()),
        Some(number @ Value::Number(_)) => whole(number).map(|n| n.to_string()),
        _ => None,
    }
}

fn reuse(xmux: &Map) -> Map {
    let mut out = Map::new();
    for (src, dst) in [
        ("maxConnections", "max-connections"),
        ("maxConcurrency", "max-concurrency"),
        ("cMaxReuseTimes", "c-max-reuse-times"),
        ("hMaxRequestTimes", "h-max-request-times"),
        ("hMaxReusableSecs", "h-max-reusable-secs"),
    ] {
        if let Some(text) = whole_text(xmux.get(src)) {
            out.insert(dst.into(), json!(text));
        }
    }
    if let Some(n) = xmux.get("hKeepAlivePeriod").and_then(whole) {
        out.insert("h-keep-alive-period".into(), json!(n));
    }
    out
}

fn insert_non_empty(dst: &mut Map, key: &str, map: Map) {
    if !map.is_empty() {
        dst.insert(key.into(), Value::Object(map));
    }
}

fn copy_headers(src: &Map, dst: &mut Map) {
    if let Some(Value::Object(headers)) = src.get("headers") {
        insert_non_empty(dst, "headers", headers.clone());
    }
}

fn copy_xmux_reuse(src: &Map, dst: &mut Map) {
    if let Some(Value::Object(xmux)) = src.get("xmux") {
        insert_non_empty(dst, "reuse-settings", reuse(xmux));
    }
}

pub fn apply_extra(extra: &Map, opts: &mut Map) {
    copy_headers(extra, opts);
    if extra.get("noGRPCHeader") == Some(&Value::Bool(true)) {
        opts.insert("no-grpc-header".into(), Value::Bool(true));
    }
    if let Some(Value::Bool(mode)) = extra.get("xPaddingObfsMode") {
        opts.insert("x-padding-obfs-mode".into(), Value::Bool(*mode));
    }
    copy_text_fields(extra, opts, TEXT_FIELDS);
    if let Some(text) = whole_text(extra.get("xPaddingBytes")) {
        opts.insert("x-padding-bytes".into(), json!(text));
    }
    if let Some(text) = whole_text(extra.get("sessionIDLength"))
        .or_else(|| whole_text(extra.get("sessionLength")))
    {
        opts.insert("session-length".into(), json!(text));
    }
    for (src, dst) in NUMBER_FIELDS {
        if let Some(n) = extra.get(*src).filter(|v| v.is_number()).and_then(whole) {
            opts.insert((*dst).into(), json!(n));
        } else if let Some(text) = non_empty(extra, src) {
            opts.insert((*dst).into(), json!(text));
        }
    }
    copy_xmux_reuse(extra, opts);
    if let Some(Value::Object(settings)) = extra.get("downloadSettings") {
        insert_non_empty(opts, "download-settings", download_settings(settings));
    }
}

fn copy_text_fields(src: &Map, dst: &mut Map, pairs: &[(&str, &str)]) {
    for (from, to) in pairs {
        if let Some(value) = non_empty(src, from) {
            dst.insert((*to).into(), json!(value));
        }
    }
}

fn download_settings(settings: &Map) -> Map {
    let mut download = Map::new();
    copy_text_fields(settings, &mut download, &[("address", "server")]);
    if let Some(port) = settings.get("port").and_then(whole) {
        download.insert("port".into(), json!(port));
    }
    let sec = non_empty(settings, "security")
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();
    if sec == "tls" || sec == "reality" {
        download.insert("tls".into(), Value::Bool(true));
        if let Some(Value::Object(tls)) = settings.get("tlsSettings") {
            copy_text_fields(
                tls,
                &mut download,
                &[
                    ("serverName", "servername"),
                    ("fingerprint", "client-fingerprint"),
                ],
            );
            if let Some(Value::Array(items)) = tls.get("alpn") {
                let alpn: Vec<_> = items
                    .iter()
                    .filter_map(|v| v.as_str().map(Value::from))
                    .collect();
                if !alpn.is_empty() {
                    download.insert("alpn".into(), Value::Array(alpn));
                }
            }
            if tls.get("allowInsecure") == Some(&Value::Bool(true)) {
                download.insert("skip-cert-verify".into(), Value::Bool(true));
            }
        }
        if sec == "reality"
            && let Some(Value::Object(reality)) = settings.get("realitySettings")
        {
            for (src, dst) in [("serverName", "servername"), ("fingerprint", "client-fingerprint")] {
                if !download.contains_key(dst) {
                    if let Some(text) = non_empty(reality, src) {
                        download.insert(dst.into(), json!(text));
                    }
                }
            }
            let mut opts = Map::new();
            copy_text_fields(
                reality,
                &mut opts,
                &[("publicKey", "public-key"), ("shortId", "short-id")],
            );
            insert_non_empty(&mut download, "reality-opts", opts);
        }
    }
    if let Some(Value::Object(xhttp)) = settings.get("xhttpSettings") {
        copy_text_fields(xhttp, &mut download, &[("path", "path"), ("host", "host")]);
        copy_headers(xhttp, &mut download);
        if let Some(Value::Object(ds_extra)) = xhttp.get("extra") {
            copy_xmux_reuse(ds_extra, &mut download);
        }
    }
    download
}
