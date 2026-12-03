//! Host-side CLI bridge (`tunbox-rust-cli`) used for:
//! 1. Automated differential verification against original ArkTS modules.
//! 2. Node 24 regression gate shim (`scripts/rust-native-shim.mjs`) so every
//!    `scripts/verify-*.mjs` executes the real compiled Rust engine on host.
//!
//! Protocol: reads a single JSON object `{ "op": "...", "args": [...] }` from stdin
//! and writes `{ "ok": true, "value": ... }` or `{ "ok": false, "error": "..." }` to stdout.

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::io::{self, Read};
use tunbox_core_napi::backup_crypto;
use tunbox_core_napi::body_dispatch;
use tunbox_core_napi::clash_config_generator::{
    self, GenerateRequestDto, ProxyGroupDto, ProxyNodeDto, SubDnsUpstreamDto,
};
use tunbox_core_napi::http_body_codec;
use tunbox_core_napi::smart_selector::{self, NodeCandidate, SelectorOptions};
use tunbox_core_napi::sub_converter;
use tunbox_core_napi::uri_node_parser;
use tunbox_core_napi::yaml_merger::{self, MergedProxy, YamlError};

#[derive(Deserialize)]
struct Request {
    op: String,
    #[serde(default)]
    args: Vec<Value>,
}

#[derive(Serialize)]
struct Response {
    ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    value: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
}

fn arg_str(args: &[Value], idx: usize) -> &str {
    args.get(idx).and_then(Value::as_str).unwrap_or("")
}

fn arg_f64(args: &[Value], idx: usize) -> f64 {
    args.get(idx).and_then(Value::as_f64).unwrap_or(0.0)
}

fn dispatch(req: Request) -> Result<Value, String> {
    let a = &req.args;
    match req.op.as_str() {
        // ── Phase 2: BackupCrypto ──
        "backupEncrypt" | "backupEncryptAsync" => {
            Ok(Value::String(backup_crypto::encrypt_json(arg_str(a, 0), arg_str(a, 1))))
        }
        "backupDecrypt" | "backupDecryptAsync" => {
            Ok(Value::String(backup_crypto::decrypt_json(arg_str(a, 0), arg_str(a, 1))))
        }
        "backupIsEncrypted" => Ok(Value::Bool(backup_crypto::is_encrypted(arg_str(a, 0)))),

        // ── Phase 2: HttpBodyCodec (bytes passed as base64) ──
        "httpBodyLooksCompressed" => {
            let bytes = B64
                .decode(arg_str(a, 0).as_bytes())
                .map_err(|e| format!("bad base64 input: {e}"))?;
            Ok(Value::Bool(http_body_codec::looks_compressed(&bytes)))
        }
        "httpBodyDecompress" => {
            let bytes = B64
                .decode(arg_str(a, 0).as_bytes())
                .map_err(|e| format!("bad base64 input: {e}"))?;
            let out = http_body_codec::decompress(&bytes)?;
            Ok(Value::String(B64.encode(&out)))
        }

        // ── Phase 2: BodyDispatch ──
        "bodyDispatchClassify" => {
            let res = body_dispatch::classify(arg_str(a, 0));
            let s = serde_json::to_string(&res).map_err(|e| e.to_string())?;
            Ok(Value::String(s))
        }

        // ── Phase 2: UriNodeParser ──
        "uriParse" => {
            let res = uri_node_parser::parse(arg_str(a, 0), arg_str(a, 1));
            let s = serde_json::to_string(&res).map_err(|e| e.to_string())?;
            Ok(Value::String(s))
        }
        "uriBase64Decode" => Ok(Value::String(uri_node_parser::base64_decode(arg_str(a, 0)))),
        "uriIsBase64Text" => Ok(Value::Bool(uri_node_parser::is_base64_text(arg_str(a, 0)))),
        "uriPercentDecode" => Ok(Value::String(uri_node_parser::percent_decode(arg_str(a, 0)))),
        "uriSplitPortHopping" => {
            let (p1, p2) = uri_node_parser::split_port_hopping(arg_str(a, 0));
            let s = serde_json::to_string(&[p1, p2]).map_err(|e| e.to_string())?;
            Ok(Value::String(s))
        }

        // ── Phase 2: SmartSelector ──
        "smartScoreOf" => {
            let cand: NodeCandidate = serde_json::from_str(arg_str(a, 0)).unwrap_or_default();
            let now_ms = arg_f64(a, 1);
            let opts: Option<SelectorOptions> = {
                let s = arg_str(a, 2);
                if s.is_empty() { None } else { serde_json::from_str(s).ok() }
            };
            Ok(json!(smart_selector::score_of(&cand, now_ms, opts.as_ref())))
        }
        "smartRankNodes" => {
            let list: Vec<NodeCandidate> = serde_json::from_str(arg_str(a, 0)).unwrap_or_default();
            let now_ms = arg_f64(a, 1);
            let opts: Option<SelectorOptions> = {
                let s = arg_str(a, 2);
                if s.is_empty() { None } else { serde_json::from_str(s).ok() }
            };
            let ranked = smart_selector::rank_nodes(&list, now_ms, opts.as_ref());
            let s = serde_json::to_string(&ranked).map_err(|e| e.to_string())?;
            Ok(Value::String(s))
        }
        "smartNextBestNode" => {
            let cur_s = arg_str(a, 0);
            let cur: Option<NodeCandidate> = if cur_s.is_empty() || cur_s == "null" {
                None
            } else {
                serde_json::from_str(cur_s).ok()
            };
            let list: Vec<NodeCandidate> = serde_json::from_str(arg_str(a, 1)).unwrap_or_default();
            let now_ms = arg_f64(a, 2);
            let opts: Option<SelectorOptions> = {
                let s = arg_str(a, 3);
                if s.is_empty() { None } else { serde_json::from_str(s).ok() }
            };
            let next = smart_selector::next_best_node(cur.as_ref(), &list, now_ms, opts.as_ref());
            let s = serde_json::to_string(&next).map_err(|e| e.to_string())?;
            Ok(Value::String(s))
        }
        "smartFailoverAllowed" => {
            let cur_s = arg_str(a, 0);
            let cur: Option<NodeCandidate> = if cur_s.is_empty() || cur_s == "null" {
                None
            } else {
                serde_json::from_str(cur_s).ok()
            };
            let consec = arg_f64(a, 1);
            let now_ms = arg_f64(a, 2);
            let opts: Option<SelectorOptions> = {
                let s = arg_str(a, 3);
                if s.is_empty() { None } else { serde_json::from_str(s).ok() }
            };
            Ok(Value::Bool(smart_selector::failover_allowed(
                cur.as_ref(),
                consec,
                now_ms,
                opts.as_ref(),
            )))
        }
        "smartMarkSuccess" => {
            let cand: NodeCandidate = serde_json::from_str(arg_str(a, 0)).unwrap_or_default();
            let now_ms = arg_f64(a, 1);
            let out = smart_selector::mark_success(&cand, now_ms);
            let s = serde_json::to_string(&out).map_err(|e| e.to_string())?;
            Ok(Value::String(s))
        }
        "smartMarkFailure" => {
            let cand: NodeCandidate = serde_json::from_str(arg_str(a, 0)).unwrap_or_default();
            let now_ms = arg_f64(a, 1);
            let opts: Option<SelectorOptions> = {
                let s = arg_str(a, 2);
                if s.is_empty() { None } else { serde_json::from_str(s).ok() }
            };
            let out = smart_selector::mark_failure(&cand, now_ms, opts.as_ref());
            let s = serde_json::to_string(&out).map_err(|e| e.to_string())?;
            Ok(Value::String(s))
        }

        // ── Phase 3: YamlMerger ──
        "yamlSequenceItemNames" => {
            let out = yaml_merger::sequence_item_names(arg_str(a, 0), arg_str(a, 1));
            let s = serde_json::to_string(&out).map_err(|e| e.to_string())?;
            Ok(Value::String(s))
        }
        "yamlExtractSection" => Ok(Value::String(yaml_merger::extract_section(
            arg_str(a, 0),
            arg_str(a, 1),
        ))),
        "yamlExtractDnsProxyServers" => {
            let out = yaml_merger::extract_dns_proxy_servers(arg_str(a, 0));
            let s = serde_json::to_string(&out).map_err(|e| e.to_string())?;
            Ok(Value::String(s))
        }
        "yamlExtractDnsPolicyPairs" => {
            let out = yaml_merger::extract_dns_policy_pairs(arg_str(a, 0));
            let s = serde_json::to_string(&out).map_err(|e| e.to_string())?;
            Ok(Value::String(s))
        }
        "yamlRemoveSection" => Ok(Value::String(yaml_merger::remove_section(
            arg_str(a, 0),
            arg_str(a, 1),
        ))),
        "yamlProxyItemGroups" => {
            let out = yaml_merger::proxy_item_groups(arg_str(a, 0));
            let s = serde_json::to_string(&out).map_err(|e| e.to_string())?;
            Ok(Value::String(s))
        }
        "yamlUnescapeDoubleQuoted" => Ok(Value::String(yaml_merger::unescape_double_quoted(
            arg_str(a, 0),
        ))),
        "yamlHasStructuredSlots" => Ok(Value::Bool(yaml_merger::has_structured_slots(arg_str(a, 0)))),
        "yamlIsRelayType" => Ok(Value::Bool(yaml_merger::is_relay_type(arg_str(a, 0)))),
        "yamlSupportsAlpn" => Ok(Value::Bool(yaml_merger::supports_alpn(arg_str(a, 0)))),
        "yamlUsesSniKey" => Ok(Value::Bool(yaml_merger::uses_sni_key(arg_str(a, 0)))),
        "yamlIsSafeExtraKey" => Ok(Value::Bool(yaml_merger::is_safe_extra_key(arg_str(a, 0)))),
        "yamlParseExtraOpts" => {
            let out = yaml_merger::parse_extra_opts(arg_str(a, 0));
            let s = serde_json::to_string(&out).map_err(|e| e.to_string())?;
            Ok(Value::String(s))
        }
        "yamlDialerProxyTarget" => {
            let p: MergedProxy = serde_json::from_str(arg_str(a, 0)).unwrap_or_default();
            Ok(Value::String(yaml_merger::dialer_proxy_target(&p)))
        }
        "yamlParseProxyItem" => {
            let lines: Vec<String> = serde_json::from_str(arg_str(a, 0)).unwrap_or_default();
            let payload = match yaml_merger::parse_proxy_item(&lines) {
                Ok(proxy) => json!({ "ok": true, "proxy": proxy }),
                Err(YamlError::Node(msg)) => json!({ "ok": false, "kind": "node", "message": msg }),
                Err(YamlError::Merge(msg)) => {
                    json!({ "ok": false, "kind": "input", "message": msg })
                }
            };
            Ok(Value::String(payload.to_string()))
        }
        "yamlNormalizeBandwidth" => Ok(Value::String(yaml_merger::normalize_bandwidth(
            arg_str(a, 0),
        ))),
        "yamlNormalizeAlpnList" => Ok(Value::String(yaml_merger::normalize_alpn_list(
            arg_str(a, 0),
        ))),
        "yamlIdentityFingerprint" => {
            let p: MergedProxy = serde_json::from_str(arg_str(a, 0)).unwrap_or_default();
            Ok(Value::String(yaml_merger::identity_fingerprint(&p)))
        }
        "yamlToYaml" => {
            let proxies: Vec<MergedProxy> = serde_json::from_str(arg_str(a, 0)).unwrap_or_default();
            let payload = match yaml_merger::to_yaml(&proxies) {
                Ok(yaml) => json!({ "ok": true, "yaml": yaml }),
                Err(YamlError::Node(msg)) => json!({ "ok": false, "kind": "node", "message": msg }),
                Err(YamlError::Merge(msg)) => {
                    json!({ "ok": false, "kind": "input", "message": msg })
                }
            };
            Ok(Value::String(payload.to_string()))
        }
        "yamlMerge" => {
            let yamls: Vec<String> = serde_json::from_str(arg_str(a, 0)).unwrap_or_default();
            let src = arg_str(a, 1);
            let prev = arg_str(a, 2);
            let payload = match yaml_merger::merge(&yamls, src, prev) {
                Ok(result) => json!({ "ok": true, "result": result }),
                Err(YamlError::Node(msg)) => json!({ "ok": false, "kind": "node", "message": msg }),
                Err(YamlError::Merge(msg)) => {
                    json!({ "ok": false, "kind": "input", "message": msg })
                }
            };
            Ok(Value::String(payload.to_string()))
        }

        // ── Phase 3: SubConverter ──
        "subConvert" => {
            let out = sub_converter::convert(arg_str(a, 0));
            let s = serde_json::to_string(&out).map_err(|e| e.to_string())?;
            Ok(Value::String(s))
        }
        "subConvertToJson" => Ok(Value::String(sub_converter::convert_to_json(arg_str(a, 0)))),
        "subCount" => Ok(json!(sub_converter::count(arg_str(a, 0)))),

        // ── Phase 3: ClashConfigGenerator ──
        "clashGenerate" => {
            let req: GenerateRequestDto = serde_json::from_str(arg_str(a, 0)).unwrap_or_default();
            let resp = clash_config_generator::generate(&req);
            let s = serde_json::to_string(&resp).map_err(|e| e.to_string())?;
            Ok(Value::String(s))
        }
        "clashValidateYamlOverride" => Ok(Value::Bool(
            clash_config_generator::validate_yaml_override(arg_str(a, 0)),
        )),
        "clashNormalizeRuleLine" => Ok(Value::String(
            clash_config_generator::normalize_rule_line(arg_str(a, 0)),
        )),
        "clashParseProviderBlocks" => {
            let lines: Vec<String> = serde_json::from_str(arg_str(a, 0)).unwrap_or_default();
            let out = clash_config_generator::parse_provider_blocks(&lines);
            let s = serde_json::to_string(&out).map_err(|e| e.to_string())?;
            Ok(Value::String(s))
        }
        "clashProviderBlockKeyNames" => {
            let lines: Vec<String> = serde_json::from_str(arg_str(a, 0)).unwrap_or_default();
            let out = clash_config_generator::provider_block_key_names(&lines);
            let s = serde_json::to_string(&out).map_err(|e| e.to_string())?;
            Ok(Value::String(s))
        }
        "clashNormalizeProviderBlock" => {
            let lines: Vec<String> = serde_json::from_str(arg_str(a, 0)).unwrap_or_default();
            let out = clash_config_generator::normalize_provider_block(&lines);
            let s = serde_json::to_string(&out).map_err(|e| e.to_string())?;
            Ok(Value::String(s))
        }
        "clashSplitKeyValue" => {
            let out = clash_config_generator::split_key_value(arg_str(a, 0));
            let s = serde_json::to_string(&out).map_err(|e| e.to_string())?;
            Ok(Value::String(s))
        }
        "clashSplitTopLevelBlocks" => {
            let lines: Vec<String> = serde_json::from_str(arg_str(a, 0)).unwrap_or_default();
            let out = clash_config_generator::split_top_level_blocks(&lines);
            let s = serde_json::to_string(&out).map_err(|e| e.to_string())?;
            Ok(Value::String(s))
        }
        "clashStripTopLevelBlocks" => {
            let lines: Vec<String> = serde_json::from_str(arg_str(a, 0)).unwrap_or_default();
            let keys: Vec<String> = serde_json::from_str(arg_str(a, 1)).unwrap_or_default();
            let out = clash_config_generator::strip_top_level_blocks(&lines, &keys);
            let s = serde_json::to_string(&out).map_err(|e| e.to_string())?;
            Ok(Value::String(s))
        }
        "clashNormalizeOverrideBooleans" => {
            let lines: Vec<String> = serde_json::from_str(arg_str(a, 0)).unwrap_or_default();
            let out = clash_config_generator::normalize_override_booleans(&lines);
            let s = serde_json::to_string(&out).map_err(|e| e.to_string())?;
            Ok(Value::String(s))
        }
        "clashProxyGroupKey" => {
            let g: ProxyGroupDto = serde_json::from_str(arg_str(a, 0)).unwrap_or_default();
            Ok(Value::String(clash_config_generator::proxy_group_key(&g)))
        }
        "clashSafeGroupUrl" => Ok(Value::String(clash_config_generator::safe_group_url(
            arg_str(a, 0),
        ))),
        "clashClampGroupInterval" => Ok(json!(clash_config_generator::clamp_group_interval(
            arg_f64(a, 0) as i32
        ))),
        "clashParseProxyGroupSelections" => {
            let out = clash_config_generator::parse_proxy_group_selections(arg_str(a, 0));
            let s = serde_json::to_string(&out).map_err(|e| e.to_string())?;
            Ok(Value::String(s))
        }
        "clashUsesName" => {
            let nodes: Vec<ProxyNodeDto> = serde_json::from_str(arg_str(a, 0)).unwrap_or_default();
            let groups: Vec<ProxyGroupDto> =
                serde_json::from_str(arg_str(a, 1)).unwrap_or_default();
            Ok(Value::Bool(clash_config_generator::uses_name(
                &nodes,
                &groups,
                arg_str(a, 2),
            )))
        }
        "clashPlanProxyGroups" => {
            let groups: Vec<ProxyGroupDto> =
                serde_json::from_str(arg_str(a, 0)).unwrap_or_default();
            let nodes: Vec<ProxyNodeDto> = serde_json::from_str(arg_str(a, 1)).unwrap_or_default();
            let out = clash_config_generator::plan_proxy_groups(&groups, &nodes);
            let s = serde_json::to_string(&out).map_err(|e| e.to_string())?;
            Ok(Value::String(s))
        }
        "clashNormalizeCustomRules" => {
            let values: Vec<String> = serde_json::from_str(arg_str(a, 0)).unwrap_or_default();
            let out = clash_config_generator::normalize_custom_rules(&values);
            let s = serde_json::to_string(&out).map_err(|e| e.to_string())?;
            Ok(Value::String(s))
        }
        "clashValidateCustomRuleDetailed" => Ok(Value::String(
            clash_config_generator::validate_custom_rule_detailed(arg_str(a, 0)),
        )),
        "clashDebugDomainMatch" => {
            let rules: Vec<String> = serde_json::from_str(arg_str(a, 1)).unwrap_or_default();
            Ok(Value::String(clash_config_generator::debug_domain_match(
                arg_str(a, 0),
                &rules,
            )))
        }
        "clashDropReasonFor" => {
            let node: ProxyNodeDto = serde_json::from_str(arg_str(a, 0)).unwrap_or_default();
            Ok(Value::String(
                clash_config_generator::drop_reason_for(&node).to_string(),
            ))
        }
        "clashCountDroppedNodes" => {
            let nodes: Vec<ProxyNodeDto> = serde_json::from_str(arg_str(a, 0)).unwrap_or_default();
            let out = clash_config_generator::count_dropped_nodes(&nodes);
            let s = serde_json::to_string(&out).map_err(|e| e.to_string())?;
            Ok(Value::String(s))
        }
        "clashEnsureUniqueProxyNames" => {
            let mut nodes: Vec<ProxyNodeDto> =
                serde_json::from_str(arg_str(a, 0)).unwrap_or_default();
            let renamed = clash_config_generator::ensure_unique_proxy_names(&mut nodes);
            let payload = json!({ "renamed": renamed, "nodes": nodes });
            Ok(Value::String(payload.to_string()))
        }
        "clashProxyYamlLine" => {
            let node: ProxyNodeDto = serde_json::from_str(arg_str(a, 0)).unwrap_or_default();
            Ok(Value::String(clash_config_generator::proxy_yaml_line(&node)))
        }
        "clashNormalizeNameservers" => {
            let values: Vec<String> = serde_json::from_str(arg_str(a, 0)).unwrap_or_default();
            let out = clash_config_generator::normalize_nameservers(&values);
            let s = serde_json::to_string(&out).map_err(|e| e.to_string())?;
            Ok(Value::String(s))
        }
        "clashNormalizeNameserver" => Ok(Value::String(
            clash_config_generator::normalize_nameserver(arg_str(a, 0)),
        )),
        "clashNormalizeDnsUpstreams" => {
            let ups: Vec<SubDnsUpstreamDto> =
                serde_json::from_str(arg_str(a, 0)).unwrap_or_default();
            let nodes: Vec<ProxyNodeDto> = serde_json::from_str(arg_str(a, 1)).unwrap_or_default();
            let out = clash_config_generator::normalize_dns_upstreams(&ups, &nodes);
            let s = serde_json::to_string(&out).map_err(|e| e.to_string())?;
            Ok(Value::String(s))
        }
        "clashNormalizeDnsPolicies" => {
            let pairs: Vec<[String; 2]> =
                serde_json::from_str(arg_str(a, 0)).unwrap_or_default();
            let nodes: Vec<ProxyNodeDto> = serde_json::from_str(arg_str(a, 1)).unwrap_or_default();
            let out = clash_config_generator::normalize_dns_policies(&pairs, &nodes);
            let s = serde_json::to_string(&out).map_err(|e| e.to_string())?;
            Ok(Value::String(s))
        }
        "clashEscapeYaml" => Ok(Value::String(clash_config_generator::escape_yaml(
            arg_str(a, 0),
        ))),
        "clashSanitizeFileKey" => Ok(Value::String(clash_config_generator::sanitize_file_key(
            arg_str(a, 0),
        ))),
        "clashSanitizeControlChars" => Ok(Value::String(
            clash_config_generator::sanitize_control_chars(arg_str(a, 0)),
        )),
        "clashRequiredPorts" => {
            let out = clash_config_generator::required_ports();
            let s = serde_json::to_string(&out).map_err(|e| e.to_string())?;
            Ok(Value::String(s))
        }

        other => Err(format!("unknown op: {other}")),
    }
}

fn main() {
    let mut input = String::new();
    if let Err(e) = io::stdin().read_to_string(&mut input) {
        let resp = Response {
            ok: false,
            value: None,
            error: Some(format!("stdin read error: {e}")),
        };
        println!("{}", serde_json::to_string(&resp).unwrap_or_default());
        return;
    }
    let req: Request = match serde_json::from_str(&input) {
        Ok(r) => r,
        Err(e) => {
            let resp = Response {
                ok: false,
                value: None,
                error: Some(format!("invalid json request: {e}")),
            };
            println!("{}", serde_json::to_string(&resp).unwrap_or_default());
            return;
        }
    };
    let resp = match dispatch(req) {
        Ok(v) => Response {
            ok: true,
            value: Some(v),
            error: None,
        },
        Err(e) => Response {
            ok: false,
            value: None,
            error: Some(e),
        },
    };
    println!("{}", serde_json::to_string(&resp).unwrap_or_default());
}
