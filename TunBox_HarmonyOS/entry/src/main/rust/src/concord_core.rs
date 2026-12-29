//! TunBox HarmonyOS lifecycle bridge on the Concord core.
//!
//! Replaces the former Meow/Paws lifecycle. TunBox keeps its native NAPI surface,
//! Clash REST consumers (proxy selection, rules, connections, logs, delays), and
//! self-developed Rust modules; data plane, TUN, rules, protocols (TUIC/XHTTP/…)
//! run natively inside Concord.

#![cfg(target_env = "ohos")]

use std::fs;
use std::os::fd::OwnedFd;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use concord_api::{Origin, Reload};
use concord_embed::{EmbedOptions, Log, Process};
use concord_engine::{HostProfile, InheritedTun};
use parking_lot::Mutex;
use serde::Serialize;
use serde_json::Value;

use crate::concord_platform::OhosConcordPlatform;
use crate::napi_sys::{hilog_error, hilog_info};

struct BridgeCore {
    core: concord_embed::Core,
    platform: Arc<OhosConcordPlatform>,
}

impl AsRef<concord_embed::Core> for BridgeCore {
    fn as_ref(&self) -> &concord_embed::Core {
        &self.core
    }
}

static PROCESS: Process<BridgeCore> = Process::new();
static OPERATION: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
static EPOCH: AtomicU64 = AtomicU64::new(0);
static LAST_ERROR: Mutex<String> = Mutex::new(String::new());
static RUNTIME: std::sync::OnceLock<std::result::Result<tokio::runtime::Runtime, String>> =
    std::sync::OnceLock::new();

fn runtime() -> anyhow::Result<&'static tokio::runtime::Runtime> {
    RUNTIME
        .get_or_init(|| {
            tokio::runtime::Builder::new_multi_thread()
                .worker_threads(4)
                .enable_all()
                .thread_name("tunbox-concord")
                .build()
                .map_err(|e| e.to_string())
        })
        .as_ref()
        .map_err(|e| anyhow::anyhow!("Concord runtime: {e}"))
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct StartResult {
    pub ok: bool,
    pub diagnostic: String,
}

pub fn begin_operation() -> u64 {
    EPOCH.fetch_add(1, Ordering::AcqRel).wrapping_add(1)
}

pub fn last_error() -> String {
    LAST_ERROR.lock().clone()
}

pub fn core_version() -> String {
    format!("Concord {}", concord_engine::VERSION)
}

pub fn alive() -> bool {
    PROCESS
        .get()
        .map(|b| {
            let eng = b.core.control().engine();
            eng.is_configured() && eng.is_running()
        })
        .unwrap_or(false)
}

fn ensure_core() -> anyhow::Result<&'static BridgeCore> {
    if let Some(existing) = PROCESS.get() {
        return Ok(existing);
    }
    let log = Log {
        info: |msg: &str| hilog_info(&format!("Concord: {msg}")),
        error: |msg: &str| hilog_error(&format!("Concord error: {msg}")),
    };
    let started = PROCESS.start(log, || {
        let (core, platform) = concord_embed::Core::new(
            EmbedOptions {
                host: HostProfile::ohos(),
                capabilities: &["tun.inherited", "host.protect"],
                workers: Some(std::num::NonZeroUsize::new(4).unwrap()),
                profile_controller: true,
            },
            Some(Arc::new(|| crate::napi_sys::flush_thread_cache())),
            || OhosConcordPlatform::new(),
            |_, _| {},
        )?;
        platform.apply_pending();
        Ok(BridgeCore { core, platform })
    });
    if !started {
        return Err(anyhow::anyhow!("Concord core failed to initialize"));
    }
    PROCESS
        .get()
        .ok_or_else(|| anyhow::anyhow!("Concord core unavailable after start"))
}

/// The home directory must contain every profile and provider `path` Concord
/// opens. TunBox writes runtime configs under `haps/entry/cache` and provider
/// caches under `haps/entry/files/profiles/providers`, so the common ancestor
/// (`haps/entry`) is the narrowest safe home.
fn resolve_home(config_path: &str) -> PathBuf {
    let p = Path::new(config_path);
    let parent = p.parent().unwrap_or(Path::new("/data/storage/el2/base/haps/entry/cache"));
    let home = match parent.file_name().and_then(|s| s.to_str()) {
        Some("cache") => parent.parent().unwrap_or(parent).to_path_buf(),
        _ => parent.to_path_buf(),
    };
    home
}

fn link_or_copy(src: &Path, dst: &Path) {
    if src == dst || !src.is_file() {
        return;
    }
    if let Ok(meta) = fs::metadata(dst) {
        if meta.len() > 0 {
            if let (Ok(a), Ok(b)) = (fs::metadata(src), fs::metadata(dst)) {
                if a.len() == b.len() {
                    return;
                }
            }
        }
    }
    let _ = fs::remove_file(dst);
    if fs::hard_link(src, dst).is_err() {
        if let Err(e) = fs::copy(src, dst) {
            tracing::warn!(from = %src.display(), to = %dst.display(), error = %e, "geo asset link/copy failed");
        }
    }
}

/// Concord's `GeoStore` looks for well-known filenames directly under `home`.
/// TunBox's GeoAssetManager stores them in `cacheDir` / `filesDir`; expose them
/// inside `home` via hard links (zero extra space, same sandbox volume).
fn mirror_geo_assets(home: &Path, config: &Value) {
    let haps_entry = Path::new("/data/storage/el2/base/haps/entry");
    let cache = haps_entry.join("cache");
    let files = haps_entry.join("files");
    let geo = config.get("geodata").and_then(Value::as_object);
    let pick = |key: &str, fallback: PathBuf| -> PathBuf {
        geo.and_then(|g| g.get(key))
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(PathBuf::from)
            .unwrap_or(fallback)
    };
    link_or_copy(
        &pick("mmdb-path", cache.join("geoip.metadb")),
        &home.join("geoip.metadb"),
    );
    link_or_copy(
        &pick("asn-path", files.join("GeoLite2-ASN.mmdb")),
        &home.join("ASN.mmdb"),
    );
    let gs_src = pick("geosite-path", cache.join("geosite.dat"));
    link_or_copy(&gs_src, &home.join("GeoSite.dat"));
}

fn normalize_for_concord(text: &str, has_tun: bool) -> anyhow::Result<(String, Value)> {
    let mut obj = crate::profile_compat::parse_yaml_map(text).map_err(anyhow::Error::msg)?;
    // `tun.stack` is inert in Concord (it ships one native stack); `auto-detect-interface`
    // must stay false on OHOS because interface-name binding is unsupported and physical
    // network binding is performed via `OH_NetConn_BindSocket` in `Platform::protect`.
    {
        let tun = obj
            .entry("tun")
            .or_insert_with(|| Value::Object(Default::default()));
        if let Some(t) = tun.as_object_mut() {
            if has_tun {
                t.insert("enable".to_string(), Value::Bool(true));
            } else {
                t.insert("enable".to_string(), Value::Bool(false));
            }
            t.insert("auto-detect-interface".to_string(), Value::Bool(false));
            t.remove("auto-route");
            t.remove("auto-redirect");
        }
    }

    let value = Value::Object(obj);
    Ok((serde_json::to_string(&value)?, value))
}

pub fn start(path: &str, fd: Option<OwnedFd>, mtu: Option<u16>, ticket: u64) -> StartResult {
    let result = runtime().and_then(|rt| {
        rt.block_on(async {
            let _guard = OPERATION.lock().await;
            if EPOCH.load(Ordering::Acquire) != ticket {
                return Ok(StartResult { ok: false, diagnostic: String::new() });
            }
            let bridge = ensure_core()?;
            let engine = bridge.core.control().engine().clone();

            // Always shut down any previous running session in this process before applying a new one.
            stop_session_locked(bridge).await;

            let home = resolve_home(path);
            fs::create_dir_all(&home)?;
            engine
                .init_async(&home.to_string_lossy(), 26)
                .await
                .map_err(|e| anyhow::anyhow!("core.init: {e}"))?;

            if EPOCH.load(Ordering::Acquire) != ticket {
                return Ok(StartResult { ok: false, diagnostic: String::new() });
            }

            // Apply physical network snapshot (may have been set before startCore).
            if bridge.platform.current_net_id() <= 0 {
                let cur = crate::concord_platform::default_net_id();
                if cur > 0 {
                    bridge.platform.set_network(cur, Vec::new());
                }
            }

            let raw_text = fs::read_to_string(path)?;
            let has_tun = fd.is_some();
            anyhow::ensure!(raw_text.len() <= crate::core_bridge::MAX_PROFILE_BYTES,
                "profile exceeds 8 MiB limit");
            let (normalized, profile) = normalize_for_concord(&raw_text, has_tun)?;
            mirror_geo_assets(&home, &profile);
            let applied = bridge.core.control()
                .reload_profile_as(Origin::Host, Reload::Text(normalized))
                .await
                .map_err(|e| anyhow::anyhow!("config apply rejected: {}", e.message))?;
            tracing::info!(warnings = applied.warnings.len(), "Concord profile applied");
            if EPOCH.load(Ordering::Acquire) != ticket {
                stop_session_locked(bridge).await;
                return Ok(StartResult { ok: false, diagnostic: String::new() });
            }

            if let Some(owned_fd) = fd {
                let mut address = vec!["172.19.0.1/30".to_string()];
                if profile.get("ipv6").and_then(Value::as_bool) == Some(true) {
                    address.push("fdfe:dcba:9876::1/64".into());
                }
                let opts = InheritedTun {
                    mtu: mtu.map(u32::from),
                    address,
                    dns: vec!["172.19.0.2".to_string()],
                    congestion_controller: profile.pointer("/tun/congestion-controller")
                        .and_then(Value::as_str).map(str::to_string),
                };
                if let Err(e) = engine.start_inherited_tun(owned_fd, opts).await {
                    stop_session_locked(bridge).await;
                    return Err(anyhow::anyhow!("tun.start(inherited): {e}"));
                }
            } else {
                engine.start_listeners().await;
            }
            if EPOCH.load(Ordering::Acquire) != ticket {
                stop_session_locked(bridge).await;
                return Ok(StartResult { ok: false, diagnostic: String::new() });
            }

            *LAST_ERROR.lock() = String::new();
            hilog_info(&format!("Concord started: tun={has_tun} mtu={} net={}",
                mtu.unwrap_or(0), bridge.platform.current_net_id()));
            Ok(StartResult { ok: true, diagnostic: String::new() })
        })
    });
    match result {
        Ok(r) => r,
        Err(err) => {
            let msg = format!("{err:#}");
            if EPOCH.load(Ordering::Acquire) == ticket {
                *LAST_ERROR.lock() = msg.clone();
            }
            hilog_error(&format!("Concord start failed: {msg}"));
            StartResult { ok: false, diagnostic: redact_diagnostic(&msg) }
        }
    }
}

fn redact_diagnostic(msg: &str) -> String {
    // Keep the reason actionable while stripping URLs that may carry subscription tokens.
    let mut out = String::new();
    for word in msg.split_whitespace() {
        if word.contains("://") {
            let scheme = word.split("://").next().unwrap_or("https");
            out.push_str(scheme);
            out.push_str("://<redacted> ");
        } else {
            out.push_str(word);
            out.push(' ');
        }
    }
    let trimmed = out.trim().to_string();
    trimmed.chars().take(600).collect()
}

async fn stop_session_locked(bridge: &BridgeCore) {
    let control = bridge.core.control();
    // Close the external REST controller immediately so stale probes cannot mistake
    // a retired core for the new one.
    control.set_host_controller(String::new(), String::new());
    control.shutdown().await;
}

pub fn stop(ticket: u64) {
    if let Ok(rt) = runtime() {
        rt.block_on(async {
            let _guard = OPERATION.lock().await;
            if EPOCH.load(Ordering::Acquire) != ticket {
                return;
            }
            if let Some(bridge) = PROCESS.get() {
                stop_session_locked(bridge).await;
            }
            if EPOCH.load(Ordering::Acquire) == ticket {
                if let Some(bridge) = PROCESS.get() {
                    bridge.platform.set_network(0, Vec::new());
                }
                *LAST_ERROR.lock() = String::new();
                hilog_info("Concord stopped");
            }
        });
    }
}

pub fn set_physical_network(net_id: i32, servers: Vec<String>) -> bool {
    let net_id = if net_id < 0 { 0 } else { net_id };
    if let Some(bridge) = PROCESS.get() {
        bridge.platform.set_network(net_id, servers);
    } else {
        crate::concord_platform::set_pending_network(net_id, servers);
    }
    true
}

pub fn update_network(dns_json: &str, reset_flows: bool) -> bool {
    let Ok(servers) = serde_json::from_str::<Vec<String>>(dns_json) else {
        return false;
    };
    let Ok(rt) = runtime() else { return false };
    rt.block_on(async {
        let Some(bridge) = PROCESS.get() else { return false };
        let current_net = bridge.platform.current_net_id();
        if !bridge.platform.set_network(current_net, servers.clone()) {
            return false;
        }
        let engine = bridge.core.control().engine();
        let socket_addrs: Vec<String> = servers
            .iter()
            .filter_map(|s| {
                let t = s.trim();
                if t.parse::<std::net::IpAddr>().is_ok() {
                    Some(if t.contains(':') { format!("[{t}]:53") } else { format!("{t}:53") })
                } else {
                    None
                }
            })
            .collect();
        engine.update_system_dns(socket_addrs.join(","));
        if reset_flows {
            engine.reset_network();
        } else {
            engine.network_changed();
        }
        true
    })
}
