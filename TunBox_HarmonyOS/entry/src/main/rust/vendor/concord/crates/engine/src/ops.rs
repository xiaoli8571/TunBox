use std::any::Any;
use std::panic::{AssertUnwindSafe, catch_unwind, resume_unwind};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use concord_config::proxy::ProxyParse;
use concord_config::{Map, Platform, crypt, filter, parse_proxy, parse_raw, share_link};
pub use concord_config::{ProfileBase, ProfileOutbound};
use concord_platform::{CallerScope, HomeDir};
use serde_json::Value;

use crate::apply;
use crate::error::Failure;
use crate::views::{ValidationIssue, WarningView};

const PARSE_STACK_BYTES: usize = 32 * 1024 * 1024;

/// The longest file the profile parser can take: a byte order mark and the `u32::MAX` bytes of
/// text `concord_config::yaml::parse_document` indexes. Nothing longer is read.
pub(crate) const PROFILE_FILE_LIMIT: u64 = u32::MAX as u64 + 3;

/// YAML, regex and JSON trees all recurse with the depth of the document.
pub(crate) async fn on_parse_stack<T: Send + 'static>(
    work: impl FnOnce() -> T + Send + 'static,
) -> Result<T, Failure> {
    let (result_tx, result_rx) = tokio::sync::oneshot::channel::<Result<T, Box<dyn Any + Send>>>();
    std::thread::Builder::new()
        .name("concord-parse".to_string())
        .stack_size(PARSE_STACK_BYTES)
        .spawn(move || {
            let _ = result_tx.send(catch_unwind(AssertUnwindSafe(work)));
        })
        .map_err(Failure::from)?;
    match result_rx.await {
        Ok(Ok(value)) => Ok(value),
        Ok(Err(panic)) => resume_unwind(panic),
        Err(_) => Err(Failure::core("the parse thread ended without an answer")),
    }
}

pub(crate) enum RuleSetSource {
    Downloaded(concord_download::Spilled),
    Local(Arc<HomeDir>, PathBuf),
}

/// Runs `read` over the source, telling it whether an empty set is acceptable: a download
/// must hold something, a file the user keeps need not.
pub(crate) async fn read_rule_set<T: Send + 'static>(
    source: RuleSetSource,
    read: fn(&[u8], bool) -> Result<T, concord_rules::CompileSetError>,
) -> Result<(Option<concord_download::Spilled>, T), Failure> {
    on_parse_stack(move || match source {
        RuleSetSource::Downloaded(spilled) => {
            let mapped = spilled
                .bytes_bounded(concord_common::budget::DEFAULT_RESOURCE_LIMIT)
                .map_err(Failure::from)?;
            let value = read(&mapped, false).map_err(Failure::RuleSet)?;
            drop(mapped);
            Ok((Some(spilled), value))
        }
        RuleSetSource::Local(home, path) => {
            let bytes = home
                .read_bounded(path, concord_common::budget::DEFAULT_RESOURCE_LIMIT)
                .map_err(Failure::from)?;
            let value = read(&bytes, true).map_err(Failure::RuleSet)?;
            Ok((None, value))
        }
    })
    .await?
}

/// A YAML profile is the user's own file and is read as far as its parser could take it.
pub(crate) fn read_yaml(scope: &CallerScope, path: &str) -> Result<Vec<u8>, Failure> {
    read_within(scope, path, PROFILE_FILE_LIMIT)
}

fn read_within(scope: &CallerScope, path: &str, limit: u64) -> Result<Vec<u8>, Failure> {
    HomeDir::read_scoped(scope, path, limit).map_err(|source| Failure::Open {
        path: path.to_string(),
        source,
    })
}

/// What loading a profile reads besides its text, as the engine that would apply it has it.
#[derive(Clone, Default)]
pub struct LoadContext {
    /// Where the MITM modules are read from; none before the engine has a home, or for `-t`.
    pub home: Option<Arc<HomeDir>>,
    pub platform: Platform,
}

/// Why applying the profile at `path` would refuse it, as far as loading goes; building the
/// runtime can still refuse it.
pub async fn validate_config(
    scope: CallerScope,
    path: String,
    context: LoadContext,
) -> Result<Option<String>, Failure> {
    on_parse_stack(move || {
        let bytes = match read_yaml(&scope, &path) {
            Ok(bytes) => bytes,
            Err(failure) => return Some(failure.to_string()),
        };
        match profile_raw(&scope, &path, &bytes, false) {
            Ok((raw, _)) => apply::load(raw, &context).err().map(|err| err.to_string()),
            Err(failure) => Some(failure.to_string()),
        }
    })
    .await
}

/// Loads the profile at `path` as an apply would and returns what that apply would warn about,
/// without running anything.
pub async fn check_config(
    scope: CallerScope,
    path: String,
    context: LoadContext,
) -> Result<Vec<WarningView>, Failure> {
    let (warnings, ()) = checked(scope, path, context, false, |_| ()).await?;
    Ok(warnings)
}

pub struct CheckedDocument {
    pub warnings: Vec<WarningView>,
    pub document: String,
    pub digest: String,
}

/// [`check_config`] with the profile a host's apply of it would save, and its digest.
pub async fn check_document(
    scope: CallerScope,
    path: String,
    context: LoadContext,
) -> Result<CheckedDocument, Failure> {
    let host_text = |raw: &concord_config::RawConfig| apply::host_text(raw);
    let (warnings, text) = checked(scope, path, context, true, host_text).await?;
    Ok(CheckedDocument {
        warnings,
        digest: apply::profile_digest(&text),
        document: String::from_utf8_lossy(&text).into_owned(),
    })
}

async fn checked<T: Send + 'static>(
    scope: CallerScope,
    path: String,
    context: LoadContext,
    staged: bool,
    keep: impl FnOnce(&concord_config::RawConfig) -> T + Send + 'static,
) -> Result<(Vec<WarningView>, T), Failure> {
    on_parse_stack(move || {
        let bytes = read_yaml(&scope, &path)?;
        let (raw, composed) = profile_raw(&scope, &path, &bytes, staged)?;
        let kept = keep(&raw);
        let (profile, _) = apply::load(raw, &context).map_err(unloaded(staged && composed))?;
        Ok((crate::views::warning_views(&profile), kept))
    })
    .await?
}

/// What the profile `bytes` makes, read in `scope`; a check keeps nothing in any home.
fn profile_raw(
    scope: &CallerScope,
    path: &str,
    bytes: &[u8],
    staged: bool,
) -> Result<(concord_config::RawConfig, bool), Failure> {
    use crate::compose::{Document, Reads, document_of};
    let file = Path::new(path);
    let reads = Reads {
        scope,
        #[cfg(feature = "script")]
        keep: None,
    };
    let dir = file.parent().unwrap_or(Path::new(""));
    let (document, composed) =
        match document_of(&reads, (bytes, Some(file), dir), None).map_err(Failure::Config)? {
            Document::Profile(document) => (document, false),
            Document::Composed(made, _) => (made.map_err(Failure::Compose)?.document, true),
        };
    let raw = concord_config::RawConfig::from_document(document);
    Ok((raw.map_err(unloaded(staged && composed))?, composed))
}

fn unloaded(staged: bool) -> impl Fn(concord_config::ConfigError) -> Failure {
    move |error| match staged {
        true => Failure::Compose(crate::compose::ComposeError::at(
            crate::compose::Stage::Load,
        )(error)),
        false => Failure::Config(error),
    }
}

/// The mapping a configured node was written with, as `config.yaml` has it now.
pub(crate) fn configured_proxy(
    home: &HomeDir,
    path: &Path,
    name: &str,
) -> Result<Option<Map>, Failure> {
    let bytes = home
        .read_bounded(path, PROFILE_FILE_LIMIT)
        .map_err(Failure::from)?;
    proxy_named(&bytes, name)
}

/// The definition of the proxy `name` in the profile `bytes`.
pub(crate) fn proxy_named(bytes: &[u8], name: &str) -> Result<Option<Map>, Failure> {
    let raw = parse_raw(bytes).map_err(Failure::Config)?;
    Ok(raw
        .proxies
        .into_iter()
        .find(|proxy| proxy.get("name").and_then(Value::as_str) == Some(name)))
}

pub async fn decrypt_config(
    scope: CallerScope,
    path: String,
    key: String,
) -> Result<String, Failure> {
    on_parse_stack(move || {
        // Armour makes an encrypted file longer than the profile inside it.
        let bytes = read_within(&scope, &path, u64::MAX)?;
        let plain = crypt::decrypt_bytes(&bytes, &[key.as_str()]).map_err(Failure::Config)?;
        Ok(String::from_utf8_lossy(&plain).into_owned())
    })
    .await?
}

pub async fn profile_base(scope: CallerScope, path: String) -> Result<ProfileBase, Failure> {
    on_parse_stack(move || {
        let bytes = read_yaml(&scope, &path)?;
        concord_config::profile_base(&bytes, None).map_err(Failure::Config)
    })
    .await?
}

pub async fn dump_rule_set(scope: CallerScope, path: String) -> Result<String, Failure> {
    let bytes = read_within(
        &scope,
        &path,
        concord_common::budget::DEFAULT_RESOURCE_LIMIT,
    )?;
    on_parse_stack(move || concord_rules::dump_mrs(&bytes))
        .await?
        .map_err(|errors| Failure::core(errors.join("\n")))
}

/// The id is rendered from an integer, so the last path element cannot carry a
/// separator or `..`; that is what keeps this from deleting anything else.
pub(crate) fn clear_effect(home: &HomeDir, profile_id: i64) -> Result<(), Failure> {
    if profile_id <= 0 {
        return Err(Failure::core("invalid profile id"));
    }
    let root = std::path::Path::new("profiles").join("providers");
    home.remove_dir_confined(root.join(profile_id.to_string()))?;
    let _ = home.remove_dir(&root);
    Ok(())
}

pub fn validate_proxies(proxies: &[Map]) -> Vec<ValidationIssue> {
    let capabilities = crate::apply::capabilities();
    let mut issues = Vec::new();
    for (index, proxy) in proxies.iter().enumerate() {
        let message = match parse_proxy(proxy, &capabilities) {
            Ok(ProxyParse::Ok(_)) => continue,
            Ok(ProxyParse::Quarantined { reason, .. }) => reason,
            Err(err) => err.to_string(),
        };
        issues.push(ValidationIssue { index, message });
    }
    issues
}

pub async fn convert_proxies(scope: CallerScope, path: String) -> Result<Vec<Map>, Failure> {
    on_parse_stack(move || {
        let bytes = read_within(&scope, &path, u64::MAX)?;
        share_link::decode_subscription_bytes(&bytes).map_err(Failure::Config)
    })
    .await?
}

pub fn encode_share_links(proxies: &[Map]) -> Vec<String> {
    proxies.iter().map(share_link::encode_link).collect()
}

pub fn decode_share_links(lines: &[String]) -> Vec<Vec<Map>> {
    lines
        .iter()
        .map(|line| share_link::decode_link(line))
        .collect()
}

pub fn validate_filters(filters: &[String]) -> Vec<ValidationIssue> {
    let mut issues = Vec::new();
    for (index, value) in filters.iter().enumerate() {
        if let Err(err) = filter::validate(value) {
            issues.push(ValidationIssue {
                index,
                message: err.to_string(),
            });
        }
    }
    issues
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_panic_on_the_parse_stack_reaches_the_caller() {
        let handle = tokio::spawn(on_parse_stack(|| -> i32 { panic!("boom") }));
        assert!(handle.await.unwrap_err().is_panic());
    }

    #[tokio::test]
    async fn the_parse_stack_handles_deep_recursion() {
        fn depth(left: u32) -> u32 {
            let padding = [left; 64];
            if left == 0 {
                0
            } else {
                1 + depth(left - 1) + padding[0] - padding[63]
            }
        }
        assert_eq!(on_parse_stack(|| depth(50_000)).await.unwrap(), 50_000);
    }

    #[tokio::test]
    async fn validate_refuses_what_loading_the_profile_refuses() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.yaml");
        std::fs::write(
            &path,
            "proxy-providers:\n  p: {type: file, path: p.yaml, payload: [{name: n, type: direct}]}\n\
             proxy-groups:\n  - {name: p, type: select, proxies: [DIRECT]}\n",
        )
        .unwrap();
        let path = path.to_string_lossy().into_owned();
        let issue = validate_config(CallerScope::Standalone, path, LoadContext::default())
            .await
            .unwrap();
        assert!(
            issue
                .as_deref()
                .is_some_and(|issue| issue.ends_with("p: duplicate provider name")),
            "{issue:?}"
        );
    }

    #[tokio::test]
    async fn dns_load_errors_reach_validate_and_check() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("config.yaml");
        for dns in [
            "nameserver-policy: {'a.test,x.+.test': 1.1.1.1}",
            "enable: true, enhanced-mode: fake-ip, fake-ip-range: 192.0.2.1/30",
        ] {
            std::fs::write(&file, format!("dns: {{{dns}}}")).unwrap();
            let file = file.to_string_lossy().into_owned();
            let issue = validate_config(
                CallerScope::Standalone,
                file.clone(),
                LoadContext::default(),
            )
            .await
            .unwrap()
            .unwrap();
            let err = check_config(CallerScope::Standalone, file, LoadContext::default())
                .await
                .unwrap_err();
            assert!(matches!(err, Failure::Config(e) if e.to_string() == issue));
        }
    }

    #[tokio::test]
    async fn a_check_reports_the_load_and_the_engine_warnings() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.yaml");
        std::fs::write(
            &path,
            "inbound-tfo: true\ntun: {enable: true, congestion-controller: bbr3}\n\
             proxy-providers:\n  p:\n    type: inline\n    filte: typo\n    payload:\n      \
             - {name: n, type: vmess, server: a.test, port: 1, uuid: u, cipher: auto, \
             network: ws, ws-path: /p}\n",
        )
        .unwrap();
        let path = path.to_string_lossy().into_owned();
        let codes = |warnings: Vec<WarningView>| -> Vec<(String, &'static str)> {
            warnings
                .iter()
                .map(|w| (w.path().to_string(), w.code()))
                .collect()
        };
        let desktop = codes(
            check_config(
                CallerScope::Standalone,
                path.clone(),
                LoadContext::default(),
            )
            .await
            .unwrap(),
        );
        assert!(desktop.contains(&("proxy-providers.p.filte".into(), "unknown_key")));
        assert!(desktop.contains(&("inbound-tfo".into(), "unsupported_key")));
        assert!(desktop.contains(&("tun.congestion-controller".into(), "not_applied")));
        assert!(desktop.contains(&("proxy-providers.p[0]".into(), "proxy_option")));
        for platform in [Platform::Android, Platform::Ios, Platform::Ohos] {
            let context = LoadContext {
                home: None,
                platform,
            };
            let warnings = check_config(CallerScope::Standalone, path.clone(), context)
                .await
                .unwrap();
            let host_owned = codes(warnings);
            assert!(
                !host_owned.iter().any(|(path, _)| path.starts_with("tun.")),
                "{platform:?}"
            );
        }

        std::fs::write(dir.path().join("bad.yaml"), "mode: sideways\n").unwrap();
        let bad = dir.path().join("bad.yaml").to_string_lossy().into_owned();
        assert!(
            check_config(CallerScope::Standalone, bad, LoadContext::default())
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn a_profile_past_the_resource_budget_is_read_and_a_rule_set_is_not() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("big.yaml");
        let mut text = vec![b'#'; concord_common::budget::DEFAULT_RESOURCE_LIMIT as usize];
        text.extend_from_slice(b"\nmode: rule\n");
        std::fs::write(&path, text).unwrap();
        let path = path.to_string_lossy().into_owned();

        let issue = validate_config(
            CallerScope::Standalone,
            path.clone(),
            LoadContext::default(),
        )
        .await
        .unwrap();
        assert_eq!(issue, None);
        let rule_set = dump_rule_set(CallerScope::Standalone, path)
            .await
            .unwrap_err()
            .to_string();
        assert!(rule_set.contains("length limit exceeded"), "{rule_set}");
    }

    #[test]
    fn a_missing_file_reads_like_the_other_core() {
        let failure = read_yaml(&CallerScope::Standalone, "/definitely/not/here").unwrap_err();
        assert_eq!(
            failure.to_string(),
            "open /definitely/not/here: no such file or directory"
        );
    }

    #[test]
    fn clearing_effects_only_touches_the_profile_directory() {
        let dir = tempfile::tempdir().unwrap();
        let home = HomeDir::new(dir.path());
        let target = dir.path().join("profiles/providers/7");
        std::fs::create_dir_all(&target).unwrap();
        std::fs::write(target.join("a.yaml"), "a").unwrap();
        std::fs::create_dir_all(dir.path().join("profiles/providers/8")).unwrap();

        clear_effect(&home, 7).unwrap();
        assert!(!target.exists());
        assert!(dir.path().join("profiles/providers/8").exists());

        clear_effect(&home, 8).unwrap();
        assert!(!dir.path().join("profiles/providers").exists());
        assert!(clear_effect(&home, 0).is_err());
        assert!(clear_effect(&home, -1).is_err());
    }

    #[test]
    fn share_link_lines_answer_one_by_one() {
        let results = decode_share_links(&["not a link".to_string()]);
        assert_eq!(results.len(), 1);
        assert!(results[0].is_empty());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn elevated_ops_reject_outside_home_hard_links_and_symlink_parents() {
        use std::os::unix::fs::{MetadataExt, symlink};

        let dir = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let yaml = "mixed-port: 7890\nproxies:\n  - name: p1\n    type: socks5\n    server: 1.2.3.4\n    port: 1080\nrules:\n  - MATCH,DIRECT\n";
        let sub_text = "socks5://1.2.3.4:1080#s1\n";
        let mrs = concord_rules::compile_rule_set(b"payload:\n  - example.com\n", false)
            .unwrap()
            .mrs
            .unwrap();

        let ok_yaml = dir.path().join("ok.yaml");
        let origin_yaml = dir.path().join("origin.yaml");
        let hard_yaml = dir.path().join("hard.yaml");
        let ext_yaml = outside.path().join("ext.yaml");
        std::fs::write(&ok_yaml, yaml).unwrap();
        std::fs::write(&origin_yaml, yaml).unwrap();
        std::fs::hard_link(&origin_yaml, &hard_yaml).unwrap();
        std::fs::write(&ext_yaml, yaml).unwrap();
        symlink(outside.path(), dir.path().join("linkdir")).unwrap();
        let via_link = dir.path().join("linkdir/ext.yaml");

        let ok_sub = dir.path().join("ok.sub");
        let hard_sub = dir.path().join("hard.sub");
        std::fs::write(&ok_sub, sub_text).unwrap();
        std::fs::write(dir.path().join("origin.sub"), sub_text).unwrap();
        std::fs::hard_link(dir.path().join("origin.sub"), &hard_sub).unwrap();

        let ok_mrs = dir.path().join("ok.mrs");
        let hard_mrs = dir.path().join("hard.mrs");
        std::fs::write(&ok_mrs, &mrs).unwrap();
        std::fs::write(dir.path().join("origin.mrs"), &mrs).unwrap();
        std::fs::hard_link(dir.path().join("origin.mrs"), &hard_mrs).unwrap();

        let meta = std::fs::metadata(dir.path()).unwrap();
        let elevated_home = Arc::new(HomeDir::with_owner(dir.path(), meta.uid(), meta.gid()));
        let elevated = CallerScope::embedded(Some(elevated_home.clone()), true);
        let unpriv = CallerScope::embedded(Some(Arc::new(HomeDir::new(dir.path()))), false);
        let uninit_elevated = CallerScope::embedded(None, true);

        let s = |p: &Path| p.to_string_lossy().into_owned();

        // Embedded elevated core fails closed before core.init (home == None).
        assert!(
            profile_base(uninit_elevated.clone(), s(&ok_yaml))
                .await
                .is_err()
        );
        assert!(
            decrypt_config(uninit_elevated, s(&ok_yaml), String::new())
                .await
                .is_err()
        );

        // Single-link files inside home succeed when elevated.
        assert_eq!(
            validate_config(elevated.clone(), s(&ok_yaml), LoadContext::default())
                .await
                .unwrap(),
            None
        );
        assert!(
            check_config(elevated.clone(), s(&ok_yaml), LoadContext::default())
                .await
                .is_ok()
        );
        assert!(
            decrypt_config(elevated.clone(), s(&ok_yaml), String::new())
                .await
                .is_ok()
        );
        assert!(profile_base(elevated.clone(), s(&ok_yaml)).await.is_ok());
        assert!(convert_proxies(elevated.clone(), s(&ok_sub)).await.is_ok());
        assert!(dump_rule_set(elevated.clone(), s(&ok_mrs)).await.is_ok());
        assert!(
            configured_proxy(&elevated_home, &ok_yaml, "p1")
                .unwrap()
                .is_some()
        );
        assert!(
            read_rule_set(
                RuleSetSource::Local(elevated_home.clone(), ok_yaml.clone()),
                concord_rules::compile_rule_set,
            )
            .await
            .is_ok()
        );

        // Unprivileged embedded mode and Standalone mode keep external-path support.
        assert!(profile_base(unpriv, s(&ext_yaml)).await.is_ok());
        assert!(
            profile_base(CallerScope::Standalone, s(&ext_yaml))
                .await
                .is_ok()
        );

        // Elevated mode rejects outside-home, hard-link, and symlink-parent paths across every op.
        for bad in [&ext_yaml, &hard_yaml, &via_link] {
            let p = s(bad);
            assert!(
                validate_config(elevated.clone(), p.clone(), LoadContext::default())
                    .await
                    .unwrap()
                    .is_some(),
                "validate_config must reject {p}"
            );
            assert!(
                check_config(elevated.clone(), p.clone(), LoadContext::default())
                    .await
                    .is_err()
            );
            assert!(
                decrypt_config(elevated.clone(), p.clone(), String::new())
                    .await
                    .is_err()
            );
            assert!(profile_base(elevated.clone(), p.clone()).await.is_err());
            assert!(configured_proxy(&elevated_home, bad, "p1").is_err());
            assert!(
                read_rule_set(
                    RuleSetSource::Local(elevated_home.clone(), bad.clone()),
                    concord_rules::compile_rule_set,
                )
                .await
                .is_err()
            );
        }
        assert!(
            convert_proxies(elevated.clone(), s(&hard_sub))
                .await
                .is_err()
        );
        assert!(dump_rule_set(elevated.clone(), s(&hard_mrs)).await.is_err());
    }
}
