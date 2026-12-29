//! Domain rule sets read from text or YAML, kept compiled under the home directory so that the
//! next load of the same source skips the parse.

use std::collections::HashSet;
use std::sync::LazyLock;

use concord_common::budget::DEFAULT_RESOURCE_LIMIT;
use concord_config::provider::{RuleBehavior, RuleFormat, RuleProviderDef};
use concord_platform::{HomeDir, HomeEntry};
use concord_rules::{Format, ParsedRuleSet, RuleSet};
use regex::Regex;

pub(super) const DIR: &str = "rule-set-cache";
const SUFFIX: &str = ".mrs";
/// Raised when the stored form, or how a source is read, changes between two builds of one
/// version.
const REVISION: u32 = 2;

/// The file `source` compiles to under this declaration; `None` when nothing is kept for it.
pub(super) fn file_name(def: &RuleProviderDef, source: &[u8; 32]) -> Option<String> {
    let behavior = match def.behavior {
        None => "auto",
        Some(RuleBehavior::Domain) => "domain",
        Some(RuleBehavior::IpCidr | RuleBehavior::Classical) => return None,
    };
    let format = match def.format {
        Some(RuleFormat::Mrs) => return None,
        format => format.map_or("auto", |format| Format::from(format).name()),
    };
    let source: String = source.iter().map(|byte| format!("{byte:02x}")).collect();
    let version = crate::VERSION;
    let name = format!("{source}-{behavior}-{format}-{version}-{REVISION}{SUFFIX}");
    cache_key(&name)?;
    Some(name)
}

fn cache_key(name: &str) -> Option<&str> {
    static KEY: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(&format!(
            r"^[0-9a-f]{{64}}-(auto|domain)-(auto|text|yaml|domain-set)-{}-([1-9][0-9]*)\.mrs$",
            regex::escape(crate::VERSION)
        ))
        .unwrap()
    });
    // HomeDir::replace_atomic stages .<key>.<pid>.<subsec nanos and counter in hex>.tmp.
    static STAGED: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(concat!(
            r"^\.(.+)\.([1-9][0-9]*)\.",
            r"(0|[1-9a-f][0-9a-f]{0,6}|[1-3][0-9a-f]{7})(0|[1-9a-f][0-9a-f]{0,15})\.tmp$"
        ))
        .unwrap()
    });
    let key = if name.starts_with('.') {
        let parts = STAGED.captures(name)?;
        parts[2].parse::<u32>().ok()?;
        // The shorter alternative matches first when the counter allows either split.
        if u32::from_str_radix(&parts[3], 16).ok()? >= 1_000_000_000 {
            return None;
        }
        parts.get(1)?.as_str()
    } else {
        name
    };
    KEY.captures(key)?[3].parse::<u32>().ok()?;
    Some(key)
}

/// A file that does not read back is removed, so that `store` writes it again.
pub(super) fn load(
    home: &HomeDir,
    name: &str,
    format: Option<RuleFormat>,
    source: &[u8],
    mrs_inflate_limit: u64,
) -> Option<ParsedRuleSet> {
    let path = home.join(DIR).join(name);
    let compiled = home.read_bounded(&path, DEFAULT_RESOURCE_LIMIT).ok()?;
    let format = format.map(Format::from);
    let parsed = RuleSet::from_compiled(&compiled, format, source, mrs_inflate_limit);
    if parsed.is_none() {
        let _ = home.remove_file(path);
    }
    parsed
}

/// A failure only costs the next load a parse.
pub(super) fn store(home: &HomeDir, name: &str, set: &RuleSet, mrs_inflate_limit: u64) {
    let dir = home.join(DIR);
    if set.format() == Some(Format::Mrs) || home.open_read(dir.join(name)).is_ok() {
        return;
    }
    let Some(compiled) = set.to_compiled(mrs_inflate_limit) else {
        return;
    };
    let written = home
        .create_dir_all(&dir)
        .and_then(|()| Ok(home.replace_atomic(dir.join(name), &compiled)?));
    if let Err(err) = written {
        tracing::warn!("[Provider] cannot cache a compiled rule set: {err}");
    }
}

pub(super) fn prune(home: &HomeDir, keep: &HashSet<String>) {
    let dir = home.join(DIR);
    let Ok(HomeEntry::Dir(listing)) = home.open_read_entry(&dir) else {
        return;
    };
    let entries = match listing.read_entries() {
        Ok(entries) => entries,
        Err(err) => {
            tracing::warn!("[Provider] cannot list cached rule sets: {err}");
            return;
        }
    };
    for (name, is_dir) in entries {
        if !is_dir
            && !keep.contains(&name)
            && cache_key(&name).is_some_and(|key| !keep.contains(key))
        {
            remove(home, &name);
        }
    }
}

/// A set that was never written, such as one holding IP ranges, has no file to remove.
pub(super) fn remove(home: &HomeDir, name: &str) {
    let path = home.join(DIR).join(name);
    if home.open_read(&path).is_ok()
        && let Err(err) = home.remove_file(path)
    {
        tracing::warn!("[Provider] cannot remove a cached rule set: {err}");
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;
    use std::sync::Arc;
    use std::time::Duration;

    use async_trait::async_trait;
    use concord_common::{EventSink, NullSink};
    use concord_config::provider::{HttpSource, RuleSource};
    use concord_download::{FetchError, FetchErrorKind, FetchHead, FetchRequest, Fetcher};
    use concord_rules::RuleSetStore;
    use concord_rules::geo::GeoStore;
    use tokio_util::sync::CancellationToken;
    use tokio_util::task::TaskTracker;

    use super::*;
    use crate::resources::GeoUpdater;
    use crate::resources::RuleProviders;
    use crate::route::RouteCounters;

    struct NoFetch;

    #[async_trait]
    impl Fetcher for NoFetch {
        async fn get_into(
            &self,
            _: FetchRequest,
            _: &mut (dyn tokio::io::AsyncWrite + Send + Unpin),
        ) -> Result<FetchHead, FetchError> {
            Err(FetchError::new(FetchErrorKind::Connection, "unused"))
        }
    }

    fn def(behavior: Option<RuleBehavior>, format: Option<RuleFormat>) -> RuleProviderDef {
        RuleProviderDef {
            name: "p".into(),
            behavior,
            format,
            interval: 0,
            source: RuleSource::File {
                path: "p.list".into(),
            },
            fallback: Vec::new(),
            path_in_bundle: String::new(),
            raw: Default::default(),
        }
    }

    fn providers(home: &Path) -> (Arc<RuleProviders>, Arc<GeoStore>) {
        providers_of(home, vec![def(None, None)])
    }

    fn providers_of(
        home: &Path,
        defs: Vec<RuleProviderDef>,
    ) -> (Arc<RuleProviders>, Arc<GeoStore>) {
        let sink: Arc<dyn EventSink> = Arc::new(NullSink);
        let route = Arc::new(RouteCounters::new(sink.clone()));
        let geo_store = Arc::new(GeoStore::new(home));
        let geo = GeoUpdater::new(
            geo_store.clone(),
            sink.clone(),
            route.clone(),
            TaskTracker::new(),
        );
        let providers = RuleProviders::new(
            defs,
            &Arc::new(RuleSetStore::default()),
            &geo,
            Arc::new(HomeDir::new(home)),
            Arc::new(NoFetch),
            sink,
            route,
        )
        .unwrap();
        (Arc::new(providers), geo_store)
    }

    #[test]
    fn providers_keep_the_original_definitions_in_order() {
        let dir = tempfile::tempdir().unwrap();
        let mut inline = def(Some(RuleBehavior::Domain), None);
        inline.source = RuleSource::Inline {
            payload: vec!["a.test".into()],
        };
        inline
            .raw
            .insert("payload".into(), serde_json::json!(["a.test"]));
        let mut file = def(None, Some(RuleFormat::Text));
        file.name = "file".into();
        file.fallback.push("b.test".into());
        let defs = vec![inline, file];
        let expected = defs.clone();
        let payload = defs[0].raw["payload"].as_array().unwrap().as_ptr();
        let fallback = defs[1].fallback.as_ptr();
        let (providers, _) = providers_of(dir.path(), defs);
        let got: Vec<_> = providers.list.iter().map(|p| &p.def).collect();
        assert_eq!(got, expected.iter().collect::<Vec<_>>());
        assert_eq!(got[0].raw["payload"].as_array().unwrap().as_ptr(), payload);
        assert_eq!(got[1].fallback.as_ptr(), fallback);
    }

    #[test]
    fn reloading_matches_the_first_old_definition_by_name() {
        let dir = tempfile::tempdir().unwrap();
        let named = |name: &str| RuleProviderDef {
            name: name.into(),
            ..def(None, None)
        };
        let mut old = [
            "first",
            "second",
            "source",
            "format",
            "behavior",
            "duplicate",
        ]
        .map(named)
        .to_vec();
        let mut next = old.clone();
        old.push(named("duplicate"));
        old[5].source = RuleSource::File {
            path: "other.list".into(),
        };
        next[2].source = RuleSource::File {
            path: "new.list".into(),
        };
        next[3].format = Some(RuleFormat::Text);
        next[4].behavior = Some(RuleBehavior::Domain);
        next.push(named("new"));
        next.reverse();
        let (old, _) = providers_of(dir.path(), old);
        let (next, _) = providers_of(dir.path(), next);
        next.carry_from(&old);
        for provider in &next.list {
            let name = &provider.def.name;
            let carried = old
                .get(name)
                .is_some_and(|prior| Arc::ptr_eq(&prior.handle.load(), &provider.handle.load()));
            assert_eq!(
                carried,
                matches!(name.as_str(), "first" | "second"),
                "{name}"
            );
        }
    }

    async fn loaded(home: &Path) -> (Arc<RuleProviders>, Arc<GeoStore>) {
        let (providers, geo) = providers(home);
        providers
            .initial(providers.get("p").unwrap())
            .await
            .unwrap();
        (providers, geo)
    }

    fn matches(providers: &RuleProviders, geo: &GeoStore, host: &str) -> bool {
        providers.get("p").unwrap().handle.match_domain(host, geo)
    }

    fn compiled(home: &Path) -> Vec<String> {
        let Ok(entries) = std::fs::read_dir(home.join(DIR)) else {
            return Vec::new();
        };
        let mut names: Vec<String> = entries
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .filter(|name| name.ends_with(SUFFIX))
            .collect();
        names.sort();
        names
    }

    async fn until(what: &str, check: impl Fn() -> bool) {
        tokio::time::timeout(Duration::from_secs(10), async {
            while !check() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect(what);
    }

    #[tokio::test]
    async fn a_domain_list_is_parsed_once_and_then_read_compiled() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path();
        std::fs::write(home.join("p.list"), "a.test\n").unwrap();
        let (first, geo) = loaded(home).await;
        assert!(matches(&first, &geo, "a.test"));
        until("a compiled file", || compiled(home).len() == 1).await;
        let name = compiled(home).remove(0);
        let file = home.join(DIR).join(&name);

        // Another set in its place shows only to a load that reads the compiled file.
        let other = concord_rules::compile_rule_set(b"b.test\n", false)
            .unwrap()
            .mrs
            .unwrap();
        std::fs::write(&file, other).unwrap();
        let (second, geo) = loaded(home).await;
        assert!(matches(&second, &geo, "b.test") && !matches(&second, &geo, "a.test"));

        std::fs::write(&file, b"torn").unwrap();
        let (third, geo) = loaded(home).await;
        assert!(matches(&third, &geo, "a.test"));
        until("the torn file rebuilt", || {
            std::fs::read(&file).is_ok_and(|bytes| bytes != b"torn")
        })
        .await;

        std::fs::write(home.join("p.list"), "10.0.0.0/8\n").unwrap();
        let provider = third.get("p").unwrap();
        third.pull(provider).await.unwrap();
        assert!(
            provider
                .handle
                .match_ip(std::net::Ipv4Addr::new(10, 1, 1, 1).into(), &geo)
        );

        std::fs::write(home.join("p.list"), "a.test\n").unwrap();
        let unused = file_name(&def(None, None), &[0; 32]).unwrap();
        std::fs::write(home.join(DIR).join(unused), b"x").unwrap();
        let (fourth, _) = providers(home);
        let stop = CancellationToken::new();
        let answered = CancellationToken::new();
        answered.cancel();
        let tasks = TaskTracker::new();
        fourth.start(stop.clone(), answered, &tasks);
        until("the unused file removed", || {
            compiled(home) == [name.clone()]
        })
        .await;
        stop.cancel();
        tasks.close();
        tasks.wait().await;
    }

    #[tokio::test]
    async fn an_update_removes_the_compiled_file_it_replaces() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path();
        std::fs::write(home.join("p.list"), "a.test\n").unwrap();
        let (providers, _) = loaded(home).await;
        until("a compiled file", || compiled(home).len() == 1).await;
        for next in ["b.test\n", "c.test\n"] {
            let before = compiled(home);
            std::fs::write(home.join("p.list"), next).unwrap();
            providers.pull(providers.get("p").unwrap()).await.unwrap();
            until("only the new compiled file", || {
                let now = compiled(home);
                now.len() == 1 && now != before
            })
            .await;
        }
        std::fs::write(home.join("p.list"), "10.0.0.0/8\n").unwrap();
        providers.pull(providers.get("p").unwrap()).await.unwrap();
        until("no compiled file for IP ranges", || {
            compiled(home).is_empty()
        })
        .await;
    }

    #[tokio::test]
    async fn a_download_that_keeps_failing_does_not_hold_back_the_cleanup() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path();
        std::fs::write(home.join("p.list"), "a.test\n").unwrap();
        std::fs::create_dir(home.join(DIR)).unwrap();
        let unused = file_name(&def(None, None), &[1; 32]).unwrap();
        for left in [format!(".{unused}.1.20.tmp"), unused] {
            std::fs::write(home.join(DIR).join(left), b"x").unwrap();
        }
        let mut broken = def(None, None);
        broken.name = "q".into();
        broken.interval = 3600;
        broken.source = RuleSource::Http(HttpSource {
            url: "http://q.invalid/list".into(),
            path: "q.list".into(),
            proxy: String::new(),
            header: Default::default(),
            size_limit: 0,
        });
        let (providers, _) = providers_of(home, vec![def(None, None), broken]);
        let stop = CancellationToken::new();
        let answered = CancellationToken::new();
        answered.cancel();
        let tasks = TaskTracker::new();
        providers.start(stop.clone(), answered, &tasks);
        until("the leftovers removed", || {
            std::fs::read_dir(home.join(DIR)).is_ok_and(|entries| {
                let names: Vec<_> = entries.map(|entry| entry.unwrap().file_name()).collect();
                names.len() == 1 && names[0].to_string_lossy().len() > 64
            })
        })
        .await;
        stop.cancel();
        tasks.close();
        tasks.wait().await;
    }

    #[tokio::test]
    async fn a_cache_that_cannot_be_written_does_not_fail_the_load() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("p.list"), "a.test\n").unwrap();
        std::fs::write(dir.path().join(DIR), b"in the way").unwrap();
        let (providers, geo) = loaded(dir.path()).await;
        assert!(matches(&providers, &geo, "a.test"));
    }

    #[test]
    fn cleanup_spares_a_file_still_being_staged() {
        let dir = tempfile::tempdir().unwrap();
        let cache = dir.path().join(DIR);
        std::fs::create_dir(&cache).unwrap();
        let a = file_name(&def(None, None), &[10; 32]).unwrap();
        let b = file_name(&def(None, Some(RuleFormat::DomainSet)), &[11; 32]).unwrap();
        let staged = format!(".{a}.1.2a.tmp");
        let mut kept = vec![
            a.clone(),
            staged,
            "note".into(),
            "local.mrs".into(),
            "foreign.tmp".into(),
            format!(".{b}.1.2.tmp"),
            format!(".{b}.x.ab.tmp"),
            format!(".{b}.1.AB.tmp"),
            format!(".{b}.1.3b9aca001111111111111111.tmp"),
            format!(".{b}.1.3fffffff1111111111111111.tmp"),
            b.replace("domain-set", "unknown"),
            b.replace("auto", "other"),
            b[1..].to_owned(),
            b.replace(crate::VERSION, "invalid"),
            b.replace(&format!("-{REVISION}.mrs"), "-bad.mrs"),
        ];
        let unused = [
            format!(".{b}.1.20.tmp"),
            format!(".{b}.1.3b9ac9ff1111111111111111.tmp"),
            format!(".{b}.1.3b9aca0011111111.tmp"),
            b.replace(&format!("-{REVISION}.mrs"), "-42.mrs"),
            b,
        ];
        for name in kept.iter().chain(&unused) {
            std::fs::write(cache.join(name), b"x").unwrap();
        }
        prune(&HomeDir::new(dir.path()), &HashSet::from([a]));
        let mut left: Vec<_> = std::fs::read_dir(&cache)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect();
        left.sort();
        kept.sort();
        assert_eq!(left, kept);
    }

    fn local_mrs(name: &str) -> RuleProviderDef {
        let mut source = def(Some(RuleBehavior::Domain), Some(RuleFormat::Mrs));
        source.name = "local".into();
        source.source = RuleSource::File {
            path: format!("{DIR}/./{name}"),
        };
        source
    }

    #[tokio::test]
    async fn cleanup_preserves_local_sources_even_when_named_by_a_compiled_key() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path();
        std::fs::write(home.join("p.list"), "a.test\n").unwrap();
        let (_first, _) = loaded(home).await;
        until("a compiled file", || compiled(home).len() == 1).await;
        let key = compiled(home).remove(0);
        let cache = home.join(DIR);
        std::fs::copy(cache.join(&key), cache.join("local.mrs")).unwrap();
        let mut second = local_mrs("local.mrs");
        second.name = "other".into();
        let defs = vec![local_mrs(&key), second];
        let (providers, _) = providers_of(home, defs.clone());
        let unused = file_name(&def(None, None), &[0; 32]).unwrap();
        std::fs::write(cache.join(&unused), b"x").unwrap();
        for provider in &providers.list {
            providers.initial(provider).await.unwrap();
        }
        providers.prune_compiled().await.unwrap();
        assert!(!cache.join(&unused).exists());
        let (fresh, geo) = providers_of(home, defs);
        for provider in &fresh.list {
            fresh.initial(provider).await.unwrap();
            assert!(provider.handle.match_domain("a.test", &geo));
        }
    }

    #[tokio::test]
    async fn a_source_at_the_compiled_path_is_never_repaired_or_replaced() {
        use sha2::{Digest, Sha256};
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path();
        let text = b"a.test\n";
        let input = def(None, None);
        let key = file_name(&input, &Sha256::digest(text).into()).unwrap();
        let source = home.join(DIR).join(&key);
        std::fs::create_dir(home.join(DIR)).unwrap();
        std::fs::write(&source, b"user data").unwrap();
        std::fs::write(home.join("p.list"), text).unwrap();
        let (providers, geo) = providers_of(home, vec![input, local_mrs(&key)]);
        let p = providers.get("p").unwrap();
        providers.initial(p).await.unwrap();
        assert!(matches(&providers, &geo, "a.test"));
        assert_eq!(std::fs::read(&source).unwrap(), b"user data");
        std::fs::write(home.join("p.list"), "b.test\n").unwrap();
        providers.pull(p).await.unwrap();
        until("new key written", || {
            compiled(home).iter().any(|name| name != &key)
        })
        .await;
        assert_eq!(std::fs::read(&source).unwrap(), b"user data");
    }

    #[test]
    fn only_what_may_hold_domains_gets_a_compiled_file() {
        use RuleBehavior::{Classical, Domain, IpCidr};
        let source = [7; 32];
        for (behavior, format) in [
            (Some(IpCidr), None),
            (Some(Classical), None),
            (None, Some(RuleFormat::Mrs)),
        ] {
            assert_eq!(file_name(&def(behavior, format), &source), None);
        }
        let names: HashSet<String> = [
            (None, None),
            (Some(Domain), None),
            (Some(Domain), Some(RuleFormat::Text)),
            (Some(Domain), Some(RuleFormat::DomainSet)),
        ]
        .into_iter()
        .map(|(behavior, format)| file_name(&def(behavior, format), &source).unwrap())
        .collect();
        assert_eq!(names.len(), 4);
    }
}
