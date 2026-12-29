use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;

pub use concord_config::mitm::MitmSection as RawConfig;
use concord_config::mitm::text::quote;
use concord_config::mitm::{HostEntryDef, Items, LineError, MitmDef, MitmLine, Read, ScriptDef};
use concord_proto::types::MitmIssueKind;
pub use concord_proto::types::{
    MitmIssue as Issue, MitmLineEntry as LineEntry, MitmValidateResult as Validation,
};

use crate::hostlist::{HostList, hosts_view};
use crate::limits::{Limits, script_slot_bytes};
use crate::rules::{
    FileRecord, PreparedResources, ResourceDir, Rules, compile_body_rewrite,
    compile_header_rewrite, compile_map_local, compile_url_rewrite,
};
use crate::script::{CheckedScript, NewPrograms, ScriptHost};
use crate::sources::SourceList;
use crate::view::{LineView, SourcesView};

pub struct ParseEnv {
    pub resources: ResourceDir,
    pub scripts: Arc<ScriptHost>,
}

pub struct Config {
    pub enable: bool,
    pub decrypt_tls: bool,
    pub ca_fingerprint: String,
    pub hosts: HostList,
    pub skip_server_cert_verify: bool,
    pub skip_verify_hosts: HostList,
    pub(crate) sources: SourceList,
    pub auto_quic_block: bool,
    pub h2: bool,
    pub limits: Limits,
    pub(crate) rules: Rules,
    /// Plain HTTP on port 80 is read whatever its host while a rule can act on a request, as
    /// Surge's HTTP engine reads it without a hostname entry.
    pub(crate) plain_http: bool,
    def: Arc<MitmDef>,
    resources: Arc<Resources>,
}

struct LineIssue {
    error: SectionError,
    unread: bool,
}

/// An error a section reports for one of its lines, with the module and the line number in it
/// when the line is a module's.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SectionError {
    pub text: String,
    pub message: String,
    pub module: Option<Arc<str>>,
    pub line: usize,
}

/// What the files a section consulted in the resources directory held as compiling read them,
/// and the script runtime generation that compiled its scripts.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Resources {
    dir: PathBuf,
    runtime: u64,
    files: Vec<FileRecord>,
}

/// The spelling, consulted resources and errors of the section currently in force.
pub(crate) struct Applied {
    def: Arc<MitmDef>,
    resources: Arc<Resources>,
    errors: Vec<LineIssue>,
}

impl Applied {
    pub(crate) fn compiles_from(
        &self,
        def: &MitmDef,
        env: &ParseEnv,
        prepared: &PreparedResources,
    ) -> bool {
        self.def.written_the_same(def) && self.resources.still_matches(env, prepared)
    }

    pub(crate) fn errors(&self, unread: bool) -> Vec<String> {
        self.errors
            .iter()
            .filter(|issue| unread || !issue.unread)
            .map(|issue| issue.error.text.clone())
            .collect()
    }

    pub(crate) fn section_errors(&self) -> Vec<SectionError> {
        self.errors
            .iter()
            .map(|issue| issue.error.clone())
            .collect()
    }
}

impl Resources {
    pub(crate) fn still_matches(&self, env: &ParseEnv, prepared: &PreparedResources) -> bool {
        self.dir == env.resources.path()
            && self.runtime == env.scripts.generation()
            && self.files.iter().all(|record| {
                prepared
                    .seen(&record.file)
                    .is_some_and(|live| record.seen == live)
            })
    }
}

/// What a line put in force and what of it could not be read or compiled: a hostname or
/// source line has both when some of its items apply. `unread` marks an error the section's
/// reading found, before any compiling.
struct LineRead {
    view: Option<LineView>,
    error: Option<LineError>,
    unread: bool,
}

/// The list, then the line's index, text and module.
type Visit<'a> = dyn FnMut(&'static str, usize, &str, Option<&str>, LineRead) + 'a;

fn items<T>(read: &Items<T>, view: Option<LineView>) -> LineRead {
    LineRead {
        view,
        error: read.error.clone(),
        unread: true,
    }
}

fn compiled<D, R>(
    read: &Read<D>,
    compile: impl FnOnce(&D) -> Result<R, LineError>,
    add: impl FnOnce(R) -> LineView,
) -> LineRead {
    let (view, error, unread) = match read.as_ref().map(compile) {
        Err(err) => (None, Some(err.clone()), true),
        Ok(Err(err)) => (None, Some(err), false),
        Ok(Ok(rule)) => (Some(add(rule)), None, false),
    };
    LineRead {
        view,
        error,
        unread,
    }
}

fn each<T>(
    key: &'static str,
    lines: &[MitmLine<T>],
    visit: &mut Visit<'_>,
    mut read: impl FnMut(&T, Option<&Arc<str>>) -> LineRead,
) {
    for line in lines {
        visit(
            key,
            line.index,
            &line.text,
            line.origin.as_deref(),
            read(&line.read, line.origin.as_ref()),
        );
    }
}

fn read_hosts(list: &mut HostList, read: &Items<HostEntryDef>) -> LineRead {
    list.extend_entries(&read.items);
    items(read, hosts_view(read))
}

pub(crate) struct CompiledSection {
    pub config: Config,
    pub applied: Applied,
    pub newly_compiled: NewPrograms,
}

impl Config {
    fn from_limits(def: &MitmDef, limits: Limits) -> Config {
        Config {
            enable: def.enable,
            decrypt_tls: def.decrypt_tls.unwrap_or(true),
            ca_fingerprint: normalize_fingerprint(&def.ca_fingerprint),
            hosts: HostList::default(),
            skip_server_cert_verify: def.skip_server_cert_verify,
            skip_verify_hosts: HostList::default(),
            sources: SourceList::default(),
            auto_quic_block: def.auto_quic_block.unwrap_or(true),
            h2: def.h2,
            limits,
            rules: Rules::default(),
            plain_http: false,
            def: Arc::default(),
            resources: Arc::default(),
        }
    }

    /// Puts each line of `def` in force, list by list, and hands it with how it read to `visit`.
    fn add_lines(
        &mut self,
        def: &MitmDef,
        env: &ParseEnv,
        compile_limit: usize,
        prepared: &PreparedResources,
        newly_compiled: &mut NewPrograms,
        visit: &mut Visit<'_>,
    ) -> Resources {
        let runtime = env.scripts.generation();
        each("hostname", &def.hostname, visit, |read, _| {
            read_hosts(&mut self.hosts, read)
        });
        each(
            "hostname-disabled",
            &def.hostname_disabled,
            visit,
            |read, _| items(read, hosts_view(read)),
        );
        self.hosts.remove_entries(
            def.hostname_disabled
                .iter()
                .flat_map(|line| &line.read.items),
        );
        each(
            "skip-server-cert-verify-hostname",
            &def.skip_server_cert_verify_hostname,
            visit,
            |read, _| read_hosts(&mut self.skip_verify_hosts, read),
        );
        each(
            "client-source-address",
            &def.client_source_address,
            visit,
            |read, _| {
                let entries = self.sources.add(&read.items);
                let view =
                    (!entries.is_empty()).then_some(LineView::Sources(SourcesView { entries }));
                items(read, view)
            },
        );
        let mut files = self.add_rules(def, prepared, visit);
        files.extend(self.add_scripts(
            &def.script,
            env,
            compile_limit,
            prepared,
            newly_compiled,
            visit,
        ));
        Resources {
            dir: env.resources.path().to_path_buf(),
            runtime,
            files,
        }
    }

    fn add_rules(
        &mut self,
        def: &MitmDef,
        prepared: &PreparedResources,
        visit: &mut Visit<'_>,
    ) -> Vec<FileRecord> {
        let rules = &mut self.rules;
        let mut files = Vec::new();
        each("url-rewrite", &def.url_rewrite, visit, |read, module| {
            compiled(read, compile_url_rewrite, |mut rule| {
                rule.module = module.cloned();
                let view = rule.view();
                rules.url_rewrites.push(rule);
                view
            })
        });
        each(
            "header-rewrite",
            &def.header_rewrite,
            visit,
            |read, module| {
                compiled(read, compile_header_rewrite, |mut rule| {
                    rule.module = module.cloned();
                    let view = rule.view();
                    rules.header_rewrites.push(rule);
                    view
                })
            },
        );
        each("body-rewrite", &def.body_rewrite, visit, |read, module| {
            compiled(
                read,
                |def| compile_body_rewrite(def, prepared, &mut files),
                |mut rule| {
                    rule.module = module.cloned();
                    let view = rule.view();
                    rules.body_rewrites.push(Arc::new(rule));
                    view
                },
            )
        });
        each("map-local", &def.map_local, visit, |read, module| {
            compiled(
                read,
                |def| compile_map_local(def, prepared, &mut files),
                |(mut rule, view)| {
                    rule.module = module.cloned();
                    rules.map_locals.push(rule);
                    view
                },
            )
        });
        each(
            "request-body-mock",
            &def.request_body_mock,
            visit,
            |read, module| {
                compiled(
                    read,
                    |def| compile_map_local(def, prepared, &mut files),
                    |(mut rule, view)| {
                        rule.module = module.cloned();
                        rules.request_mocks.push(rule);
                        view
                    },
                )
            },
        );
        files
    }

    /// Checks every line before compiling any file, so that the files of the lines that pass
    /// compile together.
    fn add_scripts(
        &mut self,
        lines: &[MitmLine<Read<ScriptDef>>],
        env: &ParseEnv,
        compile_limit: usize,
        prepared: &PreparedResources,
        newly_compiled: &mut NewPrograms,
        visit: &mut Visit<'_>,
    ) -> Vec<FileRecord> {
        let checked: Vec<_> = lines
            .iter()
            .map(|line| match &line.read {
                Read::Ok(def) => CheckedScript::new(def).map_err(|err| (err, false)),
                Read::Err(err) => Err((err.clone(), true)),
            })
            .collect();
        env.scripts.compile_ahead(
            checked.iter().flatten().map(CheckedScript::path),
            compile_limit,
            prepared,
            newly_compiled,
        );
        let mut files = Vec::new();
        for (line, checked) in lines.iter().zip(checked) {
            let script = checked.and_then(|checked| {
                checked
                    .compile(
                        &env.scripts,
                        &mut files,
                        compile_limit,
                        prepared,
                        newly_compiled,
                    )
                    .map_err(|err| (err, false))
            });
            let line_read = match script {
                Ok(mut script) => {
                    script.module = line.origin.clone();
                    let view = script.view();
                    self.rules.scripts.push(Arc::new(script));
                    LineRead {
                        view: Some(view),
                        error: None,
                        unread: false,
                    }
                }
                Err((error, unread)) => LineRead {
                    view: None,
                    error: Some(error),
                    unread,
                },
            };
            visit(
                "script",
                line.index,
                &line.text,
                line.origin.as_deref(),
                line_read,
            );
        }
        files
    }

    /// Whether `other` puts the same section in force from the same resource contents.
    pub fn same(&self, other: &Config) -> bool {
        self.def.reads_the_same(&other.def) && self.resources == other.resources
    }

    pub fn script_names(&self) -> Vec<&str> {
        self.rules
            .scripts
            .iter()
            .map(|script| script.name.as_str())
            .collect()
    }
}

/// Single candidate preparation object carrying resolved limits, single-read resources, compiled
/// section artifacts, and validation diagnostics. Both `validate` and `apply` consume from this
/// same object so their limit resolution, resource reads, and QuickJS compile slot limits cannot
/// diverge.
pub(crate) struct PreparedCandidate {
    pub(crate) compiled: CompiledSection,
    pub(crate) validation: Validation,
}

impl PreparedCandidate {
    pub(crate) fn prepare(
        def: MitmDef,
        env: &ParseEnv,
        inline_files: &std::collections::HashMap<String, Vec<u8>>,
    ) -> Self {
        let resolved = crate::limits::resolve_limits(def.limits);
        let pins = crate::rules::Pins::default();
        let prepared = PreparedResources::read(&def, &env.resources, inline_files, &pins);
        Self::prepare_with_resolved(def, resolved, env, &prepared)
    }

    pub(crate) fn prepare_with_resolved(
        def: MitmDef,
        resolved: Result<Limits, crate::limits::LimitError>,
        env: &ParseEnv,
        prepared: &PreparedResources,
    ) -> Self {
        let mut validation = Validation {
            issues: BTreeMap::new(),
            views: BTreeMap::new(),
        };
        let limits = match resolved {
            Ok(limits) => limits,
            Err(err) => {
                validation
                    .issues
                    .entry("limits".to_string())
                    .or_default()
                    .push(Issue {
                        index: 0,
                        kind: MitmIssueKind::Syntax,
                        message: err.to_string(),
                    });
                Limits::defaults()
            }
        };
        let mut config = Config::from_limits(&def, limits);
        let compile_slot = script_slot_bytes(
            config.limits.script_memory as usize,
            config.limits.script_concurrency,
        );
        let mut errors = Vec::new();
        let mut newly_compiled = Vec::new();
        let resources = Arc::new(config.add_lines(
            &def,
            env,
            compile_slot,
            prepared,
            &mut newly_compiled,
            &mut |key, index, text, origin, read| {
                let wire_index = u32::try_from(index).unwrap_or(u32::MAX);
                if let Some(err) = read.error {
                    let quoted = quote(text);
                    errors.push(LineIssue {
                        error: SectionError {
                            text: match origin {
                                Some(module) => {
                                    format!("module {module} line {index}: {key} {quoted}: {err}")
                                }
                                None => format!("{key}[{index}] {quoted}: {err}"),
                            },
                            message: err.message.clone(),
                            module: origin.map(Arc::from),
                            line: index,
                        },
                        unread: read.unread,
                    });
                    validation
                        .issues
                        .entry(key.to_string())
                        .or_default()
                        .push(Issue {
                            index: wire_index,
                            kind: crate::view::issue_kind(err.kind),
                            message: err.message,
                        });
                }
                if let Some(view) = read.view {
                    validation
                        .views
                        .entry(key.to_string())
                        .or_default()
                        .push(LineEntry {
                            index: wire_index,
                            view,
                        });
                }
            },
        ));
        let def = Arc::new(def);
        config.resources = resources.clone();
        config.def = def.clone();
        config.hosts.index();
        config.skip_verify_hosts.index();
        config.rules.index();
        config.plain_http = config.rules.acts_on_requests();
        let applied = Applied {
            def,
            resources,
            errors,
        };
        PreparedCandidate {
            compiled: CompiledSection {
                config,
                applied,
                newly_compiled,
            },
            validation,
        }
    }
}

#[cfg(test)]
pub fn check(raw: &RawConfig, env: &ParseEnv) -> Validation {
    check_def(&MitmDef::read(raw), env)
}

pub(crate) fn check_def(def: &MitmDef, env: &ParseEnv) -> Validation {
    PreparedCandidate::prepare(def.clone(), env, &std::collections::HashMap::new()).validation
}

/// Upper-case hex pairs joined by colons.
pub fn normalize_fingerprint(text: &str) -> String {
    let hex = text.trim().chars().filter(|c| !matches!(c, ':' | ' '));
    let mut pairs = String::new();
    for (index, c) in hex.flat_map(char::to_uppercase).enumerate() {
        if index > 0 && index % 2 == 0 {
            pairs.push(':');
        }
        pairs.push(c);
    }
    pairs
}

#[cfg(test)]
mod tests {
    use super::*;

    fn env() -> (tempfile::TempDir, ParseEnv) {
        let home = tempfile::tempdir().unwrap();
        let env = ParseEnv {
            resources: ResourceDir::from_dir(home.path().join("resources")),
            scripts: Arc::new(ScriptHost::default()),
        };
        (home, env)
    }

    fn lines(items: &[&str]) -> Vec<String> {
        items.iter().map(|item| item.to_string()).collect()
    }

    #[test]
    fn check_names_the_item_of_a_hostname_line() {
        let (_home, env) = env();
        let raw = RawConfig {
            hostname: lines(&["b.test", "a.test, bad host"]),
            ..RawConfig::default()
        };
        let issues = check(&raw, &env).issues;
        let want = vec![Issue {
            index: 1,
            kind: MitmIssueKind::Invalid,
            message: "\"bad host\": unsupported character U+0020".to_string(),
        }];
        assert_eq!(issues, BTreeMap::from([("hostname".to_string(), want)]));
    }

    #[test]
    fn validate_names_the_lines_of_each_list() {
        let (_home, env) = env();
        let raw = RawConfig {
            hostname: lines(&["a.test"]),
            url_rewrite: lines(&["^ok _ reject", "(broken _ reject", "# note"]),
            ..RawConfig::default()
        };
        let issues = check(&raw, &env).issues;
        assert_eq!(issues.len(), 1);
        assert_eq!(issues["url-rewrite"].len(), 1);
        assert_eq!(issues["url-rewrite"][0].index, 1);
    }

    fn parse_candidate(raw: RawConfig, env: &ParseEnv) -> (Config, Vec<String>) {
        let candidate =
            PreparedCandidate::prepare(MitmDef::read(&raw), env, &std::collections::HashMap::new());
        if let Some(issues) = candidate.validation.issues.get("limits") {
            let mut config = Config::from_limits(&MitmDef::default(), Limits::defaults());
            config.enable = false;
            return (
                config,
                issues.iter().map(|issue| issue.message.clone()).collect(),
            );
        }
        (
            candidate.compiled.config,
            candidate.compiled.applied.errors(true),
        )
    }

    #[test]
    fn disabled_host_lines_match_removing_each_line_in_turn() {
        let (_home, env) = env();
        let raw = RawConfig {
            hostname: lines(&[
                "-a.test, a.test, a.test:0",
                "b.test, c.test, *.test, b.test",
            ]),
            hostname_disabled: lines(&[
                "a.test:0, bad host",
                "# note",
                "b.test, b.test",
                "-a.test",
            ]),
            ..RawConfig::default()
        };
        let (mut expected, _) = HostList::parse(&raw.hostname);
        for line in &raw.hostname_disabled {
            expected.remove(&HostList::parse(std::slice::from_ref(line)).0);
        }
        let (config, errors) = parse_candidate(raw, &env);
        assert_eq!(config.hosts, expected);
        assert_eq!(errors.len(), 1, "{errors:?}");
        assert!(errors[0].contains("hostname-disabled"));
        assert!(errors[0].contains("bad host"));
    }

    #[test]
    fn parse_names_the_bad_line() {
        let (_home, env) = env();
        let raw = RawConfig {
            url_rewrite: lines(&["# comment", "", "^ok _ reject", "broken"]),
            map_local: lines(&["^x data-type=nope"]),
            ..RawConfig::default()
        };
        let (_, errors) = parse_candidate(raw, &env);
        assert_eq!(errors.len(), 2, "{errors:?}");
        assert!(
            errors[0].contains("url-rewrite[3] \"broken\""),
            "{}",
            errors[0]
        );
        assert!(errors[1].contains("map-local"), "{}", errors[1]);
    }

    #[test]
    fn a_profile_section_leaves_the_lines_it_cannot_read_to_its_load() {
        let (_home, env) = env();
        let raw = RawConfig {
            enable: true,
            url_rewrite: lines(&["broken"]),
            map_local: lines(&["^x data=missing.json"]),
            ..RawConfig::default()
        };
        let def = MitmDef::read(&raw);
        let candidate = PreparedCandidate::prepare(def, &env, &std::collections::HashMap::new());
        let errors = candidate.compiled.applied.errors(false);
        assert_eq!(errors.len(), 1, "{errors:?}");
        assert!(errors[0].starts_with("map-local[0] "), "{}", errors[0]);
        let (_, errors) = parse_candidate(raw, &env);
        assert_eq!(errors.len(), 2, "{errors:?}");
    }

    #[test]
    fn module_errors_name_their_source_lines_and_missing_files() {
        use concord_config::mitm::module::{Environment, ModuleInput, read_module};

        let (_home, env) = env();
        let text = r#"[Map Local]
^https://a\.test/ data-type=file data="https://alice:secret@cdn.test:8443/private?key=value#fragment"
# same host, different file
^https://a\.test/ data-type=file data="https://cdn.test:8443/other""#;
        let mut def = read_module(
            text,
            &ModuleInput {
                arguments: &BTreeMap::new(),
                attachments: &BTreeMap::new(),
                environment: &Environment {
                    system: String::new(),
                    language: String::new(),
                },
            },
        )
        .section(text);
        def.mark_origin(&"Sample".into());
        let candidate = PreparedCandidate::prepare(def, &env, &std::collections::HashMap::new());
        let errors = candidate.compiled.applied.section_errors();
        assert_eq!(errors.len(), 2, "{errors:?}");
        let files = [
            "https://alice:secret@cdn.test:8443/private?key=value#fragment",
            "https://cdn.test:8443/other",
        ];
        for ((error, number), file) in errors.iter().zip([2, 4]).zip(files) {
            assert_eq!(error.line, number);
            assert!(
                error
                    .text
                    .starts_with(&format!("module Sample line {number}: map-local")),
                "{error:?}"
            );
            assert_eq!(
                error.message,
                format!(r#"data "{file}" has not been downloaded"#)
            );
            assert!(error.text.contains(&error.message), "{error:?}");
        }
        assert_eq!(
            candidate.validation.issues["map-local"][0].message,
            errors[0].message
        );
    }

    #[test]
    fn a_line_a_module_wrote_names_the_module() {
        let (_home, env) = env();
        let raw = RawConfig {
            enable: true,
            map_local: lines(&["^x data=missing.json"]),
            ..RawConfig::default()
        };
        let mut def = MitmDef::read(&raw);
        def.map_local[0].index = 12;
        def.mark_origin(&"Sample (7)".into());
        let candidate = PreparedCandidate::prepare(def, &env, &std::collections::HashMap::new());
        let errors = candidate.compiled.applied.errors(false);
        assert_eq!(errors.len(), 1, "{errors:?}");
        assert!(
            errors[0].starts_with("module Sample (7) line 12: map-local"),
            "{}",
            errors[0]
        );
    }

    #[test]
    fn defaults_follow_the_go_core() {
        let (_home, env) = env();
        let (config, errors) = parse_candidate(
            RawConfig {
                enable: true,
                ..RawConfig::default()
            },
            &env,
        );
        assert!(errors.is_empty());
        assert!(config.decrypt_tls && config.auto_quic_block && !config.h2);
    }

    #[test]
    fn same_compares_the_section_not_the_compiled_rules() {
        let (_home, env) = env();
        let raw = RawConfig {
            enable: true,
            hostname: lines(&["a.test"]),
            ..RawConfig::default()
        };
        let (a, _) = parse_candidate(raw.clone(), &env);
        let (b, _) = parse_candidate(raw.clone(), &env);
        let (c, _) = parse_candidate(
            RawConfig {
                enable: false,
                ..raw
            },
            &env,
        );
        assert!(a.same(&b) && !a.same(&c));
    }

    #[test]
    fn same_ignores_where_comments_and_blank_lines_put_a_line() {
        let (_home, env) = env();
        let raw = RawConfig {
            enable: true,
            hostname: lines(&["a.test, b.test"]),
            url_rewrite: lines(&["^ok _ reject", "^next _ reject"]),
            ..RawConfig::default()
        };
        let (a, _) = parse_candidate(raw.clone(), &env);
        let (moved, _) = parse_candidate(
            RawConfig {
                hostname: lines(&["# hosts", "", "a.test,b.test"]),
                url_rewrite: lines(&["", "# ads", "  ^ok   _ reject", "^next _ reject"]),
                ..raw.clone()
            },
            &env,
        );
        let (swapped, _) = parse_candidate(
            RawConfig {
                url_rewrite: lines(&["^next _ reject", "^ok _ reject"]),
                ..raw.clone()
            },
            &env,
        );
        let (changed, _) = parse_candidate(
            RawConfig {
                url_rewrite: lines(&["^ok _ reject", "^other _ reject"]),
                ..raw
            },
            &env,
        );
        assert!(a.same(&moved));
        assert!(!a.same(&swapped) && !a.same(&changed));
    }

    #[test]
    fn raw_config_reads_the_wire_names_and_nulls() {
        let raw: RawConfig = serde_json::from_str(
            r#"{"enable":true,"hostname":null,"skip-server-cert-verify":true,"decrypt-tls":false,
            "ca-fingerprint":"ab","h2":true,"limits":{"max-body-size":10}}"#,
        )
        .unwrap();
        assert!(raw.enable && raw.skip_server_cert_verify && raw.h2);
        assert_eq!(raw.decrypt_tls, Some(false));
        assert_eq!(raw.limits.max_body_size, 10);
        assert!(raw.hostname.is_empty());
    }

    #[test]
    fn the_section_reads_its_hosts_and_switches() {
        let (_home, env) = env();
        let raw: RawConfig = serde_json::from_value(serde_json::json!({
            "enable": true,
            "hostname": ["-skip.a.test", "*.a.test"],
            "url-rewrite": [r"^https://x\.a\.test/ad _ reject", "broken"],
        }))
        .unwrap();
        let (config, errors) = parse_candidate(raw, &env);
        assert_eq!(errors.len(), 1, "{errors:?}");
        assert!(config.enable && config.auto_quic_block);
        assert!(config.hosts.matches("x.a.test", 443) && !config.hosts.matches("skip.a.test", 443));

        let raw: RawConfig = serde_json::from_value(serde_json::json!({
            "enable": true,
            "decrypt-tls": false,
            "ca-fingerprint": "aa:bb",
            "h2": true,
        }))
        .unwrap();
        let (config, _) = parse_candidate(raw, &env);
        assert!(!config.decrypt_tls && config.h2);
        assert_eq!(config.ca_fingerprint, "AA:BB");
    }

    #[test]
    fn fingerprints_normalize() {
        assert_eq!(normalize_fingerprint(" ab:cd ef "), "AB:CD:EF");
        assert_eq!(normalize_fingerprint("aabbcc"), "AA:BB:CC");
        assert_eq!(normalize_fingerprint(" AA:bb:CC "), "AA:BB:CC");
        assert_eq!(normalize_fingerprint("aa bb cc"), "AA:BB:CC");
        assert_eq!(normalize_fingerprint("AA:BB:CC:DD"), "AA:BB:CC:DD");
        assert_eq!(normalize_fingerprint("abc"), "AB:C");
        assert_eq!(normalize_fingerprint("a中文b"), "A中:文B");
        assert_eq!(normalize_fingerprint(""), "");
    }

    #[test]
    fn compile_records_resource_digests_from_read_bytes_and_not_read_scripts() {
        use concord_config::mitm::{BodyActionDef, MapLocalBody};

        let (_home, env) = env();
        let res_dir = env.resources.path();
        std::fs::create_dir_all(res_dir).unwrap();
        let small = b"small-local";
        let large = vec![b'x'; crate::rules::LOCAL_PIECE + 5];
        let large_alt = vec![b'y'; crate::rules::LOCAL_PIECE + 9];
        let b64_file = b"aGVsbG8=";
        let jq_file = b".a";
        std::fs::write(res_dir.join("small.txt"), small).unwrap();
        std::fs::write(res_dir.join("large.bin"), &large).unwrap();
        std::fs::write(res_dir.join("enc.b64"), b64_file).unwrap();
        std::fs::write(res_dir.join("f.jq"), jq_file).unwrap();
        std::fs::write(res_dir.join("bad_cron.js"), b"AA").unwrap();

        let raw: RawConfig = serde_json::from_value(serde_json::json!({
            "enable": true,
            "body-rewrite": [r"http-request-jq ^https://a\.test/ '.'"],
            "map-local": [
                r#"^https://a\.test/s data-type=file data="small.txt""#,
                r#"^https://a\.test/l data-type=file data="large.bin""#,
                r#"^https://a\.test/b data-type=base64 data="aGVsbG8=""#,
                r#"^https://a\.test/m data-type=file data="missing.txt""#,
            ],
            "script": [
                r#"BadCron = type=cron,cronexp="0 9 * *",script-path=bad_cron.js"#,
            ],
        }))
        .unwrap();
        let mut def = MitmDef::read(&raw);
        def.body_rewrite[0].read.as_mut().unwrap().action = BodyActionDef::JqFile("f.jq".into());
        def.map_local[2].read.as_mut().unwrap().body = MapLocalBody::File { base64: true };
        def.map_local[2].read.as_mut().unwrap().data = "enc.b64".into();

        let empty = std::collections::HashMap::new();
        let candidate = PreparedCandidate::prepare(def.clone(), &env, &empty);
        let applied = candidate.compiled.applied;
        let matches = |d: &MitmDef| {
            applied.compiles_from(
                d,
                &env,
                &PreparedResources::read(d, &env.resources, &empty, &Default::default()),
            )
        };
        let errors = applied.errors(true);
        assert_eq!(errors.len(), 2, "{errors:?}");
        assert_eq!(applied.resources.files.len(), 5);
        assert!(matches(&def));

        std::fs::write(res_dir.join("f.jq"), b".b").unwrap();
        assert!(!matches(&def));
        std::fs::write(res_dir.join("f.jq"), jq_file).unwrap();
        assert!(matches(&def));

        std::fs::write(res_dir.join("small.txt"), b"small-changed").unwrap();
        assert!(!matches(&def));
        std::fs::write(res_dir.join("small.txt"), small).unwrap();
        assert!(matches(&def));

        std::fs::write(res_dir.join("large.bin"), &large_alt).unwrap();
        assert!(
            matches(&def),
            "a large raw file read at answer stays matched when its content changes while staying large"
        );
        std::fs::write(res_dir.join("large.bin"), b"shrunk").unwrap();
        assert!(
            !matches(&def),
            "a large raw file that shrinks into the inline threshold must recompile"
        );
        std::fs::write(res_dir.join("large.bin"), &large).unwrap();
        assert!(matches(&def));

        std::fs::write(res_dir.join("enc.b64"), b"d29ybGQ=").unwrap();
        assert!(!matches(&def));
        std::fs::write(res_dir.join("enc.b64"), b64_file).unwrap();
        assert!(matches(&def));

        std::fs::write(res_dir.join("missing.txt"), b"appeared").unwrap();
        assert!(
            !matches(&def),
            "a previously missing file appearing must recompile"
        );
        std::fs::remove_file(res_dir.join("missing.txt")).unwrap();
        assert!(matches(&def));

        std::fs::write(res_dir.join("bad_cron.js"), b"CHANGED").unwrap();
        assert!(
            matches(&def),
            "a script that failed before reading its file stays matched"
        );

        let mut reordered = (*applied.resources).clone();
        reordered.files.reverse();
        assert!(reordered.still_matches(
            &env,
            &PreparedResources::read(&def, &env.resources, &empty, &Default::default())
        ));
        std::fs::write(res_dir.join("small.txt"), b"mutated").unwrap();
        assert!(!reordered.still_matches(
            &env,
            &PreparedResources::read(&def, &env.resources, &empty, &Default::default())
        ));
        std::fs::write(res_dir.join("small.txt"), small).unwrap();
        assert!(reordered.still_matches(
            &env,
            &PreparedResources::read(&def, &env.resources, &empty, &Default::default())
        ));
    }
}
