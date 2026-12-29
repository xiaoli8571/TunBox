use concord_engine::mitm_types::{
    ArgumentDef, ArgumentKind, DomainEntry, FailureReason, FetchFailure, IgnoreReason, IgnoredView,
    InlineRule, ListEdit, ModuleFormat, ModuleMeta, ModuleOff, ModuleProblem, ModuleRule,
    ModuleStatus, ModuleView, NetworkDef, Policy, ProviderKind, RefusedRule, ResourceDef,
    ResourceKind, ResourceState, ResourceStatus, RuleSetDef, RuleSetSource, RuleView,
};
use concord_proto::types::{
    MitmArgumentKind, MitmDomainEntry, MitmFetchFailure, MitmFetchFailureReason, MitmIgnoreReason,
    MitmListEdit, MitmModuleArgument, MitmModuleFormat, MitmModuleIgnored, MitmModuleInlineRule,
    MitmModuleMeta, MitmModuleNetwork, MitmModuleOff, MitmModulePolicy, MitmModuleProblem,
    MitmModuleResource, MitmModuleResourceStatus, MitmModuleRule, MitmModuleRuleSet,
    MitmModuleStatus, MitmModuleStatusList, MitmModuleView, MitmRefusedRule, MitmResourceKind,
    MitmResourceState, MitmRuleProviderKind, MitmRuleSetSource,
};

pub fn module_view(view: ModuleView) -> MitmModuleView {
    let ModuleView {
        format,
        meta,
        off,
        arguments,
        resources,
        declared_scripts,
        asks_consent,
        issues,
        views,
        rules,
        rule_sets,
        network: asked,
        ignored,
    } = view;
    MitmModuleView {
        format: module_format(format),
        meta: module_meta(meta),
        off: off.map(module_off),
        arguments: arguments.into_iter().map(argument).collect(),
        resources: resources.into_iter().map(resource).collect(),
        declared_scripts,
        asks_consent,
        issues,
        views,
        rules: rules.into_iter().map(rule).collect(),
        rule_sets: rule_sets.into_iter().map(rule_set).collect(),
        network: network(asked),
        ignored: ignored.into_iter().map(ignored_line).collect(),
    }
}

project_enum! {
    fn module_format(ModuleFormat) -> MitmModuleFormat { Surge, Loon, QuantumultX, Stash }
}

project_struct! {
    fn module_meta(ModuleMeta) -> MitmModuleMeta {
        name, desc, author, icon, homepage, category, system, requirement, arguments_desc,
    }
}

project_enum! {
    fn module_off(ModuleOff) -> MitmModuleOff { Requirement, RequirementUnreadable }
}

fn argument(argument: ArgumentDef) -> MitmModuleArgument {
    let ArgumentDef {
        name,
        kind,
        number,
        default,
        label,
        desc,
        line,
    } = argument;
    MitmModuleArgument {
        name,
        kind: match kind {
            ArgumentKind::Text => MitmArgumentKind::Text,
            ArgumentKind::Switch => MitmArgumentKind::Switch,
            ArgumentKind::Select { options } => MitmArgumentKind::Select { options },
        },
        number,
        default,
        label,
        desc,
        line,
    }
}

project_enum! {
    fn resource_kind(ResourceKind) -> MitmResourceKind { Script, MapLocal, Jq }
}

project_struct! {
    fn resource(ResourceDef) -> MitmModuleResource { url, kind: resource_kind(kind), lines }
}

fn rule(view: RuleView) -> MitmModuleRule {
    let RuleView {
        line,
        rule:
            ModuleRule {
                rule,
                policy,
                no_resolve,
                extended_matching,
                requires_resolve,
            },
    } = view;
    MitmModuleRule {
        line,
        rule,
        policy: match policy {
            Policy::Builtin(name) => MitmModulePolicy::Builtin(name.to_owned()),
            Policy::Named(name) => MitmModulePolicy::Named(name),
        },
        no_resolve,
        extended_matching,
        requires_resolve,
    }
}

fn rule_set(set: RuleSetDef) -> MitmModuleRuleSet {
    let RuleSetDef {
        name,
        domain,
        source,
        provider,
    } = set;
    MitmModuleRuleSet {
        name,
        domain,
        source: match source {
            RuleSetSource::Url { url, interval } => MitmRuleSetSource::Url { url, interval },
            RuleSetSource::Inline { rules } => MitmRuleSetSource::Inline {
                rules: rules
                    .into_iter()
                    .map(|inline| {
                        let InlineRule { line, rule } = inline;
                        MitmModuleInlineRule { line, rule }
                    })
                    .collect(),
            },
            RuleSetSource::Builtin { rules } => MitmRuleSetSource::Builtin {
                rules: rules.iter().map(|rule| (*rule).to_owned()).collect(),
            },
            RuleSetSource::File { file } => MitmRuleSetSource::File { file },
        },
        provider: provider.map(|kind| {
            let ProviderKind { behavior, format } = kind;
            MitmRuleProviderKind { behavior, format }
        }),
    }
}

project_struct! {
    fn list_edit(ListEdit) -> MitmListEdit { replace, before, after }
}

fn domain_entries(entries: Vec<DomainEntry>) -> Vec<MitmDomainEntry> {
    entries
        .into_iter()
        .map(|entry| {
            let DomainEntry {
                domain,
                values,
                line: _,
            } = entry;
            MitmDomainEntry { domain, values }
        })
        .collect()
}

project_struct! {
    fn network(NetworkDef) -> MitmModuleNetwork {
        nameserver: nameserver.map(list_edit),
        default_nameserver: default_nameserver.map(list_edit),
        fake_ip_filter: fake_ip_filter.map(list_edit),
        nameserver_policy: domain_entries(nameserver_policy),
        hosts: domain_entries(hosts),
        route_address,
        route_exclude_address: route_exclude_address.map(list_edit),
        bypass_domain: bypass_domain.map(list_edit),
        lines,
    }
}

project_enum! {
    fn ignore_reason(IgnoreReason) -> MitmIgnoreReason {
        Section, AppOnly, Proxies, Setting, ManagedCa, Requirement, RequirementUnreadable,
        ScriptType, Event, Disabled, FinalRule, DeviceRule, RuleType, Policy, NestedRuleSet,
        Reflect, SkipVerifyAll, NoAttachment, Unreadable, Condition, RuntimeValue,
    }
}

project_struct! {
    fn ignored_line(IgnoredView) -> MitmModuleIgnored {
        line, text,
        reason: ignore_reason(reason),
        detail,
    }
}

pub fn module_status(modules: Vec<ModuleStatus>) -> MitmModuleStatusList {
    MitmModuleStatusList {
        modules: modules.into_iter().map(one_status).collect(),
    }
}

fn one_status(status: ModuleStatus) -> MitmModuleStatus {
    let ModuleStatus {
        name,
        enabled,
        in_force,
        problem,
        off,
        resources,
        refused_rules,
        host_network,
    } = status;
    MitmModuleStatus {
        name,
        enabled,
        in_force,
        problem: problem.map(|problem| match problem {
            ModuleProblem::Unreadable { detail } => MitmModuleProblem::Unreadable { detail },
            ModuleProblem::Duplicate => MitmModuleProblem::Duplicate,
        }),
        off: off.map(module_off),
        resources: resources.into_iter().map(resource_status).collect(),
        refused_rules: refused_rules
            .into_iter()
            .map(|refused| {
                let RefusedRule { line, detail } = refused;
                MitmRefusedRule { line, detail }
            })
            .collect(),
        host_network: network(host_network),
    }
}

fn resource_status(status: ResourceStatus) -> MitmModuleResourceStatus {
    let ResourceStatus {
        url,
        kind,
        lines,
        file,
        state,
        error,
    } = status;
    MitmModuleResourceStatus {
        url,
        kind: resource_kind(kind),
        lines,
        file,
        state: match state {
            ResourceState::Ok => MitmResourceState::Ok,
            ResourceState::Failed => MitmResourceState::Failed,
            ResourceState::Missing => MitmResourceState::Missing,
            ResourceState::Fetching => MitmResourceState::Fetching,
        },
        error: error.map(fetch_failure),
    }
}

fn fetch_failure(failure: FetchFailure) -> MitmFetchFailure {
    let FetchFailure {
        reason,
        status,
        detail,
        ..
    } = failure;
    MitmFetchFailure {
        reason: match reason {
            FailureReason::Http => MitmFetchFailureReason::Http,
            FailureReason::Dns => MitmFetchFailureReason::Dns,
            FailureReason::Tls => MitmFetchFailureReason::Tls,
            FailureReason::Timeout => MitmFetchFailureReason::Timeout,
            FailureReason::Connection => MitmFetchFailureReason::Connection,
            FailureReason::Other => MitmFetchFailureReason::Other,
        },
        status,
        detail,
    }
}

#[cfg(test)]
mod tests {
    use concord_proto::types::{
        MitmBodyReplacement, MitmBodyRewrite, MitmDataType, MitmHeader, MitmHeaderAction,
        MitmHeaderRewrite, MitmHostEntry, MitmHosts, MitmIssue, MitmIssueKind, MitmLineEntry,
        MitmLineView, MitmMapLocal, MitmPhase, MitmScript, MitmScriptKind, MitmSourceEntry,
        MitmSources, MitmUrlAction, MitmUrlRewrite, MitmValidateResult,
    };
    use serde::Serialize;
    use serde_json::{Value, json};
    use std::collections::BTreeMap;

    use super::*;

    fn wire(value: impl Serialize) -> Value {
        serde_json::to_value(value).unwrap()
    }

    fn some(text: &str) -> Option<String> {
        Some(text.to_string())
    }

    fn entries() -> BTreeMap<String, Vec<MitmLineEntry>> {
        let views = vec![
            MitmLineView::UrlRewrite(MitmUrlRewrite {
                pattern: "^http://a".into(),
                action: MitmUrlAction::Redirect302,
                replacement: some("https://a"),
                request_head: some("X: 1"),
            }),
            MitmLineView::UrlRewrite(MitmUrlRewrite {
                pattern: "^http://b".into(),
                action: MitmUrlAction::RejectImg,
                replacement: None,
                request_head: None,
            }),
            MitmLineView::HeaderRewrite(MitmHeaderRewrite {
                phase: MitmPhase::Response,
                pattern: "p".into(),
                request_head: some("a"),
                response_head: some("b"),
                action: MitmHeaderAction::HeaderReplaceRegex,
                name: some("X-A"),
                value: None,
                regex: some("r"),
                replacement: some("s"),
            }),
            MitmLineView::BodyRewrite(MitmBodyRewrite {
                phase: MitmPhase::Request,
                pattern: "p".into(),
                request_head: None,
                response_head: None,
                replacements: vec![MitmBodyReplacement {
                    regex: "a".into(),
                    replacement: "b".into(),
                }],
                jq: some(".a"),
            }),
            MitmLineView::MapLocal(MitmMapLocal {
                pattern: "p".into(),
                request_head: None,
                data_type: MitmDataType::TinyGif,
                data: String::new(),
                status: Some(200),
                headers: vec![MitmHeader {
                    name: "X-A".into(),
                    value: "1".into(),
                }],
                content_type: "image/gif".into(),
            }),
            MitmLineView::Script(MitmScript {
                name: "s".into(),
                kind: MitmScriptKind::Cron,
                path: "s.js".into(),
                pattern: None,
                request_head: None,
                response_head: None,
                cronexp: some("* * * * *"),
                event: None,
                requires_body: true,
                binary_body: false,
                max_size: Some(1024),
                timeout_ms: 5000,
            }),
            MitmLineView::Hosts(MitmHosts {
                entries: vec![
                    MitmHostEntry {
                        host: "*.a.test".into(),
                        port: Some(443),
                        exclude: true,
                        reason: None,
                    },
                    MitmHostEntry {
                        host: "a .test".into(),
                        port: None,
                        exclude: false,
                        reason: some("unsupported character U+0020"),
                    },
                ],
            }),
            MitmLineView::Sources(MitmSources {
                entries: vec![MitmSourceEntry {
                    network: "10.0.0.0/8".into(),
                    exclude: false,
                }],
            }),
        ];
        [(
            "url-rewrite".to_string(),
            (0..)
                .zip(views)
                .map(|(index, view)| MitmLineEntry { index, view })
                .collect(),
        )]
        .into()
    }

    fn entries_wire() -> Value {
        let views = json!([
            {"type": "urlRewrite", "pattern": "^http://a", "action": "302",
                "replacement": "https://a", "requestHead": "X: 1"},
            {"type": "urlRewrite", "pattern": "^http://b", "action": "reject-img"},
            {"type": "headerRewrite", "phase": "response", "pattern": "p", "requestHead": "a",
                "responseHead": "b", "action": "header-replace-regex", "name": "X-A",
                "regex": "r", "replacement": "s"},
            {"type": "bodyRewrite", "phase": "request", "pattern": "p",
                "replacements": [{"regex": "a", "replacement": "b"}], "jq": ".a"},
            {"type": "mapLocal", "pattern": "p", "dataType": "tiny-gif", "data": "",
                "status": 200, "headers": [{"name": "X-A", "value": "1"}],
                "contentType": "image/gif"},
            {"type": "script", "name": "s", "kind": "cron", "path": "s.js",
                "cronexp": "* * * * *", "requiresBody": true, "binaryBody": false,
                "maxSize": 1024, "timeoutMs": 5000},
            {"type": "hosts", "entries": [
                {"host": "*.a.test", "port": 443, "exclude": true},
                {"host": "a .test", "exclude": false,
                    "reason": "unsupported character U+0020"}]},
            {"type": "sources", "entries": [{"network": "10.0.0.0/8", "exclude": false}]},
        ]);
        let Value::Array(views) = views else {
            unreachable!()
        };
        let entries = views.into_iter().enumerate();
        let entries: Vec<Value> = entries
            .map(|(index, view)| json!({"index": index, "view": view}))
            .collect();
        json!({"url-rewrite": entries})
    }

    fn issues() -> BTreeMap<String, Vec<MitmIssue>> {
        [(
            "script".to_string(),
            vec![MitmIssue {
                index: 3,
                kind: MitmIssueKind::Resource,
                message: "missing".into(),
            }],
        )]
        .into()
    }

    fn issues_wire() -> Value {
        json!({"script": [{"index": 3, "kind": "resource", "message": "missing"}]})
    }

    fn network_def() -> NetworkDef {
        let edit = ListEdit {
            replace: true,
            before: vec!["1.1.1.1".into()],
            after: vec!["8.8.8.8".into()],
        };
        NetworkDef {
            nameserver: Some(edit.clone()),
            default_nameserver: None,
            fake_ip_filter: Some(edit.clone()),
            nameserver_policy: vec![DomainEntry {
                domain: "a.test".into(),
                values: vec!["1.1.1.1".into()],
                line: 4,
            }],
            hosts: Vec::new(),
            route_address: vec!["10.0.0.0/8".into()],
            route_exclude_address: None,
            bypass_domain: Some(edit),
            lines: vec![4],
        }
    }

    fn network_wire() -> Value {
        let edit = json!({"replace": true, "before": ["1.1.1.1"], "after": ["8.8.8.8"]});
        json!({
            "nameserver": edit,
            "fakeIpFilter": edit,
            "nameserverPolicy": [{"domain": "a.test", "values": ["1.1.1.1"]}],
            "routeAddress": ["10.0.0.0/8"],
            "bypassDomain": edit,
            "lines": [4],
        })
    }

    #[test]
    fn a_validation_reaches_the_wire() {
        let read = MitmValidateResult {
            issues: issues(),
            views: entries(),
        };
        assert_eq!(
            wire(read),
            json!({"issues": issues_wire(), "views": entries_wire()})
        );
    }

    #[test]
    fn a_module_view_reaches_the_wire() {
        let read = ModuleView {
            format: ModuleFormat::QuantumultX,
            meta: ModuleMeta {
                name: some("m"),
                desc: None,
                arguments_desc: some("a"),
                ..ModuleMeta::default()
            },
            off: Some(ModuleOff::RequirementUnreadable),
            arguments: vec![
                ArgumentDef {
                    name: "a".into(),
                    kind: ArgumentKind::Select {
                        options: vec!["x".into(), "y".into()],
                    },
                    number: false,
                    default: "x".into(),
                    label: some("A"),
                    desc: None,
                    line: 2,
                },
                ArgumentDef {
                    name: "b".into(),
                    kind: ArgumentKind::Switch,
                    number: true,
                    default: "true".into(),
                    label: None,
                    desc: some("B"),
                    line: 3,
                },
            ],
            resources: vec![ResourceDef {
                url: "https://a.test/s.js".into(),
                kind: ResourceKind::MapLocal,
                lines: vec![5, 6],
            }],
            declared_scripts: vec![7],
            asks_consent: true,
            issues: issues(),
            views: entries(),
            rules: vec![
                RuleView {
                    line: 8,
                    rule: ModuleRule {
                        rule: "DOMAIN,a.test".into(),
                        policy: Policy::Builtin("REJECT"),
                        no_resolve: true,
                        extended_matching: false,
                        requires_resolve: false,
                    },
                },
                RuleView {
                    line: 9,
                    rule: ModuleRule {
                        rule: "SCRIPT,s".into(),
                        policy: Policy::Named("Proxy".into()),
                        no_resolve: false,
                        extended_matching: true,
                        requires_resolve: true,
                    },
                },
            ],
            rule_sets: vec![
                RuleSetDef {
                    name: "mitm-1".into(),
                    domain: true,
                    source: RuleSetSource::Url {
                        url: "https://a.test/set".into(),
                        interval: Some(86400),
                    },
                    provider: Some(ProviderKind {
                        behavior: "domain".into(),
                        format: "text".into(),
                    }),
                },
                RuleSetDef {
                    name: "mitm-2".into(),
                    domain: false,
                    source: RuleSetSource::Url {
                        url: "https://a.test/other".into(),
                        interval: None,
                    },
                    provider: None,
                },
                RuleSetDef {
                    name: "mitm-3".into(),
                    domain: false,
                    source: RuleSetSource::Inline {
                        rules: vec![InlineRule {
                            line: 10,
                            rule: "DOMAIN,b.test".into(),
                        }],
                    },
                    provider: None,
                },
                RuleSetDef {
                    name: "mitm-4".into(),
                    domain: false,
                    source: RuleSetSource::Builtin {
                        rules: &["IP-CIDR,10.0.0.0/8"],
                    },
                    provider: None,
                },
                RuleSetDef {
                    name: "mitm-5".into(),
                    domain: false,
                    source: RuleSetSource::File {
                        file: "set.list".into(),
                    },
                    provider: None,
                },
            ],
            network: network_def(),
            ignored: vec![IgnoredView {
                line: 11,
                text: "[Panel]".into(),
                reason: IgnoreReason::AppOnly,
                detail: some("panel"),
            }],
        };
        let expected = json!({
            "format": "quantumult-x",
            "meta": {"name": "m", "argumentsDesc": "a"},
            "off": {"reason": "requirementUnreadable"},
            "arguments": [
                {"name": "a", "kind": {"type": "select", "options": ["x", "y"]},
                    "number": false, "default": "x", "label": "A", "line": 2},
                {"name": "b", "kind": {"type": "switch"}, "number": true, "default": "true",
                    "desc": "B", "line": 3},
            ],
            "resources": [{"url": "https://a.test/s.js", "kind": "map-local", "lines": [5, 6]}],
            "declaredScripts": [7],
            "asksConsent": true,
            "issues": issues_wire(),
            "views": entries_wire(),
            "rules": [
                {"line": 8, "rule": "DOMAIN,a.test", "policy": {"builtin": "REJECT"},
                    "noResolve": true, "extendedMatching": false},
                {"line": 9, "rule": "SCRIPT,s", "policy": {"named": "Proxy"},
                    "noResolve": false, "extendedMatching": true, "requiresResolve": true},
            ],
            "ruleSets": [
                {"name": "mitm-1", "domain": true,
                    "source": {"type": "url", "url": "https://a.test/set", "interval": 86400},
                    "provider": {"behavior": "domain", "format": "text"}},
                {"name": "mitm-2", "domain": false,
                    "source": {"type": "url", "url": "https://a.test/other"}},
                {"name": "mitm-3", "domain": false, "source": {"type": "inline",
                    "rules": [{"line": 10, "rule": "DOMAIN,b.test"}]}},
                {"name": "mitm-4", "domain": false,
                    "source": {"type": "builtin", "rules": ["IP-CIDR,10.0.0.0/8"]}},
                {"name": "mitm-5", "domain": false,
                    "source": {"type": "file", "file": "set.list"}},
            ],
            "network": network_wire(),
            "ignored": [
                {"line": 11, "text": "[Panel]", "reason": "appOnly", "detail": "panel"},
            ],
        });
        assert_eq!(wire(module_view(read)), expected);
    }

    #[test]
    fn module_formats_and_an_explicit_zero_interval_reach_the_wire() {
        for (format, name) in [
            (ModuleFormat::Surge, "surge"),
            (ModuleFormat::Loon, "loon"),
            (ModuleFormat::QuantumultX, "quantumult-x"),
            (ModuleFormat::Stash, "stash"),
        ] {
            assert_eq!(wire(module_format(format)), name);
        }
        let set = RuleSetDef {
            name: "test".into(),
            domain: false,
            provider: None,
            source: RuleSetSource::Url {
                url: "https://a.test/set".into(),
                interval: Some(0),
            },
        };
        assert_eq!(wire(rule_set(set))["source"]["interval"], 0);
    }

    #[test]
    fn a_module_status_reaches_the_wire() {
        let read = vec![
            ModuleStatus {
                name: "a".into(),
                enabled: true,
                in_force: false,
                problem: Some(ModuleProblem::Unreadable {
                    detail: "gone".into(),
                }),
                off: Some(ModuleOff::Requirement),
                resources: vec![
                    ResourceStatus {
                        url: "https://a.test/s.js".into(),
                        kind: ResourceKind::Script,
                        lines: vec![2],
                        file: some("ab12.js"),
                        state: ResourceState::Failed,
                        error: Some(FetchFailure::new(
                            FailureReason::Http,
                            Some(404),
                            "not found",
                        )),
                    },
                    ResourceStatus {
                        url: "https://a.test/j".into(),
                        kind: ResourceKind::Jq,
                        lines: vec![3],
                        file: None,
                        state: ResourceState::Fetching,
                        error: None,
                    },
                ],
                refused_rules: vec![RefusedRule {
                    line: 4,
                    detail: "no outbound".into(),
                }],
                host_network: network_def(),
            },
            ModuleStatus {
                name: "b".into(),
                enabled: false,
                in_force: false,
                problem: Some(ModuleProblem::Duplicate),
                off: None,
                resources: Vec::new(),
                refused_rules: Vec::new(),
                host_network: NetworkDef::default(),
            },
        ];
        let expected = json!({"modules": [
            {"name": "a", "enabled": true, "inForce": false,
                "problem": {"reason": "unreadable", "detail": "gone"},
                "off": {"reason": "requirement"},
                "resources": [
                    {"url": "https://a.test/s.js", "kind": "script", "lines": [2],
                        "file": "ab12.js", "state": "failed",
                        "error": {"reason": "http", "status": 404, "detail": "not found"}},
                    {"url": "https://a.test/j", "kind": "jq", "lines": [3], "state": "fetching"},
                ],
                "refusedRules": [{"line": 4, "detail": "no outbound"}],
                "hostNetwork": network_wire()},
            {"name": "b", "enabled": false, "inForce": false,
                "problem": {"reason": "duplicate"}, "resources": [], "refusedRules": [],
                "hostNetwork": {}},
        ]});
        assert_eq!(wire(module_status(read)), expected);
    }
}
