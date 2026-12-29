use std::collections::BTreeMap;

use base64::Engine as _;
use concord_common::exchange_query::{ContentKind, StatusClass};
use concord_engine::mitm_types::{
    Action as MitmAction, AnsweredBy, App as MitmApp, Body as EngineBody, CertificateInfo,
    ConnectionExchanges, Exchange as EngineExchange, ExchangeSummary, Facets as EngineFacets,
    QueryAnswer, RateBucket, RouteNote,
};
use concord_proto::types::{
    MitmAction as WireAction, MitmAnswer, MitmApp as WireApp, MitmBody, MitmCertificateInfo,
    MitmExchange, MitmExchangeList, MitmExchangeSummary, MitmFacets, MitmKind, MitmQueryAnswer,
    MitmRateBucket, MitmRouteNote, MitmStatus,
};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

/// The capture keeps the times it stamped itself, which always format.
fn rfc3339(at: OffsetDateTime) -> String {
    at.format(&Rfc3339).unwrap_or_default()
}

fn count(value: usize) -> u64 {
    u64::try_from(value).unwrap_or(u64::MAX)
}

project_enum! {
    pub fn status_class(MitmStatus) -> StatusClass, fn mitm_status {
        Informational, Success, Redirect, ClientError, ServerError, Failed, Pending,
    }
}

project_enum! {
    pub fn content_kind(MitmKind) -> ContentKind, fn mitm_kind {
        Json, Html, Script, Css, Image, Font, Media, Text, Other,
    }
}

project_enum! {
    fn answer(AnsweredBy) -> MitmAnswer { Reject, Redirect, MapLocal, Script }
}

project_struct! {
    fn app(MitmApp) -> WireApp { process, process_path, uid }
}

project_struct! {
    fn summary(ExchangeSummary) -> MitmExchangeSummary {
        id,
        start: rfc3339(start),
        pending, duration, method, url, status, request_size, response_size, error, host, path,
        content_type,
        status_class: mitm_status(status_class),
        kind: mitm_kind(kind),
        rewritten,
        action_kinds: action_kinds.into_iter().map(str::to_owned).collect(),
        answer: answer.map(self::answer),
        connection_id,
        app: app.map(self::app),
    }
}

fn summaries(list: Vec<ExchangeSummary>) -> Vec<MitmExchangeSummary> {
    list.into_iter().map(summary).collect()
}

pub fn exchange_list(exchanges: ConnectionExchanges) -> MitmExchangeList {
    let ConnectionExchanges { list, closed } = exchanges;
    let concord_engine::mitm_types::ExchangeList {
        capturing,
        since,
        exchanges,
    } = list;
    MitmExchangeList {
        capturing,
        since: since.map(rfc3339),
        exchanges: summaries(exchanges),
        closed,
    }
}

project_struct! {
    fn action(MitmAction) -> WireAction { kind: kind.to_owned(), phase, detail, module }
}

project_struct! {
    fn route_note(RouteNote) -> MitmRouteNote { rule, rule_payload, chains }
}

project_struct! {
    pub fn exchange(EngineExchange) -> MitmExchange {
        summary: self::summary(summary),
        connection, original_url, proto,
        reason: reason.to_owned(),
        ttfb, request_header, response_header,
        actions: actions.into_iter().map(action).collect(),
        route: route.map(route_note),
    }
}

project_struct! {
    pub fn body(EngineBody) -> MitmBody {
        data: base64::engine::general_purpose::STANDARD.encode(data),
        truncated, encoding,
    }
}

fn counts<K: Into<String>>(counts: BTreeMap<K, usize>) -> BTreeMap<String, u64> {
    counts
        .into_iter()
        .map(|(key, value)| (key.into(), count(value)))
        .collect()
}

project_struct! {
    fn facets(EngineFacets) -> MitmFacets {
        status: counts(status),
        method: counts(method),
        kind: counts(kind),
        app: counts(app),
    }
}

project_struct! {
    fn rate_bucket(RateBucket) -> MitmRateBucket {
        t,
        requests: count(requests),
        errors: count(errors),
    }
}

project_struct! {
    pub fn query_answer(QueryAnswer) -> MitmQueryAnswer {
        capturing,
        since: since.map(rfc3339),
        version, oldest,
        held: count(held),
        matched: count(matched),
        exchanges: summaries(exchanges),
        next, unmatched,
        facets: facets.map(self::facets),
        rate: rate.map(|buckets| buckets.into_iter().map(rate_bucket).collect()),
        median_duration,
    }
}

project_struct! {
    pub fn certificate(CertificateInfo) -> MitmCertificateInfo {
        pem, fingerprint, subject,
        not_before: rfc3339(not_before),
        not_after: rfc3339(not_after),
    }
}

#[cfg(test)]
mod tests {
    use concord_engine::mitm_types::ExchangeList;
    use serde::Serialize;
    use serde_json::{Value, json};
    use time::macros::datetime;

    use super::*;

    fn wire(value: impl Serialize) -> Value {
        serde_json::to_value(value).unwrap()
    }

    fn summary_with(full: bool) -> ExchangeSummary {
        ExchangeSummary {
            id: 7,
            start: datetime!(2026-11-23 01:02:03.456 UTC),
            pending: full,
            duration: 12,
            method: "GET".into(),
            url: "https://a.test/p?q".into(),
            status: if full { 0 } else { 404 },
            request_size: 1,
            response_size: 2,
            error: if full { "reset".into() } else { String::new() },
            host: "a.test".into(),
            path: "/p?q".into(),
            content_type: if full {
                "image/png".into()
            } else {
                String::new()
            },
            status_class: if full {
                StatusClass::Pending
            } else {
                StatusClass::ClientError
            },
            kind: if full {
                ContentKind::Image
            } else {
                ContentKind::Other
            },
            rewritten: full,
            action_kinds: if full { vec!["map-local"] } else { Vec::new() },
            answer: full.then_some(AnsweredBy::MapLocal),
            connection_id: full.then_some(3),
            app: full.then(|| MitmApp {
                process: "curl".into(),
                process_path: "/usr/bin/curl".into(),
                uid: Some(10_001),
            }),
        }
    }

    fn summary_wire(full: bool) -> Value {
        let mut summary = json!({
            "id": 7, "start": "2026-11-23T01:02:03.456Z", "duration": 12, "method": "GET",
            "url": "https://a.test/p?q", "status": 404, "request-size": 1, "response-size": 2,
            "host": "a.test", "path": "/p?q", "status-class": "4xx", "kind": "other",
        });
        if full {
            let extra = json!({
                "pending": true, "status": 0, "error": "reset", "content-type": "image/png",
                "status-class": "pending", "kind": "image", "rewritten": true,
                "action-kinds": ["map-local"], "answer": "map-local", "connection-id": 3,
                "app": {"process": "curl", "process-path": "/usr/bin/curl", "uid": 10001},
            });
            merge(&mut summary, extra);
        }
        summary
    }

    fn merge(into: &mut Value, extra: Value) {
        let (Value::Object(into), Value::Object(extra)) = (into, extra) else {
            unreachable!()
        };
        into.extend(extra);
    }

    #[test]
    fn filters_and_summaries_use_the_same_classifications() {
        for name in ["1xx", "2xx", "3xx", "4xx", "5xx", "failed", "pending"] {
            let class = status_class(serde_json::from_value(json!(name)).unwrap());
            assert_eq!(class.name(), name);
            assert_eq!(wire(mitm_status(class)), name);
        }
        for name in [
            "json", "html", "script", "css", "image", "font", "media", "text", "other",
        ] {
            let kind = content_kind(serde_json::from_value(json!(name)).unwrap());
            assert_eq!(kind.name(), name);
            assert_eq!(wire(mitm_kind(kind)), name);
        }
    }

    #[test]
    fn zeroes_and_empty_bodies_survive_the_capture_projection() {
        let mut entry = summary_with(true);
        entry.app.as_mut().unwrap().uid = Some(0);
        entry.connection_id = Some(0);
        entry.action_kinds = vec!["header-rewrite", "map-local"];
        let output = wire(summary(entry));
        assert_eq!(output["connection-id"], 0);
        assert_eq!(output["app"]["uid"], 0);
        assert_eq!(
            output["action-kinds"],
            json!(["header-rewrite", "map-local"])
        );
        for (data, expected) in [(vec![], ""), (vec![0xff], "/w==")] {
            assert_eq!(
                wire(body(EngineBody {
                    data,
                    truncated: false,
                    encoding: String::new()
                })),
                json!({"data":expected})
            );
        }
        let bucket = RateBucket {
            t: 0,
            requests: 1,
            errors: 0,
        };
        assert_eq!(
            wire(rate_bucket(bucket)),
            json!({"t":0,"requests":1,"errors":0})
        );
    }

    #[test]
    fn exchange_lists_reach_the_wire() {
        for full in [true, false] {
            let list = ExchangeList {
                capturing: full,
                since: full.then_some(datetime!(2026-11-23 00:00 UTC)),
                exchanges: vec![summary_with(true), summary_with(false)],
            };
            let mut expected = json!({
                "capturing": full,
                "exchanges": [summary_wire(true), summary_wire(false)],
                "closed": full,
            });
            if full {
                expected["since"] = json!("2026-11-23T00:00:00Z");
            }
            let converted = exchange_list(ConnectionExchanges { list, closed: full });
            assert_eq!(wire(converted), expected);
        }
    }

    #[test]
    fn an_exchange_reaches_the_wire() {
        for full in [true, false] {
            let exchange = EngineExchange {
                summary: summary_with(full),
                connection: if full { "c1".into() } else { String::new() },
                original_url: if full {
                    "http://a.test/".into()
                } else {
                    String::new()
                },
                proto: "HTTP/1.1".into(),
                reason: if full { "Not Found" } else { "" },
                ttfb: 4,
                request_header: [("X-A".to_string(), vec!["1".to_string()])].into(),
                response_header: full
                    .then(|| [("X-B".to_string(), vec!["2".to_string(), "3".to_string()])].into()),
                actions: vec![
                    MitmAction {
                        kind: "header",
                        phase: "request".into(),
                        detail: "X-A".into(),
                        module: "m".into(),
                    },
                    MitmAction {
                        kind: "reject",
                        phase: String::new(),
                        detail: String::new(),
                        module: String::new(),
                    },
                ],
                route: full.then(|| RouteNote {
                    rule: "MATCH".into(),
                    rule_payload: String::new(),
                    chains: vec!["DIRECT".into(), "group".into()],
                }),
            };
            let mut expected = summary_wire(full);
            let rest = json!({
                "proto": "HTTP/1.1", "ttfb": 4, "request-header": {"X-A": ["1"]},
                "response-header": null,
                "actions": [
                    {"kind": "header", "phase": "request", "detail": "X-A", "module": "m"},
                    {"kind": "reject"},
                ],
            });
            merge(&mut expected, rest);
            if full {
                let extra = json!({
                    "connection": "c1", "original-url": "http://a.test/", "reason": "Not Found",
                    "response-header": {"X-B": ["2", "3"]},
                    "route": {"rule": "MATCH", "chains": ["DIRECT","group"]},
                });
                merge(&mut expected, extra);
            }
            assert_eq!(wire(Some(super::exchange(exchange))), expected);
        }
    }

    #[test]
    fn a_body_reaches_the_wire() {
        for full in [true, false] {
            let kept = EngineBody {
                data: b"/page|yes".to_vec(),
                truncated: full,
                encoding: if full { "gzip".into() } else { String::new() },
            };
            let expected = if full {
                json!({"data": "L3BhZ2V8eWVz", "truncated": true, "encoding": "gzip"})
            } else {
                json!({"data": "L3BhZ2V8eWVz"})
            };
            assert_eq!(wire(body(kept)), expected);
        }
    }

    #[test]
    fn a_query_answer_reaches_the_wire() {
        for full in [true, false] {
            let answer = QueryAnswer {
                capturing: true,
                since: full.then_some(datetime!(2026-11-23 00:00 UTC)),
                version: 9,
                oldest: 1,
                held: 5,
                matched: 2,
                exchanges: vec![summary_with(full)],
                next: full.then_some(6),
                unmatched: if full { vec![3] } else { Vec::new() },
                facets: full.then(|| EngineFacets {
                    status: [("2xx", 1)].into(),
                    method: [("GET".to_string(), 2)].into(),
                    kind: [("json", 1)].into(),
                    app: [(String::new(), 1)].into(),
                }),
                rate: full.then(|| {
                    vec![RateBucket {
                        t: 1_000,
                        requests: 2,
                        errors: 1,
                    }]
                }),
                median_duration: full.then_some(40),
            };
            let mut expected = json!({
                "capturing": true, "version": 9, "oldest": 1, "held": 5, "matched": 2,
                "exchanges": [summary_wire(full)],
            });
            if full {
                let extra = json!({
                    "since": "2026-11-23T00:00:00Z", "next": 6, "unmatched": [3],
                    "facets": {"status": {"2xx": 1}, "method": {"GET": 2}, "kind": {"json": 1},
                        "app": {"": 1}},
                    "rate": [{"t": 1000, "requests": 2, "errors": 1}],
                    "median-duration": 40,
                });
                merge(&mut expected, extra);
            }
            assert_eq!(wire(query_answer(answer)), expected);
        }
    }

    #[test]
    fn a_certificate_and_a_script_output_reach_the_wire() {
        let info = CertificateInfo {
            pem: "PEM".into(),
            fingerprint: "ab:cd".into(),
            subject: "CN=Concord".into(),
            not_before: datetime!(2026-01-01 00:00 UTC),
            not_after: datetime!(2036-01-01 00:00 UTC),
        };
        let expected = json!({
            "pem": "PEM", "fingerprint": "ab:cd", "subject": "CN=Concord",
            "not-before": "2026-01-01T00:00:00Z", "not-after": "2036-01-01T00:00:00Z",
        });
        assert_eq!(wire(certificate(info)), expected);
        for full in [true, false] {
            let output = concord_proto::types::MitmScriptOutput {
                logs: vec!["pong".into()],
                result: if full { "{}".into() } else { String::new() },
                error: if full { "boom".into() } else { String::new() },
            };
            let expected = if full {
                json!({"logs": ["pong"], "result": "{}", "error": "boom"})
            } else {
                json!({"logs": ["pong"]})
            };
            assert_eq!(wire(output), expected);
        }
    }
}
