use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use concord_api::{Control, ControlService, DelayTarget, Delivery, Origin, Reload};
use concord_common::Tasks;
use concord_proto::types::{
    ConnectionCloseParams, DelayRunEvent, DnsQueryParams, Empty, ProviderKind, ProxySelectParams,
    ProxyStatesParams,
};
use concord_proto::{ApiError, ErrorData, MAX_MESSAGE};
use futures_util::StreamExt;
use http::{Method, Request, Response, StatusCode};
use http_body_util::{BodyExt, Limited};
use hyper::body::{Body as _, Incoming};
use serde_json::{Map, Value, json};
use tokio::time::timeout;

use crate::http::{
    Body, ConfigSource, Object, bad_request, empty, error, json, not_found, query, segments,
    statuses, unsupported,
};
use crate::patch::Patch;
use crate::shapes::{self, Catalog};
use crate::ui::Ui;
use crate::{CLIENT_TIMEOUT, stream};

const DEFAULT_CONNECTIONS_INTERVAL_MS: u64 = 1000;

pub struct Routes {
    pub control: Arc<Control>,
    pub sessions: Tasks,
    pub ui: Option<Ui>,
}

impl Routes {
    pub async fn handle(&self, request: Request<Incoming>) -> Response<Body> {
        let method = request.method().clone();
        let path = segments(request.uri().path());
        let path: Vec<&str> = path.iter().map(String::as_str).collect();
        match (&method, path.as_slice()) {
            (&Method::GET, []) => {
                json(&json!({ "hello": self.control.info().server.implementation }))
            }
            (&Method::GET, ["version"]) => json(&json!({
                "meta": true,
                "version": format!("v{}", self.control.info().server.version),
            })),
            (&Method::GET, ["api", "tunbox", "verify-node", name]) if self.tunbox_probes() => {
                self.tunbox_verify_node(&request, name).await
            }
            (&Method::GET, ["api", "tunbox", "exit-ipv6", name]) if self.tunbox_probes() => {
                self.tunbox_exit_ipv6(name).await
            }
            (&Method::GET, ["traffic"]) => {
                let values = stream::traffic(&self.control).await;
                stream::respond(request, values, &self.sessions)
            }
            (&Method::GET, ["memory"]) => {
                let values = stream::memory(self.control.clone());
                stream::respond(request, values, &self.sessions)
            }
            (&Method::GET, ["logs"]) => self.logs(request).await,
            (_, ["configs", ..]) => self.configs(request, &method, &path[1..]).await,
            (_, ["proxies", rest @ ..]) => self.proxies(request, &method, rest).await,
            (&Method::GET, ["group", rest @ ..]) => self.groups(request, rest).await,
            (&Method::GET, ["rules"]) => self.rules(),
            (&Method::PATCH, ["rules", "disable"]) => self.disable_rules(request).await,
            (_, ["connections", rest @ ..]) => self.connections(request, &method, rest).await,
            (_, ["providers", "proxies", rest @ ..]) => {
                self.proxy_providers(request, &method, rest).await
            }
            (_, ["providers", "rules", rest @ ..]) => self.rule_providers(&method, rest).await,
            (&Method::POST, ["cache", "fakeip", "flush"]) => {
                match self.control.dns_flush_fake_ip(Empty {}).await {
                    Ok(_) => empty(StatusCode::NO_CONTENT),
                    Err(err) => error(StatusCode::BAD_REQUEST, &err.message),
                }
            }
            (&Method::POST, ["cache", "dns", "flush"]) => {
                let _ = self.control.dns_clear_cache(Empty {}).await;
                empty(StatusCode::NO_CONTENT)
            }
            (&Method::GET, ["dns", "query"]) => self.dns_query(&request).await,
            (&Method::GET, ["ui", ..]) if self.ui.is_some() => not_found_text(),
            (_, ["ui", ..]) if self.ui.is_some() => method_not_allowed(),
            (_, ["restart" | "upgrade" | "debug" | "storage" | "ui", ..]) => unsupported(),
            (
                _,
                []
                | ["version" | "traffic" | "memory" | "logs" | "rules" | "group"]
                | ["group", _]
                | ["group", _, "delay"]
                | ["rules", "disable"]
                | ["cache", "fakeip" | "dns", "flush"]
                | ["dns", "query"],
            ) => method_not_allowed(),
            _ => not_found_text(),
        }
    }

    async fn logs(&self, request: Request<Incoming>) -> Response<Body> {
        let level = query(request.uri(), "level").unwrap_or_else(|| "info".to_string());
        let Some(level) = shapes::parse_level(&level) else {
            return bad_request();
        };
        let structured = query(request.uri(), "format").as_deref() == Some("structured");
        let values = stream::logs(&self.control, level, structured).await;
        stream::respond(request, values, &self.sessions)
    }

    async fn catalog(&self) -> Option<Catalog> {
        let groups = self.control.proxy_groups(Empty {}).await.ok()?;
        let states = self
            .control
            .proxy_states(ProxyStatesParams::default())
            .await
            .map(|states| states.proxies)
            .unwrap_or_default();
        Some(Catalog::new(groups, states))
    }

    fn tunbox_probes(&self) -> bool {
        cfg!(target_env = "ohos")
            && !self.control.external_controller().borrow().secret.is_empty()
    }

    async fn tunbox_has_proxy(&self, name: &str) -> bool {
        self.catalog().await.is_some_and(|catalog| catalog.get(name).is_some())
    }

    /// HarmonyOS node verification. Kept on Concord's controller so requests execute in the
    /// process that owns the configured proxy catalogue, including the VPN extension process.
    async fn tunbox_verify_node(
        &self,
        request: &Request<Incoming>,
        name: &str,
    ) -> Response<Body> {
        if !self.tunbox_has_proxy(name).await {
            return json(&json!({
                "ok": false, "errorKind": "not_found", "httpStatus": 404,
                "detail": "proxy not found"
            }));
        }
        let url = query(request.uri(), "url")
            .unwrap_or_else(|| "https://www.gstatic.com/generate_204".to_string());
        let timeout = query(request.uri(), "timeout")
            .and_then(|value| value.parse::<u64>().ok())
            .filter(|value| *value > 0)
            .unwrap_or(5000)
            .min(60000);
        let Some(expected) = statuses(request) else {
            return bad_request();
        };
        let result = self
            .control
            .delay_test_of(DelayTarget::Direct, name, Some(url), expected, timeout)
            .await;
        if result.value <= 0 {
            let (kind, status, detail) = if result.value == -1 {
                ("timeout", 504, "timeout")
            } else {
                ("transport", 503, "probe failed")
            };
            return json(&json!({
                "ok": false, "errorKind": kind, "httpStatus": status, "detail": detail
            }));
        }
        if name.eq_ignore_ascii_case("DIRECT") || name.eq_ignore_ascii_case("REJECT") {
            return json(&json!({
                "ok": true, "delay": result.value, "direct": true,
                "ip": null, "country": null, "countryCode": null, "city": null
            }));
        }

        let engine = self.control.engine();
        let probe = engine
            .probe_outbound_ip(
                name.to_string(),
                vec![
                    "http://ip-api.com/json/?fields=status,country,countryCode,city,query&lang=zh-CN"
                        .to_string(),
                    "https://api64.ipify.org/?format=json".to_string(),
                ],
                timeout.min(3500) as i64,
                None,
            )
            .await;
        if let Ok(info) = serde_json::from_str::<Value>(&probe.body) {
            return json(&json!({
                "ok": true,
                "delay": result.value,
                "direct": false,
                "ip": info.get("query").or_else(|| info.get("ip")).cloned(),
                "country": info.get("country").cloned(),
                "countryCode": info.get("countryCode").cloned(),
                "city": info.get("city").cloned()
            }));
        }
        json(&json!({
            "ok": true, "delay": result.value, "direct": false,
            "ip": null, "country": null, "countryCode": null, "city": null
        }))
    }

    async fn tunbox_exit_ipv6(&self, name: &str) -> Response<Body> {
        if !self.tunbox_has_proxy(name).await {
            return not_found();
        }
        let result = self
            .control
            .engine()
            .probe_outbound_ip(
                name.to_string(),
                vec!["https://api6.ipify.org/?format=json".to_string()],
                6000,
                None,
            )
            .await;
        let Some(ip) = serde_json::from_str::<Value>(&result.body)
            .ok()
            .and_then(|document| document.get("ip").and_then(Value::as_str).map(str::to_string))
        else {
            return json(&json!({"ip": ""}));
        };
        if ip.parse::<std::net::IpAddr>().is_ok_and(|address| address.is_ipv6()) {
            json(&json!({"ip": ip}))
        } else {
            json(&json!({"ip": ""}))
        }
    }

    /// What mihomo's `default` provider holds, which a provider's namesake does not hide.
    fn profile_catalog(&self) -> Catalog {
        let (proxies, states) = self.control.profile_proxies();
        Catalog::new(proxies, states)
    }

    async fn proxies(
        &self,
        request: Request<Incoming>,
        method: &Method,
        rest: &[&str],
    ) -> Response<Body> {
        let Some(catalog) = self.catalog().await else {
            return not_found();
        };
        match (method, rest) {
            (&Method::GET, []) => json(&catalog.all()),
            (_, [name, tail @ ..]) => {
                let Some(proxy) = catalog.get(name) else {
                    return not_found();
                };
                match (method, tail) {
                    (&Method::GET, []) => json(&proxy),
                    (&Method::PUT, []) => self.select(request, &catalog, name).await,
                    (&Method::DELETE, []) => self.unfix(&catalog, name).await,
                    (&Method::GET, ["delay"]) => {
                        self.delay(&request, DelayTarget::Direct, name).await
                    }
                    _ => method_not_allowed(),
                }
            }
            _ => method_not_allowed(),
        }
    }

    async fn select(
        &self,
        request: Request<Incoming>,
        catalog: &Catalog,
        group: &str,
    ) -> Response<Body> {
        let Some(body): Option<Value> = read_json(request).await else {
            return bad_request();
        };
        let Some(name) = body.get("name").and_then(Value::as_str) else {
            return bad_request();
        };
        let selectable = catalog
            .group(group)
            .is_some_and(|info| info.kind == "Selector" || info.fixed.is_some());
        if !selectable {
            return error(StatusCode::BAD_REQUEST, "Must be a Selector");
        }
        let params = ProxySelectParams {
            group: group.to_string(),
            proxy: name.to_string(),
        };
        match self
            .control
            .proxy_select_as(Origin::Controller, params)
            .await
        {
            Ok(_) => empty(StatusCode::NO_CONTENT),
            Err(err) if matches!(err.data, ErrorData::NotFound { .. }) => error(
                StatusCode::BAD_REQUEST,
                "Selector update error: proxy not exist",
            ),
            Err(err) => error(
                StatusCode::BAD_REQUEST,
                &format!("Selector update error: {}", err.message),
            ),
        }
    }

    /// `proxies.go:150-160`: only a group that can be fixed, not a selector.
    async fn unfix(&self, catalog: &Catalog, group: &str) -> Response<Body> {
        if !catalog
            .group(group)
            .is_some_and(|info| info.fixed.is_some())
        {
            return bad_request();
        }
        match self.clear_fixed(group).await {
            Ok(()) => empty(StatusCode::NO_CONTENT),
            Err(_) => bad_request(),
        }
    }

    async fn clear_fixed(&self, group: &str) -> Result<(), ApiError> {
        let params = ProxySelectParams {
            group: group.to_string(),
            proxy: String::new(),
        };
        self.control
            .proxy_select_as(Origin::Controller, params)
            .await
            .map(|_| ())
    }

    /// `proxies.go:106-148`: a bad `timeout` or `expected` is 400, a deadline
    /// already past is 504, any other failure 503.
    async fn delay(
        &self,
        request: &Request<Incoming>,
        target: DelayTarget,
        name: &str,
    ) -> Response<Body> {
        let Some(timeout) = query(request.uri(), "timeout").and_then(|t| t.parse::<i16>().ok())
        else {
            return bad_request();
        };
        let Some(expected) = statuses(request) else {
            return bad_request();
        };
        let Ok(timeout) = u64::try_from(timeout) else {
            return error(StatusCode::GATEWAY_TIMEOUT, "Timeout");
        };
        if timeout == 0 {
            return error(StatusCode::GATEWAY_TIMEOUT, "Timeout");
        }
        let url = query(request.uri(), "url");
        let result = self
            .control
            .delay_test_of(target, name, url, expected, timeout)
            .await;
        match result.value {
            delay if delay > 0 => json(&json!({ "delay": delay })),
            -1 => error(StatusCode::GATEWAY_TIMEOUT, "Timeout"),
            _ => error(
                StatusCode::SERVICE_UNAVAILABLE,
                "An error occurred in the delay test",
            ),
        }
    }

    async fn groups(&self, request: Request<Incoming>, rest: &[&str]) -> Response<Body> {
        let Some(catalog) = self.catalog().await else {
            return not_found();
        };
        let [name, tail @ ..] = rest else {
            return json(&catalog.groups_only());
        };
        let Some(info) = catalog.group(name) else {
            return not_found();
        };
        match tail {
            [] => json(&shapes::group(info, catalog.states.get(*name))),
            ["delay"] => {
                if info.fixed.is_some() {
                    let _ = self.clear_fixed(name).await;
                }
                let targets = self.control.group_targets(name);
                self.group_delay(&request, targets).await
            }
            _ => not_found_text(),
        }
    }

    /// `groupbase.go:237-263`: the members that answered, or 504 when none did.
    async fn group_delay(
        &self,
        request: &Request<Incoming>,
        targets: Vec<(String, DelayTarget)>,
    ) -> Response<Body> {
        let Some(timeout) = query(request.uri(), "timeout").and_then(|t| t.parse::<i32>().ok())
        else {
            return bad_request();
        };
        let Some(expected) = statuses(request) else {
            return bad_request();
        };
        let timeout = match u64::try_from(timeout) {
            Ok(timeout) if timeout > 0 => timeout,
            _ => return error(StatusCode::GATEWAY_TIMEOUT, ALL_TIMED_OUT),
        };
        let url = query(request.uri(), "url");
        let mut events = self.control.delay_run_of(
            targets,
            url,
            expected,
            timeout,
            Some(GROUP_DELAY_CONCURRENCY),
        );
        let mut delays: HashMap<String, i32> = HashMap::new();
        while let Some(Delivery::Event { data, .. }) = events.next().await {
            match data {
                DelayRunEvent::Result { name, value, .. } if value > 0 => {
                    delays.insert(name, value);
                }
                DelayRunEvent::Result { .. } => {}
                DelayRunEvent::Done => break,
            }
        }
        if delays.is_empty() {
            return error(StatusCode::GATEWAY_TIMEOUT, ALL_TIMED_OUT);
        }
        json(&delays)
    }

    fn rules(&self) -> Response<Body> {
        json(&shapes::Rules {
            rules: &self.control.rule_views(),
        })
    }

    /// `hub/route/rules.go:75-99`: `{ "<index>": true/false }`, ignoring negative or
    /// out-of-range indices and resetting on config reload or restart.
    async fn disable_rules(&self, request: Request<Incoming>) -> Response<Body> {
        let Some(updates) = read_json(request).await.and_then(shapes::rule_disables) else {
            return bad_request();
        };
        if !updates.is_empty() {
            self.control.rule_disable(&updates);
        }
        empty(StatusCode::NO_CONTENT)
    }

    async fn connections(
        &self,
        request: Request<Incoming>,
        method: &Method,
        rest: &[&str],
    ) -> Response<Body> {
        match (method, rest) {
            (&Method::GET, []) if crate::http::is_websocket(request.headers()) => {
                let period = match query(request.uri(), "interval") {
                    None => DEFAULT_CONNECTIONS_INTERVAL_MS,
                    Some(text) => match text.parse::<u64>() {
                        Ok(millis) if millis > 0 => millis,
                        _ => return bad_request(),
                    },
                };
                let values =
                    stream::connections(self.control.clone(), Duration::from_millis(period));
                stream::respond(request, values, &self.sessions)
            }
            (&Method::GET, []) => json(&stream::connection_snapshot(&self.control).await),
            (&Method::DELETE, []) => {
                let params = ConnectionCloseParams {
                    ids: None,
                    all: true,
                };
                let _ = self.control.connection_close(params).await;
                empty(StatusCode::NO_CONTENT)
            }
            (&Method::DELETE, [id]) => {
                if let Ok(id) = id.parse::<u64>() {
                    let params = ConnectionCloseParams {
                        ids: Some(vec![id]),
                        all: false,
                    };
                    let _ = self.control.connection_close(params).await;
                }
                empty(StatusCode::NO_CONTENT)
            }
            _ => method_not_allowed(),
        }
    }

    async fn proxy_providers(
        &self,
        request: Request<Incoming>,
        method: &Method,
        rest: &[&str],
    ) -> Response<Body> {
        if let ["default", tail @ ..] = rest {
            return match (method, tail) {
                (&Method::PUT, []) | (&Method::GET, ["healthcheck"]) => {
                    empty(StatusCode::NO_CONTENT)
                }
                (&Method::GET, tail) => {
                    let catalog = self.profile_catalog();
                    let [proxy, rest @ ..] = tail else {
                        return json(&catalog.default_provider());
                    };
                    let Some(member) = catalog.default_member(proxy) else {
                        return not_found();
                    };
                    match rest {
                        [] => json(&catalog.shape(member)),
                        ["healthcheck"] => match self.control.profile_target(proxy) {
                            Some(target) => self.delay(&request, target, proxy).await,
                            None => not_found(),
                        },
                        _ => not_found_text(),
                    }
                }
                _ => method_not_allowed(),
            };
        }
        let [name, tail @ ..] = rest else {
            if method != Method::GET {
                return method_not_allowed();
            }
            let providers: Vec<_> = self
                .control
                .provider_list(Empty {})
                .await
                .map(|list| list.providers)
                .unwrap_or_default()
                .into_iter()
                .filter(|info| info.kind == ProviderKind::Proxy)
                .collect();
            let catalog = self.profile_catalog();
            let mut map = Map::new();
            for info in &providers {
                let members = self.control.provider_members(&info.name);
                map.insert(info.name.clone(), shapes::proxy_provider(info, &members));
            }
            map.insert("default".to_string(), catalog.default_provider());
            return json(&shapes::wrapped("providers", Value::Object(map)));
        };
        let Some(provider) = self.control.listed_proxy_provider(name) else {
            return not_found();
        };
        match (method, tail) {
            (&Method::GET, []) => json(&shapes::proxy_provider(
                &provider.info(),
                &provider.members(),
            )),
            (&Method::PUT, []) => match provider.update().await {
                Ok(()) => empty(StatusCode::NO_CONTENT),
                Err(err) => error(StatusCode::SERVICE_UNAVAILABLE, &err.message),
            },
            (&Method::GET, ["healthcheck"]) => {
                provider.health_check().await;
                empty(StatusCode::NO_CONTENT)
            }
            (&Method::GET, [proxy, rest @ ..]) => match rest {
                [] => match provider.member(proxy) {
                    Some((member, state)) => json(&shapes::node(&member, Some(&state))),
                    None => not_found(),
                },
                ["healthcheck"] => match provider.target(proxy) {
                    Some(target) => self.delay(&request, target, proxy).await,
                    None => not_found(),
                },
                _ => not_found_text(),
            },
            _ => method_not_allowed(),
        }
    }

    async fn rule_providers(&self, method: &Method, rest: &[&str]) -> Response<Body> {
        match (method, rest) {
            (&Method::GET, []) => {
                let list = self.control.provider_list(Empty {}).await;
                let providers = list.map(|list| list.providers).unwrap_or_default();
                let map: Map<String, Value> = providers
                    .iter()
                    .filter(|info| info.kind == ProviderKind::Rule)
                    .map(|info| (info.name.clone(), shapes::rule_provider(info)))
                    .collect();
                json(&shapes::wrapped("providers", Value::Object(map)))
            }
            (&Method::PUT, [name]) => match self.control.rule_provider_update(name).await {
                Ok(()) => empty(StatusCode::NO_CONTENT),
                Err(err) if matches!(err.data, ErrorData::NotFound { .. }) => not_found(),
                Err(err) => error(StatusCode::SERVICE_UNAVAILABLE, &err.message),
            },
            _ => method_not_allowed(),
        }
    }

    async fn dns_query(&self, request: &Request<Incoming>) -> Response<Body> {
        let params = DnsQueryParams {
            name: query(request.uri(), "name").unwrap_or_default(),
            qtype: Some(query(request.uri(), "type").unwrap_or_else(|| "A".to_string())),
        };
        match self.control.dns_query(params).await {
            Ok(result) => json(&shapes::dns(&result)),
            Err(err) if matches!(err.data, ErrorData::InvalidParams { .. }) => {
                error(StatusCode::BAD_REQUEST, "invalid query type")
            }
            Err(err) => error(StatusCode::INTERNAL_SERVER_ERROR, &err.message),
        }
    }

    async fn configs(
        &self,
        request: Request<Incoming>,
        method: &Method,
        rest: &[&str],
    ) -> Response<Body> {
        match (method, rest) {
            (&Method::GET, []) => match self.control.config_general(Empty {}).await {
                Ok(state) => json(&shapes::configs(&state)),
                Err(err) => error(StatusCode::SERVICE_UNAVAILABLE, &err.message),
            },
            (&Method::PATCH, []) => self.patch(request).await,
            (&Method::PUT, []) => self.reload(request).await,
            (&Method::POST, ["geo"]) => self.update_geo().await,
            _ => method_not_allowed(),
        }
    }

    async fn patch(&self, request: Request<Incoming>) -> Response<Body> {
        let Some(Object(patch)): Option<Object<Patch>> = read_json(request).await else {
            return bad_request();
        };
        let update = match patch.into_update(self.control.host_owned()) {
            Ok(update) => update,
            Err(keys) => {
                return error(
                    StatusCode::BAD_REQUEST,
                    &format!("cannot be changed by Concord: {}", keys.join(", ")),
                );
            }
        };
        match self
            .control
            .config_update_as(Origin::Controller, update)
            .await
        {
            Ok(_) => empty(StatusCode::NO_CONTENT),
            Err(err) => error(StatusCode::BAD_REQUEST, &err.message),
        }
    }

    /// `configs.go:405-454`. A host owns the profile, so only a core running on
    /// its own reloads one; mihomo's embedded builds refuse this the same way.
    async fn reload(&self, request: Request<Incoming>) -> Response<Body> {
        if self.control.host_owned() {
            return error(
                StatusCode::METHOD_NOT_ALLOWED,
                "the host owns the profile; reload it there",
            );
        }
        let force = query(request.uri(), "force").is_some_and(|force| force == "true");
        let Some(source): Option<Option<Object<ConfigSource>>> = read_json(request).await else {
            return bad_request();
        };
        let ConfigSource { path, payload } =
            source.map(|Object(source)| source).unwrap_or_default();
        let text = |value: String| (!value.is_empty()).then_some(value);
        let reload = match (text(payload), text(path)) {
            (Some(payload), _) => Reload::Text(payload),
            (None, Some(path)) => Reload::Path(path),
            (None, None) => Reload::Started,
        };
        match self
            .control
            .reload_profile_forcing(Origin::Controller, reload, force)
            .await
        {
            Ok(_) => empty(StatusCode::NO_CONTENT),
            Err(err) => error(StatusCode::BAD_REQUEST, &err.message),
        }
    }

    /// mihomo updates every database before it answers. A kind already updating is waited
    /// for, not refused.
    async fn update_geo(&self) -> Response<Body> {
        let mut pending = Vec::new();
        for (index, kind) in GEO_KINDS.into_iter().enumerate() {
            match self.control.geo_update_outcome(kind) {
                Ok(outcome) => pending.push((kind, outcome)),
                Err(err) => {
                    let mut message = format!("{kind}: {}", err.message);
                    if !pending.is_empty() {
                        let started: Vec<_> = pending.iter().map(|(kind, _)| *kind).collect();
                        message.push_str(&format!("; {} still updating", started.join(", ")));
                    }
                    let skipped = &GEO_KINDS[index + 1..];
                    if !skipped.is_empty() {
                        message.push_str(&format!("; {} not started", skipped.join(", ")));
                    }
                    return error(StatusCode::INTERNAL_SERVER_ERROR, &message);
                }
            }
        }
        let mut failure = None;
        for (_, outcome) in pending {
            if let Err(err) = outcome.await {
                failure = Some(err.message);
            }
        }
        match failure {
            Some(message) => error(StatusCode::INTERNAL_SERVER_ERROR, &message),
            None => empty(StatusCode::NO_CONTENT),
        }
    }
}

const GEO_KINDS: [&str; 3] = ["MMDB", "ASN", "GEOSITE"];
/// `groupbase.go:259`.
const ALL_TIMED_OUT: &str = "get delay: all proxies timeout";
const GROUP_DELAY_CONCURRENCY: u32 = 10;

fn method_not_allowed() -> Response<Body> {
    empty(StatusCode::METHOD_NOT_ALLOWED)
}

/// chi's plain answer for a path it has no route for.
fn not_found_text() -> Response<Body> {
    let mut response = Response::new(crate::http::full("404 page not found\n"));
    *response.status_mut() = StatusCode::NOT_FOUND;
    response.headers_mut().insert(
        http::header::CONTENT_TYPE,
        http::HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    response
}

async fn read_json<T: serde::de::DeserializeOwned>(request: Request<Incoming>) -> Option<T> {
    let body = request.into_body();
    if body.size_hint().lower() > MAX_MESSAGE {
        return None;
    }
    let limit = usize::try_from(MAX_MESSAGE).unwrap_or(usize::MAX);
    let read = Limited::new(body, limit).collect();
    let bytes = timeout(CLIENT_TIMEOUT, read).await.ok()?.ok()?.to_bytes();
    serde_json::from_slice(&bytes).ok()
}
