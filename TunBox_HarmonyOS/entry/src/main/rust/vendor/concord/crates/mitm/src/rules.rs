#[cfg(test)]
use std::path::Path;
use std::sync::Arc;

use bytes::Bytes;

use concord_config::mitm::text::{decode_base64, quote};
use concord_config::mitm::{
    BodyActionDef, BodyRewriteDef, HeaderEditDef, HeaderRewriteDef, LineError, MapLocalBody,
    MapLocalDef, UrlRewriteDef,
};
use http::StatusCode;
use http::header::{CONTENT_TYPE, HeaderMap, HeaderName, HeaderValue};
#[cfg(test)]
use sha2::{Digest, Sha256};

use crate::heads::{HeadConditions, Heads};
use crate::jq::{Jq, JqOutcome};
use crate::pattern::Pattern;
use crate::script::{Script, ScriptKind};
use crate::view::{HeaderAction, LineView};

pub(crate) use concord_config::mitm::UrlAction;

mod index;
mod resource;
mod views;

#[cfg(all(test, unix))]
pub(crate) use resource::read_resource;
pub(crate) use resource::{FileKind, FileRecord, FileRef, PreparedResources};
pub use resource::{LocalBody, PinKey, PinRead, Pins, ResourceDir};

/// The piece a map-local file is answered in. A file no larger than one piece stays in memory:
/// answering it from disk would take its whole size per answer anyway.
pub(crate) const LOCAL_PIECE: usize = 32 << 10;

const TINY_GIF_BASE64: &str = "R0lGODlhAQABAIAAAAAAAP///yH5BAEAAAAALAAAAAABAAEAAAIBRAA7";

#[derive(Debug)]
pub struct UrlRewrite {
    pattern: Pattern,
    /// Quantumult X's `url-and-header`: matched against the request head once the URL matches.
    head: Option<Pattern>,
    pub replacement: String,
    pub action: UrlAction,
    /// The module whose line it is; none for the profile's own.
    pub(crate) module: Option<Arc<str>>,
}

#[derive(Debug)]
enum HeaderEdit {
    Add(HeaderName, HeaderValue),
    Del(HeaderName),
    Replace(HeaderName, HeaderValue),
    ReplaceRegex(HeaderName, Pattern, String),
    /// Quantumult X's `request-header` and `response-header`: a replacement over the whole
    /// head, its first line included.
    Text(Pattern, String),
}

#[derive(Debug)]
pub struct HeaderRewrite {
    response: bool,
    pattern: Pattern,
    conditions: HeadConditions,
    edit: HeaderEdit,
    /// The module whose line it is; none for the profile's own.
    pub(crate) module: Option<Arc<str>>,
}

#[derive(Debug)]
struct BodyReplacement {
    pattern: Pattern,
    with: String,
}

#[derive(Debug)]
enum BodyAction {
    Replace(Vec<BodyReplacement>),
    Jq(Jq),
}

#[derive(Debug)]
pub struct BodyRewrite {
    response: bool,
    pattern: Pattern,
    conditions: HeadConditions,
    action: BodyAction,
    /// The module whose line it is; none for the profile's own.
    pub(crate) module: Option<Arc<str>>,
}

#[derive(Debug)]
pub struct MapLocal {
    pattern: Pattern,
    conditions: HeadConditions,
    pub status: StatusCode,
    pub header: HeaderMap,
    pub body: LocalBody,
    /// The module whose line it is; none for the profile's own.
    pub(crate) module: Option<Arc<str>>,
}

#[derive(Debug, Default)]
pub struct Rules {
    pub(crate) url_rewrites: Vec<UrlRewrite>,
    pub(crate) header_rewrites: Vec<HeaderRewrite>,
    pub(crate) body_rewrites: Vec<Arc<BodyRewrite>>,
    pub(crate) map_locals: Vec<MapLocal>,
    /// Loon's `mock-request-body`: bodies a request goes upstream with instead of its own.
    pub(crate) request_mocks: Vec<MapLocal>,
    pub(crate) scripts: Vec<Arc<Script>>,
    indexes: index::Indexes,
}

impl UrlRewrite {
    pub(crate) fn source(&self) -> &str {
        self.pattern.source()
    }
}

impl MapLocal {
    pub(crate) fn source(&self) -> &str {
        self.pattern.source()
    }
}

pub fn tiny_gif() -> Vec<u8> {
    decode_base64(TINY_GIF_BASE64).unwrap_or_default()
}

pub(crate) fn compile_url_rewrite(def: &UrlRewriteDef) -> Result<UrlRewrite, LineError> {
    Ok(UrlRewrite {
        pattern: Pattern::new(&def.pattern)?,
        head: def.head.as_deref().map(Pattern::new).transpose()?,
        replacement: def.replacement.clone(),
        action: def.action,
        module: None,
    })
}

pub(crate) fn compile_header_rewrite(def: &HeaderRewriteDef) -> Result<HeaderRewrite, LineError> {
    let edit = match &def.edit {
        HeaderEditDef::Add(name, value) => HeaderEdit::Add(name.clone(), value.clone()),
        HeaderEditDef::Del(name) => HeaderEdit::Del(name.clone()),
        HeaderEditDef::Replace(name, value) => HeaderEdit::Replace(name.clone(), value.clone()),
        HeaderEditDef::ReplaceRegex(name, pattern, with) => {
            HeaderEdit::ReplaceRegex(name.clone(), Pattern::new(pattern)?, with.clone())
        }
        HeaderEditDef::Text(pattern, with) => {
            HeaderEdit::Text(Pattern::new(pattern)?, with.clone())
        }
    };
    Ok(HeaderRewrite {
        response: def.response,
        pattern: Pattern::new(&def.pattern)?,
        conditions: HeadConditions::compile(&def.conditions)?,
        edit,
        module: None,
    })
}

impl HeaderEdit {
    fn action(&self) -> HeaderAction {
        match self {
            HeaderEdit::Add(..) => HeaderAction::HeaderAdd,
            HeaderEdit::Del(_) => HeaderAction::HeaderDel,
            HeaderEdit::Replace(..) => HeaderAction::HeaderReplace,
            HeaderEdit::ReplaceRegex(..) => HeaderAction::HeaderReplaceRegex,
            HeaderEdit::Text(..) => HeaderAction::HeaderTextReplace,
        }
    }
}

impl HeaderRewrite {
    /// The pattern and replacement of a rule that rewrites the whole head, which its caller
    /// applies as only it knows the first line.
    pub(crate) fn whole_head(&self) -> Option<(&Pattern, &str)> {
        match &self.edit {
            HeaderEdit::Text(pattern, replacement) => Some((pattern, replacement)),
            _ => None,
        }
    }

    pub(crate) fn apply(&self, header: &mut HeaderMap) -> bool {
        match &self.edit {
            HeaderEdit::Add(name, value) => {
                header.append(name.clone(), value.clone());
            }
            HeaderEdit::Del(name) => return header.remove(name).is_some(),
            HeaderEdit::Replace(name, value) => {
                if !header.contains_key(name) {
                    return false;
                }
                header.insert(name.clone(), value.clone());
            }
            HeaderEdit::ReplaceRegex(name, regex, replacement) => {
                if !header.contains_key(name) {
                    return false;
                }
                let mut changed = false;
                let mut values: Vec<HeaderValue> = Vec::new();
                for (at, value) in header.get_all(name).iter().enumerate() {
                    let next = value
                        .to_str()
                        .ok()
                        .and_then(|text| regex.replace_if_matched(text, replacement, true))
                        .flatten()
                        .and_then(|text| HeaderValue::from_str(&text).ok());
                    if let Some(next) = next {
                        if !changed {
                            values.extend(header.get_all(name).iter().take(at).cloned());
                            changed = true;
                        }
                        values.push(next);
                    } else if changed {
                        values.push(value.clone());
                    }
                }
                if changed {
                    header.remove(name);
                    for value in values {
                        header.append(name.clone(), value);
                    }
                }
            }
            HeaderEdit::Text(..) => return false,
        }
        true
    }
}

pub(crate) fn compile_body_rewrite(
    def: &BodyRewriteDef,
    prepared: &PreparedResources,
    files: &mut Vec<FileRecord>,
) -> Result<BodyRewrite, LineError> {
    let action = match &def.action {
        BodyActionDef::Replace(pairs) => BodyAction::Replace(
            pairs
                .iter()
                .map(|(pattern, with)| {
                    Ok(BodyReplacement {
                        pattern: Pattern::multiline(pattern)?,
                        with: with.clone(),
                    })
                })
                .collect::<Result<_, LineError>>()?,
        ),
        BodyActionDef::Jq(expression) => BodyAction::Jq(Jq::compile(expression)?),
        BodyActionDef::JqFile(name) => {
            let (code, _) = prepared.consult_whole("jq file", name, files)?;
            let code = std::str::from_utf8(&code).map_err(|_| {
                LineError::resource(format!("jq file {} is not UTF-8", quote(name)))
            })?;
            BodyAction::Jq(Jq::compile(code)?)
        }
    };
    Ok(BodyRewrite {
        response: def.response,
        pattern: Pattern::new(&def.pattern)?,
        conditions: HeadConditions::compile(&def.conditions)?,
        action,
        module: None,
    })
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum RuleRewrite {
    Unchanged,
    Rewritten(String),
    Overflow,
}

impl BodyRewrite {
    pub(crate) fn uses_jq(&self) -> bool {
        matches!(self.action, BodyAction::Jq(_))
    }

    pub(crate) fn apply(
        &self,
        body: &str,
        max_bytes: usize,
        charge: crate::body::Charge<'_>,
    ) -> RuleRewrite {
        match &self.action {
            BodyAction::Replace(replacements) => {
                let mut current: Option<String> = None;
                for replacement in replacements {
                    let input = current.as_deref().unwrap_or(body);
                    let step = crate::body::Charge {
                        held: charge.held + current.as_ref().map_or(0, String::capacity),
                        lease: charge.lease,
                    };
                    match replacement.pattern.replace_if_matched_bounded(
                        input,
                        &replacement.with,
                        max_bytes,
                        step,
                    ) {
                        crate::pattern::ReplaceOutcome::Replaced(replaced) => {
                            current = Some(replaced);
                        }
                        crate::pattern::ReplaceOutcome::Unchanged
                        | crate::pattern::ReplaceOutcome::Failed => {}
                        crate::pattern::ReplaceOutcome::Overflow => return RuleRewrite::Overflow,
                    }
                }
                match current {
                    Some(out) => RuleRewrite::Rewritten(out),
                    None => RuleRewrite::Unchanged,
                }
            }
            BodyAction::Jq(jq) => match jq.run_bounded(body, max_bytes, charge) {
                JqOutcome::Rewritten(rewritten) => RuleRewrite::Rewritten(rewritten),
                JqOutcome::Overflow => RuleRewrite::Overflow,
                JqOutcome::NotJson => {
                    tracing::debug!("[MITM] jq rewrite skipped: the body is not JSON");
                    RuleRewrite::Unchanged
                }
                JqOutcome::Empty => RuleRewrite::Unchanged,
                JqOutcome::Failed(err) => {
                    tracing::warn!("[MITM] jq rewrite failed: {err}");
                    RuleRewrite::Unchanged
                }
            },
        }
    }
}

/// A `map-local` or `request-body-mock` line's rule, its body read from the resources
/// directory when the line names a file.
pub(crate) fn compile_map_local(
    def: &MapLocalDef,
    prepared: &PreparedResources,
    files: &mut Vec<FileRecord>,
) -> Result<(MapLocal, LineView), LineError> {
    let body = match &def.body {
        MapLocalBody::Text => LocalBody::Bytes(Bytes::copy_from_slice(def.data.as_bytes())),
        MapLocalBody::TinyGif => LocalBody::Bytes(tiny_gif().into()),
        MapLocalBody::Base64(bytes) => LocalBody::Bytes(bytes.clone().into()),
        MapLocalBody::File { base64: false } => {
            let file = FileRef::new("data", &def.data, FileKind::LocalRaw);
            prepared.consult(file, files)?.0
        }
        MapLocalBody::File { base64: true } => {
            let (text, _) = prepared.consult_whole("data", &def.data, files)?;
            let text = String::from_utf8_lossy(&text);
            LocalBody::Bytes(
                decode_base64(text.trim())
                    .map_err(|err| err.within("data"))?
                    .into(),
            )
        }
    };
    let mut header = def.header.clone();
    if !header.contains_key(CONTENT_TYPE) {
        header.insert(CONTENT_TYPE, HeaderValue::from_static(def.content_type));
    }
    let rule = MapLocal {
        pattern: Pattern::new(&def.pattern)?,
        conditions: HeadConditions::compile(&def.conditions)?,
        status: def.status,
        header,
        body,
        module: None,
    };
    let data = match def.body {
        MapLocalBody::TinyGif => "",
        _ => &def.data,
    };
    let view = views::map_local_view(&rule, def.body.data_type(), data, def.request, &def.header);
    Ok((rule, view))
}

#[cfg(test)]
pub(crate) fn parse_url_rewrite(line: &str) -> Result<UrlRewrite, LineError> {
    compile_url_rewrite(&concord_config::mitm::parse_url_rewrite(line)?)
}

#[cfg(test)]
pub(crate) fn parse_header_rewrite(line: &str) -> Result<HeaderRewrite, LineError> {
    compile_header_rewrite(&concord_config::mitm::parse_header_rewrite(line)?)
}

#[cfg(test)]
pub(crate) fn parse_body_rewrite(line: &str) -> Result<BodyRewrite, LineError> {
    let def = concord_config::mitm::parse_body_rewrite(line)?;
    let prepared = match &def.action {
        BodyActionDef::JqFile(name) => {
            PreparedResources::read_whole(&ResourceDir::from_dir(""), "jq file", name)
        }
        _ => PreparedResources::default(),
    };
    compile_body_rewrite(&def, &prepared, &mut Vec::new())
}

#[cfg(test)]
pub(crate) fn parse_map_local(
    line: &str,
    resources: &Path,
    request: bool,
) -> Result<(MapLocal, LineView), LineError> {
    let def = concord_config::mitm::parse_map_local(line, request)?;
    let dir = ResourceDir::from_dir(resources);
    let prepared = match &def.body {
        MapLocalBody::File { base64: false } => PreparedResources::read_local(&dir, &def.data),
        MapLocalBody::File { base64: true } => {
            PreparedResources::read_whole(&dir, "data", &def.data)
        }
        _ => PreparedResources::default(),
    };
    compile_map_local(&def, &prepared, &mut Vec::new())
}

fn first_local<'r>(
    mut rules: impl Iterator<Item = &'r MapLocal>,
    url: &str,
    heads: &Heads<'_>,
) -> Option<&'r MapLocal> {
    rules.find(|rule| rule.pattern.is_match(url) && heads.allow(&rule.conditions))
}

pub(crate) use index::{RequestScan, ResponsePlan};

impl Rules {
    pub(crate) fn acts_on_requests(&self) -> bool {
        !self.url_rewrites.is_empty()
            || !self.header_rewrites.is_empty()
            || !self.body_rewrites.is_empty()
            || !self.map_locals.is_empty()
            || !self.request_mocks.is_empty()
            || self.scripts.iter().any(|script| {
                matches!(
                    script.kind,
                    ScriptKind::HttpRequest | ScriptKind::HttpResponse
                )
            })
    }

    pub(crate) fn rewrite_url_from(
        &self,
        scan: &RequestScan,
        url: &str,
        heads: &Heads<'_>,
    ) -> Option<(&UrlRewrite, String)> {
        for &idx in &scan.url_rewrites {
            let Some(rule) = self.url_rewrites.get(idx as usize) else {
                continue;
            };
            if !rule.pattern.is_match(url) || !heads.request_allows(rule.head.as_ref()) {
                continue;
            }
            if rule.action.rejects() {
                return Some((rule, String::new()));
            }
            let replaced = rule.pattern.replace(url, &rule.replacement, false)?;
            return Some((rule, replaced));
        }
        None
    }

    pub(crate) fn map_local_from(
        &self,
        scan: &RequestScan,
        url: &str,
        heads: &Heads<'_>,
    ) -> Option<&MapLocal> {
        first_local(
            scan.map_locals
                .iter()
                .filter_map(|&idx| self.map_locals.get(idx as usize)),
            url,
            heads,
        )
    }

    pub(crate) fn request_mock_from(
        &self,
        scan: &RequestScan,
        url: &str,
        heads: &Heads<'_>,
    ) -> Option<&MapLocal> {
        first_local(
            scan.request_mocks
                .iter()
                .filter_map(|&idx| self.request_mocks.get(idx as usize)),
            url,
            heads,
        )
    }

    pub(crate) fn request_header_rewrites_from(
        &self,
        scan: &RequestScan,
        url: &str,
        heads: &Heads<'_>,
    ) -> Vec<&HeaderRewrite> {
        scan.headers
            .iter()
            .filter_map(|&idx| self.header_rewrites.get(idx as usize))
            .filter(|rule| rule.pattern.is_match(url) && heads.allow(&rule.conditions))
            .collect()
    }

    pub(crate) fn request_body_rewrites_from(
        &self,
        scan: &RequestScan,
        url: &str,
        heads: &Heads<'_>,
    ) -> Vec<Arc<BodyRewrite>> {
        scan.bodies
            .iter()
            .filter_map(|&idx| self.body_rewrites.get(idx as usize))
            .filter(|rule| rule.pattern.is_match(url) && heads.allow(&rule.conditions))
            .cloned()
            .collect()
    }

    pub(crate) fn request_script_from(
        &self,
        scan: &RequestScan,
        url: &str,
        heads: &Heads<'_>,
    ) -> Option<&std::sync::Arc<Script>> {
        scan.scripts
            .iter()
            .filter_map(|&idx| self.scripts.get(idx as usize))
            .find(|script| script.matches_http(url, false) && heads.allow(&script.conditions))
    }

    pub(crate) fn response_plan_rewrites_body(&self, plan: &ResponsePlan) -> bool {
        !plan.bodies.is_empty()
            || plan.scripts.first().is_some_and(|&idx| {
                self.scripts
                    .get(idx as usize)
                    .is_some_and(|script| script.requires_body)
            })
    }

    pub(crate) fn response_rules_from(
        &self,
        plan: &ResponsePlan,
        heads: &Heads<'_>,
    ) -> (
        Vec<&HeaderRewrite>,
        Vec<Arc<BodyRewrite>>,
        Option<&std::sync::Arc<Script>>,
    ) {
        let headers = plan
            .headers
            .iter()
            .filter_map(|&idx| self.header_rewrites.get(idx as usize))
            .filter(|rule| heads.allow(&rule.conditions))
            .collect();
        let bodies = plan
            .bodies
            .iter()
            .filter_map(|&idx| self.body_rewrites.get(idx as usize))
            .filter(|rule| heads.allow(&rule.conditions))
            .cloned()
            .collect();
        let script = plan
            .scripts
            .iter()
            .filter_map(|&idx| self.scripts.get(idx as usize))
            .find(|script| heads.allow(&script.conditions));
        (headers, bodies, script)
    }

    #[cfg(test)]
    pub(crate) fn rewrite_url(
        &self,
        url: &str,
        heads: &Heads<'_>,
    ) -> Option<(&UrlRewrite, String)> {
        let scan = self.scan_request(url);
        self.rewrite_url_from(&scan, url, heads)
    }

    #[cfg(test)]
    pub(crate) fn map_local(&self, url: &str, heads: &Heads<'_>) -> Option<&MapLocal> {
        let scan = self.scan_request(url);
        self.map_local_from(&scan, url, heads)
    }

    #[cfg(test)]
    pub(crate) fn request_mock(&self, url: &str, heads: &Heads<'_>) -> Option<&MapLocal> {
        let scan = self.scan_request(url);
        self.request_mock_from(&scan, url, heads)
    }

    /// The header rewrites for an exchange, picked before any of them runs so that each
    /// condition reads the head as the phase began.
    #[cfg(test)]
    pub(crate) fn header_rewrites_for(
        &self,
        url: &str,
        response: bool,
        heads: &Heads<'_>,
    ) -> Vec<&HeaderRewrite> {
        if response {
            let plan = self.prepare_response(url);
            self.response_rules_from(&plan, heads).0
        } else {
            let scan = self.scan_request(url);
            self.request_header_rewrites_from(&scan, url, heads)
        }
    }

    #[cfg(test)]
    pub(crate) fn body_rewrites_for(
        &self,
        url: &str,
        response: bool,
        heads: &Heads<'_>,
    ) -> Vec<Arc<BodyRewrite>> {
        if response {
            let plan = self.prepare_response(url);
            self.response_rules_from(&plan, heads).1
        } else {
            let scan = self.scan_request(url);
            self.request_body_rewrites_from(&scan, url, heads)
        }
    }

    /// The first script whose URL and conditions match; one whose conditions do not
    /// leaves the turn to the next.
    #[cfg(test)]
    pub(crate) fn script_for(
        &self,
        url: &str,
        response: bool,
        heads: &Heads<'_>,
    ) -> Option<&std::sync::Arc<Script>> {
        if response {
            let plan = self.prepare_response(url);
            self.response_rules_from(&plan, heads).2
        } else {
            let scan = self.scan_request(url);
            self.request_script_from(&scan, url, heads)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::resource::{ResourceSeen, local_file, read_resource_seen};
    use super::*;

    fn rewrite(line: &str) -> (UrlAction, String) {
        let rule = parse_url_rewrite(line).unwrap_or_else(|err| panic!("{line}: {err}"));
        (rule.action, rule.replacement)
    }

    #[test]
    fn url_rewrite_reads_surge_loon_and_quantumult_x() {
        let cases = [
            (r"^https?://ad\.test/ _ reject", UrlAction::Reject, ""),
            (
                r"^https?://ad\.test/ reject-dict",
                UrlAction::RejectDict,
                "",
            ),
            (
                r"^https?://ad\.test/ url reject-img",
                UrlAction::RejectImg,
                "",
            ),
            (
                r"^https?://ad\.test/ url 302 https://b.test/",
                UrlAction::Redirect302,
                "https://b.test/",
            ),
            (
                r"^https?://ad\.test/ 302 https://b.test/",
                UrlAction::Redirect302,
                "https://b.test/",
            ),
            (
                r"^http://a\.test/(.*) http://b.test/$1 307",
                UrlAction::Redirect307,
                "http://b.test/$1",
            ),
            (
                r"^http://a\.test http://b.test",
                UrlAction::Header,
                "http://b.test",
            ),
            (
                r"^http://a\.test http://b.test header",
                UrlAction::Header,
                "http://b.test",
            ),
        ];
        for (line, action, replacement) in cases {
            assert_eq!(rewrite(line), (action, replacement.to_string()), "{line}");
        }
    }

    #[test]
    fn url_rewrite_rejects_bad_lines() {
        for line in [
            "^a",
            "^a b c d",
            "^a b nope",
            "^a _ 302",
            "(unclosed b",
            "^a \"b",
        ] {
            assert!(parse_url_rewrite(line).is_err(), "{line}");
        }
    }

    fn rewrite_with<'r>(
        rules: &'r Rules,
        url: &str,
        head: impl Fn() -> String,
    ) -> Option<(&'r UrlRewrite, String)> {
        rules.rewrite_url(url, &Heads::new(Some(&head), None))
    }

    fn local(line: &str, resources: &Path) -> Result<MapLocal, LineError> {
        parse_map_local(line, resources, false).map(|(rule, _)| rule)
    }

    fn rules_with(urls: &[&str]) -> Rules {
        let mut rules = Rules::default();
        for line in urls {
            rules.url_rewrites.push(parse_url_rewrite(line).unwrap());
        }
        rules
    }

    #[test]
    fn rewrite_url_replaces_the_match_and_stops_at_the_first_rule() {
        let rules = rules_with(&[
            r"^http://www\.a\.test http://www.b.test",
            r"^http://www\.a\.test _ reject",
            r"^https://a\.test/(\w+)/(\d+) https://b.test/$2/$1 302",
        ]);
        let (rule, replaced) =
            rewrite_with(&rules, "http://www.a.test/search?q=x", String::new).unwrap();
        assert_eq!(rule.action, UrlAction::Header);
        assert_eq!(replaced, "http://www.b.test/search?q=x");
        let (_, replaced) = rewrite_with(&rules, "https://a.test/item/42", String::new).unwrap();
        assert_eq!(replaced, "https://b.test/42/item");
        assert!(rewrite_with(&rules, "https://c.test/", String::new).is_none());
    }

    #[test]
    fn url_and_header_checks_the_head_after_the_url() {
        let rules = rules_with(&[
            r"^http:\/\/.+\/amdc\/mobileDispatch %E8%8F%9C%E9%B8%9F%E8%A3%B9%E8%A3%B9* url-and-header reject",
            r#"^http://example\.com/resource1/1/ "\r\nUser-Agent: example-agent" url-and-header reject-dict"#,
            r"^http://example\.com/resource1/1/ ^POST url-and-header 302 http://example.com/post",
        ]);
        let head = |method: &str, agent: &str| {
            let text = format!(
                "{method} /amdc/mobileDispatch HTTP/1.1\r\nHost: a.test\r\nUser-Agent: {agent}\r\n\r\n"
            );
            move || text.clone()
        };
        let cainiao = "%E8%8F%9C%E9%B8%9F%E8%A3%B9%E8%A3%B9/8.8.1 CFNetwork/1410";
        let (rule, _) = rewrite_with(
            &rules,
            "http://1.2.3.4/amdc/mobileDispatch",
            head("GET", cainiao),
        )
        .unwrap();
        assert_eq!(rule.action, UrlAction::Reject);
        assert!(
            rewrite_with(
                &rules,
                "http://1.2.3.4/amdc/mobileDispatch",
                head("GET", "Other/1")
            )
            .is_none()
        );
        let url = "http://example.com/resource1/1/x";
        let (rule, _) = rewrite_with(&rules, url, head("GET", "example-agent")).unwrap();
        assert_eq!(rule.action, UrlAction::RejectDict);
        let (rule, replaced) = rewrite_with(&rules, url, head("POST", "curl")).unwrap();
        assert_eq!(
            (rule.action, replaced.as_str()),
            (UrlAction::Redirect302, "http://example.com/postx")
        );
        assert!(rewrite_with(&rules, url, head("GET", "curl")).is_none());
        let unbuilt = || -> String { panic!("the head is built only after the URL matches") };
        assert!(rewrite_with(&rules, "https://other.test/", unbuilt).is_none());
        for line in [r"^a ^POST url-and-header", r"^a (bad url-and-header reject"] {
            assert!(parse_url_rewrite(line).is_err(), "{line}");
        }
    }

    fn headers(pairs: &[(&str, &str)]) -> HeaderMap {
        let mut map = HeaderMap::new();
        for (name, value) in pairs {
            map.append(
                HeaderName::from_bytes(name.as_bytes()).unwrap(),
                value.parse().unwrap(),
            );
        }
        map
    }

    #[test]
    fn header_rewrite_actions() {
        let lines = [
            r"http-request ^https://a\.test header-add X-Added one",
            r"^https://a\.test header-add User-Agent Mozilla/5.0 (iPhone; CPU OS 18_0)",
            r"http-request ^https://a\.test header-del Cookie",
            r"http-request ^https://a\.test header-replace Accept text/html",
            r"http-request ^https://a\.test header-replace Missing value",
            r"http-request ^https://a\.test header-replace-regex Referer http https",
            r"http-response ^https://a\.test header-del Set-Cookie",
        ];
        let mut rules = Rules::default();
        for line in lines {
            rules
                .header_rewrites
                .push(parse_header_rewrite(line).unwrap_or_else(|e| panic!("{line}: {e}")));
        }
        let mut header = headers(&[
            ("cookie", "a=b"),
            ("accept", "*/*"),
            ("referer", "http://a.test/x"),
            ("set-cookie", "c=d"),
        ]);
        let picked = rules.header_rewrites_for("https://a.test/", false, &Heads::new(None, None));
        assert_eq!(
            picked
                .into_iter()
                .filter(|rule| rule.apply(&mut header))
                .count(),
            5
        );
        let get = |name: &str| {
            header
                .get(name)
                .and_then(|v| v.to_str().ok())
                .map(str::to_string)
        };
        assert_eq!(get("x-added").as_deref(), Some("one"));
        assert_eq!(
            get("user-agent").as_deref(),
            Some("Mozilla/5.0 (iPhone; CPU OS 18_0)")
        );
        assert_eq!(get("accept").as_deref(), Some("text/html"));
        assert_eq!(get("referer").as_deref(), Some("https://a.test/x"));
        assert_eq!(get("set-cookie").as_deref(), Some("c=d"));
        assert_eq!(get("cookie"), None);
        assert_eq!(header.len(), 5);
    }

    #[test]
    fn head_conditions_read_each_head_once_and_only_past_the_url() {
        let lines = [
            r"http-response ^https://a\.test/ response-head ^HTTP/\S+\s200\s request-head ^POST\s header-add X-A 1",
            r"http-response ^https://a\.test/ request-head ^POST\s header-add X-B 1",
            r"http-response ^https://b\.test/ request-head ^GET header-add X-C 1",
            r"http-response ^https://a\.test/ header-del X-D",
        ];
        let mut rules = Rules::default();
        for line in lines {
            rules
                .header_rewrites
                .push(parse_header_rewrite(line).unwrap_or_else(|e| panic!("{line}: {e}")));
        }
        let built = std::cell::Cell::new(0);
        let picked = |request: &str, response: &str| {
            let request = || {
                built.set(built.get() + 1);
                request.to_string()
            };
            let response = || response.to_string();
            rules
                .header_rewrites_for(
                    "https://a.test/x",
                    true,
                    &Heads::new(Some(&request), Some(&response)),
                )
                .len()
        };
        assert_eq!(
            picked("POST /x HTTP/1.1\r\n\r\n", "HTTP/1.1 200 OK\r\n\r\n"),
            3
        );
        assert_eq!(
            built.get(),
            1,
            "two conditions on the request head read it once"
        );
        assert_eq!(
            picked("POST /x HTTP/1.1\r\n\r\n", "HTTP/2.0 404 Not Found\r\n\r\n"),
            2
        );
        assert_eq!(
            picked("GET /x HTTP/1.1\r\n\r\n", "HTTP/1.1 200 OK\r\n\r\n"),
            1
        );
        assert_eq!(
            rules
                .header_rewrites_for("https://a.test/x", true, &Heads::new(None, None))
                .len(),
            3,
            "a head not known yet lets its condition pass"
        );
        built.set(0);
        let request = || {
            built.set(built.get() + 1);
            String::new()
        };
        rules.header_rewrites_for("https://c.test/", true, &Heads::new(Some(&request), None));
        assert_eq!(
            built.get(),
            0,
            "no rule matched the URL, so no head is written"
        );
    }

    #[test]
    fn head_conditions_and_whole_head_rewrites_parse() {
        let rule = parse_header_rewrite(
            r#"^https://a\.test/ header-text-replace "(\r\n)User-Agent:[^\r]*(\r\n)" "$1User-Agent: app$2""#,
        )
        .unwrap();
        assert!(rule.whole_head().is_some());
        assert!(!rule.apply(&mut HeaderMap::new()));
        for line in [
            r"http-request ^a response-head x header-add X 1",
            r"http-response ^a request-head",
            r"http-response ^a request-head a request-head b header-del X",
            r"http-response ^a request-head ( header-del X",
            r"^a header-text-replace only",
            r"^a header-text-replace a b c",
        ] {
            assert!(parse_header_rewrite(line).is_err(), "{line}");
        }
        let body = parse_body_rewrite(r"http-response ^a request-head ^POST\s a b").unwrap();
        assert!(body.conditions.request.is_some());
        let jq = parse_body_rewrite(
            r#"http-response-jq ^a response-head "^HTTP/\S+ 200 " request-head ^POST '.ad = false'"#,
        )
        .unwrap();
        assert!(jq.conditions.response.is_some() && jq.conditions.request.is_some());
        let mut lease = crate::body_pool::BodyLease::for_test(4096);
        assert_eq!(
            jq.apply(
                r#"{"ad":true}"#,
                usize::MAX,
                crate::body::Charge {
                    held: 0,
                    lease: &mut lease
                }
            ),
            RuleRewrite::Rewritten(r#"{"ad":false}"#.to_string())
        );
        for line in [
            r"http-request ^a response-head x a b",
            r"http-response ^a request-head x",
            r"http-request-jq ^a response-head x '.a'",
        ] {
            assert!(parse_body_rewrite(line).is_err(), "{line}");
        }
    }

    #[test]
    fn local_answers_read_a_request_head_condition() {
        let nowhere = Path::new("/nonexistent-resources");
        let mut rules = Rules::default();
        rules.map_locals.push(
            local(
                r#"^https://a\.test/ request-head ^POST\s data-type=text data="{}""#,
                nowhere,
            )
            .unwrap(),
        );
        let post = || "POST / HTTP/1.1\r\n\r\n".to_string();
        let get = || "GET / HTTP/1.1\r\n\r\n".to_string();
        assert!(
            rules
                .map_local("https://a.test/", &Heads::new(Some(&post), None))
                .is_some()
        );
        assert!(
            rules
                .map_local("https://a.test/", &Heads::new(Some(&get), None))
                .is_none()
        );
        for line in [
            r"^a response-head x data-type=text data=x",
            r"^a request-head x",
        ] {
            assert!(local(line, nowhere).is_err(), "{line}");
        }
        assert!(
            parse_map_local(r"^a data-type=text data=x status-code=500", nowhere, true).is_err()
        );
        assert!(parse_map_local(r"^a data-type=text data=x", nowhere, true).is_ok());
    }

    #[test]
    fn header_rewrite_keeps_framing_headers() {
        for line in [
            r"^https://a\.test header-del Content-Length",
            r"http-response ^https://a\.test header-replace transfer-encoding chunked",
        ] {
            assert!(parse_header_rewrite(line).is_err(), "{line}");
        }
    }

    #[test]
    fn body_rewrite_chains_pairs() {
        let rule = parse_body_rewrite(
            r#"http-response ^https://a\.test "\"ad\":true" "\"ad\":false" ^line$ replaced"#,
        )
        .unwrap();
        let mut lease = crate::body_pool::BodyLease::for_test(4096);
        let got = rule.apply(
            "{\"ad\":true}\nline\nkeep line",
            usize::MAX,
            crate::body::Charge {
                held: 0,
                lease: &mut lease,
            },
        );
        assert_eq!(
            got,
            RuleRewrite::Rewritten("{\"ad\":false}\nreplaced\nkeep line".to_string())
        );
        for line in [
            "http-response ^a only",
            "http-response-jq ^a '.a ='",
            "http-response-jq ^a",
            "sideways ^a b c",
        ] {
            assert!(parse_body_rewrite(line).is_err(), "{line}");
        }
    }

    #[test]
    fn map_local_parameters() {
        let nowhere = Path::new("/nonexistent-resources");
        let rule = local(
            r#"^https://a\.test/json data-type=text data="{\"ok\":1}" status-code=500 header="Content-Type:application/json|X-A:b""#,
            nowhere,
        )
        .unwrap();
        assert_eq!(rule.body.bytes(), br#"{"ok":1}"#);
        assert_eq!(rule.status.as_u16(), 500);
        assert_eq!(rule.header.get("content-type").unwrap(), "application/json");
        assert_eq!(rule.header.get("x-a").unwrap(), "b");
        let gif = local(r"^https://a\.test/gif data-type=tiny-gif", nowhere).unwrap();
        assert_eq!(gif.header.get("content-type").unwrap(), "image/gif");
        assert!(!gif.body.bytes().is_empty());
        let encoded = local(
            r#"^https://a\.test/b data-type=base64 data="dGVzdA==" header=WC1COiBj"#,
            nowhere,
        )
        .unwrap();
        assert_eq!(encoded.body.bytes(), b"test");
        assert_eq!(encoded.header.get("x-b").unwrap(), "c");
        for line in [
            r#"^https://a\.test/x data="missing.json""#,
            r"^https://a\.test/x data-type=text status-code=99",
            r"^https://a\.test/x data-type=base64 data=%%%",
            r"^https://a\.test/x novalue",
        ] {
            assert!(local(line, nowhere).is_err(), "{line}");
        }
    }

    #[test]
    fn map_local_keeps_a_file_of_one_piece_in_memory_and_leaves_a_larger_one_on_disk() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("small"), vec![b's'; LOCAL_PIECE]).unwrap();
        std::fs::write(dir.path().join("large"), vec![b'l'; LOCAL_PIECE + 1]).unwrap();

        let small = local(r#"^https://a\.test/x data="small""#, dir.path()).unwrap();
        assert_eq!(small.body.bytes().len(), LOCAL_PIECE);
        let large = local(r#"^https://a\.test/x data="large""#, dir.path()).unwrap();
        assert!(
            matches!(&large.body, LocalBody::File { path, range: None, .. } if *path == dir.path().join("large")),
            "{:?}",
            large.body
        );
    }

    #[test]
    fn a_file_is_hashed_piece_by_piece_and_a_large_map_local_file_not_at_all() {
        let dir = tempfile::tempdir().unwrap();
        let res = ResourceDir::from_dir(dir.path());
        let content: Vec<u8> = (0..LOCAL_PIECE * 3 + 7)
            .map(|at| (at % 251) as u8)
            .collect();
        std::fs::write(dir.path().join("large"), &content).unwrap();
        std::fs::write(dir.path().join("small"), b"small").unwrap();
        let whole: [u8; 32] = Sha256::digest(&content).into();
        assert_eq!(
            read_resource_seen(&res, "file", "large").map(|(_, seen)| seen),
            Ok(ResourceSeen::Content(whole))
        );
        assert_eq!(
            local_file(&res, "large").map(|(_, seen)| seen),
            Ok(ResourceSeen::ReadAtAnswer)
        );
        assert_eq!(
            local_file(&res, "small").map(|(_, seen)| seen),
            Ok(ResourceSeen::Content(Sha256::digest(b"small").into()))
        );
        assert!(local_file(&res, "gone").is_err());
    }

    #[test]
    fn map_local_serves_files_from_the_resources_directory_only() {
        let home = tempfile::tempdir().unwrap();
        let resources = home.path().join("resources");
        std::fs::create_dir_all(resources.join("sub")).unwrap();
        std::fs::write(resources.join("a.json"), br#"{"ok":1}"#).unwrap();
        std::fs::write(resources.join("sub/b"), b"raw").unwrap();
        std::fs::write(home.path().join("secret.txt"), b"secret").unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(home.path().join("secret.txt"), resources.join("link.txt"))
            .unwrap();

        let rule = local(r#"^https://a\.test/x data="a.json""#, &resources).unwrap();
        assert_eq!(rule.body.bytes(), br#"{"ok":1}"#);
        assert_eq!(rule.header.get("content-type").unwrap(), "application/json");
        let rule = local(
            r#"^https://a\.test/x data-type=file data="sub/b" header="Content-Type:text/x""#,
            &resources,
        )
        .unwrap();
        assert_eq!(rule.body.bytes(), b"raw");
        assert_eq!(rule.header.get("content-type").unwrap(), "text/x");

        let via_parent = local(
            r#"^https://a\.test/x data-type=file data="sub/../a.json""#,
            &resources,
        )
        .unwrap();
        assert_eq!(via_parent.body.bytes(), br#"{"ok":1}"#);

        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(resources.join("sub"), resources.join("dirlink")).unwrap();
            assert!(
                local(
                    r#"^https://a\.test/x data-type=file data="dirlink/b""#,
                    &resources,
                )
                .is_err()
            );
        }

        let secret = home.path().join("secret.txt").display().to_string();
        for data in [
            "../secret.txt",
            "sub/../../secret.txt",
            &secret,
            r"sub\b",
            "link.txt",
            "sub",
            "",
        ] {
            let line = format!(r#"^https://a\.test/x data-type=file data="{data}""#);
            let err = local(&line, &resources).expect_err(data);
            assert!(
                !err.message.contains(&resources.display().to_string()),
                "{data}: {err}"
            );
            assert_eq!(
                err.kind,
                concord_config::mitm::IssueKind::Resource,
                "{data}"
            );
        }
    }

    #[test]
    fn header_replace_regex_keeps_values_on_zero_match_and_still_reports_presence() {
        let rule = parse_header_rewrite(
            r"http-response ^https://a\.test/ header-replace-regex X-Tag foo bar",
        )
        .unwrap();
        let mut headers = HeaderMap::new();
        assert!(!rule.apply(&mut headers));
        headers.append("X-Tag", HeaderValue::from_static("alpha"));
        headers.append("X-Tag", HeaderValue::from_static("beta"));
        assert!(rule.apply(&mut headers));
        let vals: Vec<&str> = headers
            .get_all("x-tag")
            .iter()
            .map(|v| v.to_str().unwrap())
            .collect();
        assert_eq!(vals, vec!["alpha", "beta"]);
        headers.append("X-Tag", HeaderValue::from_static("foo-baz"));
        assert!(rule.apply(&mut headers));
        let vals: Vec<&str> = headers
            .get_all("x-tag")
            .iter()
            .map(|v| v.to_str().unwrap())
            .collect();
        assert_eq!(vals, vec!["alpha", "beta", "bar-baz"]);
    }

    #[cfg(unix)]
    #[test]
    fn elevated_mitm_resources_refuse_hard_links_and_symlink_parents() {
        use std::os::unix::fs::{MetadataExt, symlink};

        use concord_platform::HomeDir;

        let home_dir = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let res_path = home_dir.path().join("mitm/resources");
        std::fs::create_dir_all(&res_path).unwrap();

        std::fs::write(res_path.join("ok.txt"), b"ok").unwrap();
        std::fs::write(res_path.join("ok.b64"), b"aGVsbG8=").unwrap();
        std::fs::write(res_path.join("ok.jq"), b".a = 1").unwrap();
        std::fs::write(home_dir.path().join("secret.txt"), b"c2VjcmV0").unwrap();
        std::fs::write(home_dir.path().join("secret.jq"), b".secret").unwrap();
        std::fs::hard_link(
            home_dir.path().join("secret.txt"),
            res_path.join("hard.txt"),
        )
        .unwrap();
        std::fs::hard_link(home_dir.path().join("secret.jq"), res_path.join("hard.jq")).unwrap();
        std::fs::write(outside.path().join("ext.txt"), b"escaped").unwrap();
        symlink(outside.path(), res_path.join("linkdir")).unwrap();

        let meta = std::fs::metadata(home_dir.path()).unwrap();
        let home = Arc::new(HomeDir::with_owner(home_dir.path(), meta.uid(), meta.gid()));
        let res = ResourceDir::new(home, res_path);

        let raw_ok = concord_config::mitm::parse_map_local(
            r#"^https://a\.test/x data-type=file data="ok.txt""#,
            false,
        )
        .unwrap();
        let prep_ok = PreparedResources::read_local(&res, &raw_ok.data);
        assert!(compile_map_local(&raw_ok, &prep_ok, &mut Vec::new()).is_ok());

        let raw_hard = concord_config::mitm::parse_map_local(
            r#"^https://a\.test/x data-type=file data="hard.txt""#,
            false,
        )
        .unwrap();
        let prep_hard = PreparedResources::read_local(&res, &raw_hard.data);
        assert!(
            compile_map_local(&raw_hard, &prep_hard, &mut Vec::new()).is_err(),
            "hard-linked map-local file must be rejected when elevated"
        );

        let mut b64_hard = raw_hard.clone();
        b64_hard.body = MapLocalBody::File { base64: true };
        let prep_b64 = PreparedResources::read_whole(&res, "data", &b64_hard.data);
        assert!(
            compile_map_local(&b64_hard, &prep_b64, &mut Vec::new()).is_err(),
            "hard-linked base64 map-local file must be rejected when elevated"
        );

        let raw_link_parent = concord_config::mitm::parse_map_local(
            r#"^https://a\.test/x data-type=file data="linkdir/ext.txt""#,
            false,
        )
        .unwrap();
        let prep_link = PreparedResources::read_local(&res, &raw_link_parent.data);
        assert!(compile_map_local(&raw_link_parent, &prep_link, &mut Vec::new()).is_err());

        let mut jq_def =
            concord_config::mitm::parse_body_rewrite(r"http-response-jq ^https://a\.test/ '.'")
                .unwrap();
        jq_def.action = BodyActionDef::JqFile("ok.jq".into());
        let prep_jq_ok = PreparedResources::read_whole(&res, "jq file", "ok.jq");
        assert!(compile_body_rewrite(&jq_def, &prep_jq_ok, &mut Vec::new()).is_ok());
        jq_def.action = BodyActionDef::JqFile("hard.jq".into());
        let prep_jq_hard = PreparedResources::read_whole(&res, "jq file", "hard.jq");
        assert!(
            compile_body_rewrite(&jq_def, &prep_jq_hard, &mut Vec::new()).is_err(),
            "hard-linked jq file must be rejected when elevated"
        );

        assert!(read_resource(&res, "script-path", "hard.txt").is_err());
        assert!(read_resource(&res, "script-path", "linkdir/ext.txt").is_err());
    }
}
