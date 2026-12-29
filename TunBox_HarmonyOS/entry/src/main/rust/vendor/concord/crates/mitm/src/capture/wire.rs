use concord_common::exchange_query::{ContentKind, StatusClass};
use time::OffsetDateTime;

use super::App;
use crate::script::HeaderList;

#[derive(Clone, Debug)]
pub struct ExchangeSummary {
    pub id: i64,
    pub start: OffsetDateTime,
    pub pending: bool,
    pub duration: i64,
    pub method: String,
    pub url: String,
    pub status: i32,
    pub request_size: i64,
    pub response_size: i64,
    pub error: String,
    pub host: String,
    pub path: String,
    /// The response's, without parameters, in lower case.
    pub content_type: String,
    pub status_class: StatusClass,
    pub kind: ContentKind,
    /// A rewrite, a local map or a script acted on it.
    pub rewritten: bool,
    /// The kinds of its `actions`, each once, in the order they first acted.
    pub action_kinds: Vec<&'static str>,
    /// What stood in for the server; none when the request went to it.
    pub answer: Option<AnsweredBy>,
    /// The connection it went out on, as `connection.watch` numbers it.
    pub connection_id: Option<u64>,
    pub app: Option<App>,
}

/// One request as the rules left it: the headers sent upstream and those
/// answered to the client. The sizes and the protocol are the client's.
#[derive(Clone, Debug)]
pub struct Exchange {
    pub summary: ExchangeSummary,
    pub connection: String,
    pub original_url: String,
    pub proto: String,
    /// The response's reason phrase as the client got it: the standard one for its status,
    /// the only one Concord sends; none for a status without one.
    pub reason: &'static str,
    pub ttfb: i64,
    pub request_header: HeaderList,
    pub response_header: Option<HeaderList>,
    pub actions: Vec<Action>,
    pub route: Option<RouteNote>,
}

/// The rule that decided the request and the chain it left through, exit first, as a
/// connection lists them.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RouteNote {
    pub rule: String,
    pub rule_payload: String,
    pub chains: Vec<String>,
}

/// What answered a request in place of its server; a request script that aborts it counts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AnsweredBy {
    Reject,
    Redirect,
    MapLocal,
    Script,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Action {
    pub kind: &'static str,
    pub phase: String,
    pub detail: String,
    /// The module whose line acted; none for the profile's own.
    pub module: String,
}

#[derive(Clone, Debug)]
pub struct ExchangeList {
    pub capturing: bool,
    pub since: Option<OffsetDateTime>,
    pub exchanges: Vec<ExchangeSummary>,
}

/// A body as kept, decoded unless `encoding` names a coding left on it.
#[derive(Clone, Debug)]
pub struct Body {
    pub data: Vec<u8>,
    pub truncated: bool,
    pub encoding: String,
}
