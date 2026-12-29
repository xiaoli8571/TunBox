use concord_config::mitm::{DataType, IssueKind, UrlAction};
pub use concord_proto::types::{
    MitmBodyReplacement as BodyReplacementView, MitmBodyRewrite as BodyRewriteView,
    MitmHeader as HeaderView, MitmHeaderAction as HeaderAction,
    MitmHeaderRewrite as HeaderRewriteView, MitmHostEntry as HostEntryView, MitmHosts as HostsView,
    MitmLineView as LineView, MitmMapLocal as MapLocalView, MitmPhase as Phase,
    MitmScript as ScriptView, MitmScriptKind as ScriptViewKind, MitmSourceEntry as SourceEntryView,
    MitmSources as SourcesView, MitmUrlRewrite as UrlRewriteView,
};
use concord_proto::types::{MitmDataType, MitmIssueKind, MitmUrlAction};

pub(crate) fn phase(response: bool) -> Phase {
    if response {
        Phase::Response
    } else {
        Phase::Request
    }
}

pub(crate) fn header_keyword(action: HeaderAction) -> &'static str {
    match action {
        HeaderAction::HeaderAdd => "header-add",
        HeaderAction::HeaderDel => "header-del",
        HeaderAction::HeaderReplace => "header-replace",
        HeaderAction::HeaderReplaceRegex => "header-replace-regex",
        HeaderAction::HeaderTextReplace => "header-text-replace",
    }
}

pub(crate) fn url_action(action: UrlAction) -> MitmUrlAction {
    match action {
        UrlAction::Header => MitmUrlAction::Header,
        UrlAction::Redirect302 => MitmUrlAction::Redirect302,
        UrlAction::Redirect307 => MitmUrlAction::Redirect307,
        UrlAction::Reject => MitmUrlAction::Reject,
        UrlAction::Reject200 => MitmUrlAction::Reject200,
        UrlAction::RejectImg => MitmUrlAction::RejectImg,
        UrlAction::RejectDict => MitmUrlAction::RejectDict,
        UrlAction::RejectArray => MitmUrlAction::RejectArray,
    }
}

pub(crate) fn data_type(data_type: DataType) -> MitmDataType {
    match data_type {
        DataType::Text => MitmDataType::Text,
        DataType::TinyGif => MitmDataType::TinyGif,
        DataType::Base64 => MitmDataType::Base64,
        DataType::File => MitmDataType::File,
    }
}

pub(crate) fn issue_kind(kind: IssueKind) -> MitmIssueKind {
    match kind {
        IssueKind::Syntax => MitmIssueKind::Syntax,
        IssueKind::Missing => MitmIssueKind::Missing,
        IssueKind::Unknown => MitmIssueKind::Unknown,
        IssueKind::Unsupported => MitmIssueKind::Unsupported,
        IssueKind::Invalid => MitmIssueKind::Invalid,
        IssueKind::Pattern => MitmIssueKind::Pattern,
        IssueKind::Jq => MitmIssueKind::Jq,
        IssueKind::Resource => MitmIssueKind::Resource,
        IssueKind::Script => MitmIssueKind::Script,
    }
}
