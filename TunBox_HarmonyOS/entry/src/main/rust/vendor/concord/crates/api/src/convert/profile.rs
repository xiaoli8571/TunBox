use concord_engine::Rejection;
use concord_engine::compose::{ComposeError, ComposeReport as EngineReport, Preview, Projection};
use concord_engine::ops::{ProfileBase, ProfileOutbound};
use concord_proto::types::{
    ComposeReport, Issue, OutboundRef, ProfileInspect, ProfilePreview, SectionPreview,
};
use concord_proto::{ApiError, ErrorData};

fn count(value: usize) -> u64 {
    u64::try_from(value).unwrap_or(u64::MAX)
}

pub fn profile_inspect(base: ProfileBase) -> ProfileInspect {
    let ProfileBase {
        config,
        digest,
        match_rules,
        proxies,
        proxy_groups,
        rules,
    } = base;
    ProfileInspect {
        config,
        digest,
        match_rules,
        proxies: count(proxies),
        proxy_groups: count(proxy_groups),
        rules: count(rules),
    }
}

fn outbound_ref(outbound: ProfileOutbound) -> OutboundRef {
    let ProfileOutbound { name, kind } = outbound;
    OutboundRef { name, kind }
}

pub fn compose_report(report: EngineReport) -> ComposeReport {
    ComposeReport {
        inbounds: count(report.inbounds),
        removed: report.removed,
        host_effects: report.host_effects,
        unresolved: report.unresolved,
    }
}

/// A profile that did not apply. One a recipe made names the step that failed as `reason`, and
/// the place in the recipe or the document as the issue's path and line.
pub fn rejected_at(message: String, fell_back: bool, at: Rejection) -> ApiError {
    let Some(stage) = at.stage else {
        return ApiError::rejected(message, fell_back);
    };
    let issue = Issue {
        path: at.path,
        line: at.line,
        column: None,
        message: message.clone(),
    };
    ApiError::new(
        ErrorData::Rejected {
            issues: vec![issue],
            fell_back: fell_back.then_some(true),
            reason: Some(stage.code().to_string()),
        },
        message,
    )
}

pub fn compose_rejected(error: &ComposeError, fell_back: bool) -> ApiError {
    let at = Rejection {
        stage: Some(error.stage),
        path: error.error.path.clone(),
        line: error.error.line,
    };
    rejected_at(error.to_string(), fell_back, at)
}

pub fn profile_preview(preview: Preview) -> ProfilePreview {
    let Preview {
        projection,
        report,
        document,
        digest,
    } = preview;
    let Projection {
        proxies,
        proxy_groups,
        rules,
        match_rules,
        sections,
    } = projection;
    let section = |(name, read): (String, concord_engine::compose::Section)| {
        let preview = match read {
            Ok(value) => SectionPreview {
                value: Some(value),
                error: None,
            },
            Err(err) => SectionPreview {
                value: None,
                error: Some(Issue {
                    path: err.path.clone(),
                    line: None,
                    column: None,
                    message: err.to_string(),
                }),
            },
        };
        (name, preview)
    };
    ProfilePreview {
        proxies: proxies.into_iter().map(outbound_ref).collect(),
        proxy_groups: proxy_groups.into_iter().map(outbound_ref).collect(),
        rules: count(rules),
        match_rules,
        sections: sections.into_iter().map(section).collect(),
        report: compose_report(report),
        document,
        digest,
    }
}
