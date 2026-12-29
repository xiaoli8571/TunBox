use concord_common::Origin;
use concord_engine::{
    DelayTarget, NodeStateView, NodeView, SelectError, SelectFailure, Selected, StatusRanges,
};
use concord_proto::ApiError;
use concord_proto::types::*;

use super::{Control, core_error, data_error};
use crate::convert;
use crate::stream::{EventStream, Subscription};
use crate::watch as streams;

fn member((node, state): (NodeView, NodeStateView)) -> (NodeInfo, ProxyState) {
    (convert::node_info(&node), convert::proxy_state(state))
}

fn expected_statuses(text: Option<&str>) -> Result<StatusRanges, ApiError> {
    StatusRanges::parse(text.unwrap_or_default())
        .ok_or_else(|| ApiError::invalid_field("expected", "invalid status ranges"))
}

impl Control {
    pub async fn proxy_select_as(
        &self,
        origin: Origin,
        params: ProxySelectParams,
    ) -> Result<ProxySelectResult, ApiError> {
        match self
            .engine
            .select_as(origin, &params.group, &params.proxy)
            .await
        {
            Ok(Selected { changed, seq }) => Ok(ProxySelectResult { changed, seq }),
            Err(SelectFailure::Refused(SelectError::NoGroup)) => {
                Err(ApiError::not_found("group", params.group))
            }
            Err(SelectFailure::Refused(SelectError::NoProxy)) => {
                Err(ApiError::not_found("proxy", params.proxy))
            }
            Err(SelectFailure::Refused(SelectError::NotSelectable)) => Err(ApiError::conflict(
                "not_selectable",
                format!("group {} is not selectable", params.group),
            )),
            Err(SelectFailure::Unsaved(failure)) => Err(core_error(failure)),
        }
    }

    pub(super) async fn proxy_groups(&self, _params: Empty) -> Result<ProxyGroups, ApiError> {
        Ok(streams::proxy_groups(&self.engine))
    }

    pub(super) async fn proxy_watch(
        &self,
        _params: ProxyWatchParams,
    ) -> Result<Subscription<ProxyGroups, ProxyDelta>, ApiError> {
        Ok(streams::proxies(self.engine.clone(), &self.bus))
    }

    pub(super) async fn proxy_select(
        &self,
        params: ProxySelectParams,
    ) -> Result<ProxySelectResult, ApiError> {
        self.proxy_select_as(Origin::Host, params).await
    }

    pub(super) async fn proxy_states(
        &self,
        params: ProxyStatesParams,
    ) -> Result<ProxyStates, ApiError> {
        Ok(ProxyStates {
            proxies: self
                .engine
                .node_states(params.names.as_deref())
                .into_iter()
                .map(convert::proxy_state)
                .collect(),
        })
    }

    pub(super) async fn proxy_definition(
        &self,
        params: ProxyDefinitionParams,
    ) -> Result<ProxyDefinition, ApiError> {
        self.require_initialized()?;
        match self
            .engine
            .proxy_definition(params.name.clone())
            .await
            .map_err(data_error)?
        {
            Some(proxy) => Ok(ProxyDefinition { proxy }),
            None => Err(ApiError::not_found("proxy", params.name)),
        }
    }

    pub(super) async fn delay_test(
        &self,
        params: DelayTestParams,
    ) -> Result<DelayResult, ApiError> {
        let expected = expected_statuses(params.expected.as_deref())?;
        let timeout = params.timeout.unwrap_or_default();
        Ok(self
            .delay_test_of(
                DelayTarget::Named,
                &params.proxy,
                params.url,
                expected,
                timeout,
            )
            .await)
    }

    pub fn provider_members(&self, provider: &str) -> Vec<(NodeInfo, ProxyState)> {
        let members = self.engine.provider_members(provider);
        members.into_iter().map(member).collect()
    }

    /// The profile's own nodes and groups with their states, including those whose name a
    /// provider's node takes in `proxy_groups`.
    pub fn profile_proxies(&self) -> (ProxyGroups, Vec<ProxyState>) {
        let (proxies, states) = streams::profile_proxies(self.engine.profile_members());
        (
            proxies,
            states.into_iter().map(convert::proxy_state).collect(),
        )
    }

    pub fn profile_target(&self, name: &str) -> Option<DelayTarget> {
        self.engine.profile_target(name)
    }

    pub fn group_targets(&self, group: &str) -> Vec<(String, DelayTarget)> {
        self.engine.group_targets(group)
    }

    /// `delay.test` of `target`, whose deadline is `timeout` milliseconds.
    pub async fn delay_test_of(
        &self,
        target: DelayTarget,
        name: &str,
        url: Option<String>,
        expected: StatusRanges,
        timeout: u64,
    ) -> DelayResult {
        let concord_common::DelayResult { name, url, value } = self
            .engine
            .prepare_delay(url.as_deref().unwrap_or_default(), expected, timeout)
            .run(&target, name)
            .await;
        DelayResult { name, url, value }
    }

    pub(super) async fn delay_run(
        &self,
        params: DelayRunParams,
    ) -> Result<Subscription<Empty, DelayRunEvent>, ApiError> {
        let expected = expected_statuses(params.expected.as_deref())?;
        let proxies = params.proxies.into_iter();
        let targets = proxies.map(|name| (name, DelayTarget::Named)).collect();
        let timeout = params.timeout.unwrap_or_default();
        let events = self.delay_run_of(targets, params.url, expected, timeout, params.concurrency);
        Ok(Subscription::new(None, events))
    }

    /// `delay.run` of `targets`.
    pub fn delay_run_of(
        &self,
        targets: Vec<(String, DelayTarget)>,
        url: Option<String>,
        expected: StatusRanges,
        timeout: u64,
        concurrency: Option<u32>,
    ) -> EventStream<DelayRunEvent> {
        streams::delay_run(
            self.engine.clone(),
            targets,
            url.unwrap_or_default(),
            expected,
            timeout,
            concurrency,
        )
    }

    pub(super) async fn probe_outbound_ip(
        &self,
        params: OutboundIpParams,
    ) -> Result<OutboundIp, ApiError> {
        let timeout = params
            .timeout
            .map_or(0, |ms| i64::try_from(ms).unwrap_or(i64::MAX));
        let result = self
            .engine
            .probe_outbound_ip(params.proxy, params.urls, timeout, params.reuse)
            .await;
        Ok(convert::outbound_ip(result))
    }

    pub(super) async fn probe_services(
        &self,
        params: ServicesParams,
    ) -> Result<ServiceList, ApiError> {
        let timeout = params
            .timeout
            .map_or(0, |ms| i64::try_from(ms).unwrap_or(i64::MAX));
        let items = self
            .engine
            .probe_services(params.proxy, params.names, timeout)
            .await;
        Ok(ServiceList {
            items: items.into_iter().map(convert::service_item).collect(),
        })
    }
}
