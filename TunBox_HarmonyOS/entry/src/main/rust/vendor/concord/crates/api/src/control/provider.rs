use concord_engine::{DelayTarget, NodeStateView, NodeView, ops};
use concord_proto::ApiError;
use concord_proto::types::*;

use super::{Control, core_error, data_error};
use crate::convert;

impl Control {
    pub(super) async fn provider_list(&self, _params: Empty) -> Result<ProviderList, ApiError> {
        Ok(ProviderList {
            providers: self
                .engine
                .providers()
                .list()
                .into_iter()
                .map(convert::provider_info)
                .collect(),
        })
    }

    pub(super) async fn provider_get(
        &self,
        params: ProviderNameParams,
    ) -> Result<ProviderInfo, ApiError> {
        self.engine
            .providers()
            .get(&params.name)
            .map(convert::provider_info)
            .ok_or_else(|| ApiError::not_found("provider", params.name))
    }

    pub(super) async fn provider_update(
        &self,
        params: ProviderNameParams,
    ) -> Result<Empty, ApiError> {
        self.engine
            .providers()
            .update(&params.name)
            .await
            .map_err(core_error)?;
        Ok(Empty {})
    }

    pub(super) async fn provider_side_load(
        &self,
        params: ProviderSideLoadParams,
    ) -> Result<Empty, ApiError> {
        self.engine
            .providers()
            .side_load(&params.name, params.data)
            .await
            .map_err(core_error)?;
        Ok(Empty {})
    }

    pub(super) async fn provider_health_check(
        &self,
        params: ProviderNameParams,
    ) -> Result<Empty, ApiError> {
        self.engine
            .providers()
            .health_check(&params.name)
            .await
            .map_err(core_error)?;
        Ok(Empty {})
    }

    /// The listed proxy provider of the name. Unlike `provider_update`, it never takes a name
    /// a rule provider shares as the rule provider's.
    pub fn listed_proxy_provider(&self, name: &str) -> Option<ListedProxyProvider<'_>> {
        let listed = self.engine.providers().listed_proxy(name)?;
        Some(ListedProxyProvider { listed })
    }

    pub async fn rule_provider_update(&self, name: &str) -> Result<(), ApiError> {
        let updated = self.engine.providers().update_listed_rule(name).await;
        updated.map_err(core_error)
    }

    pub fn rule_views(&self) -> Vec<concord_engine::RuleView> {
        self.engine.rules()
    }

    pub fn rule_disable(&self, updates: &[(usize, bool)]) {
        self.engine.disable_rules(updates);
    }

    pub(super) async fn rule_list(&self, _params: Empty) -> Result<RuleList, ApiError> {
        Ok(RuleList {
            rules: self
                .engine
                .rules()
                .into_iter()
                .map(|rule| RuleEntry {
                    kind: rule.kind,
                    payload: rule.payload,
                    target: rule.target,
                })
                .collect(),
        })
    }

    pub(super) async fn rule_set_dump(
        &self,
        params: RuleSetDumpParams,
    ) -> Result<TextResult, ApiError> {
        let text = ops::dump_rule_set(self.read_scope(), params.profile.path)
            .await
            .map_err(data_error)?;
        self.text_result(params.output, text)
    }

    pub(super) async fn rule_set_compile(
        &self,
        params: RuleSetCompileParams,
    ) -> Result<RuleSetInfo, ApiError> {
        self.require_initialized()?;
        let info = self
            .engine
            .compile_rule_set(&params.name, &params.url.unwrap_or_default())
            .await
            .map_err(core_error)?;
        Ok(RuleSetInfo {
            behavior: info.behavior.to_string(),
            format: info.format.to_string(),
        })
    }

    pub(super) async fn rule_set_inspect(
        &self,
        params: RuleSetCompileParams,
    ) -> Result<RuleSetInfo, ApiError> {
        self.require_initialized()?;
        let info = self
            .engine
            .inspect_rule_set(&params.name, &params.url.unwrap_or_default())
            .await
            .map_err(core_error)?;
        Ok(RuleSetInfo {
            behavior: info.behavior.to_string(),
            format: info.format.to_string(),
        })
    }

    /// Starts an update of `kind`, or joins the one already running, and resolves with how it
    /// ended.
    pub fn geo_update_outcome(
        &self,
        kind: &str,
    ) -> Result<impl Future<Output = Result<(), ApiError>> + Send + 'static, ApiError> {
        let outcome = self.engine.geo_update_outcome(kind).map_err(core_error)?;
        Ok(async move { outcome.await.map_err(core_error) })
    }

    pub(super) async fn geo_update(&self, params: GeoUpdateParams) -> Result<Empty, ApiError> {
        self.engine.geo_update(&params.kind).map_err(core_error)?;
        Ok(Empty {})
    }
}

/// A proxy provider as a controller request found it; everything asked of it reaches that
/// provider, whatever a reload has since put under its name.
pub struct ListedProxyProvider<'a> {
    listed: concord_engine::ListedProxyProvider<'a>,
}

impl ListedProxyProvider<'_> {
    pub fn info(&self) -> ProviderInfo {
        convert::provider_info(self.listed.view())
    }

    pub fn members(&self) -> Vec<(NodeInfo, ProxyState)> {
        let members = self.listed.members();
        members.into_iter().map(member).collect()
    }

    pub fn member(&self, name: &str) -> Option<(NodeInfo, ProxyState)> {
        self.listed.member(name).map(member)
    }

    pub fn target(&self, name: &str) -> Option<DelayTarget> {
        self.listed.target(name)
    }

    pub async fn update(&self) -> Result<(), ApiError> {
        self.listed.update().await.map_err(core_error)
    }

    pub async fn health_check(&self) {
        self.listed.health_check().await;
    }
}

fn member((node, state): (NodeView, NodeStateView)) -> (NodeInfo, ProxyState) {
    (convert::node_info(&node), convert::proxy_state(state))
}
