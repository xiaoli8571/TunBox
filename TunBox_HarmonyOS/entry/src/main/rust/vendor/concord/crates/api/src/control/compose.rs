use concord_common::Origin;
use concord_engine::ProfileSource;
use concord_engine::compose::{Recipe, RecipeUpdate};
use concord_proto::ApiError;
use concord_proto::types::*;
use serde_json::Value;

use super::config::Apply;
use super::{Control, core_error};
use crate::convert;

fn invalid(error: impl std::fmt::Display) -> ApiError {
    ApiError::invalid_field("compose", error.to_string())
}

pub(super) fn recipe_of(value: Value) -> Result<Recipe, ApiError> {
    Recipe::from_value(value).map_err(invalid)
}

impl Control {
    pub(super) async fn config_compose(
        &self,
        params: ConfigComposeParams,
    ) -> Result<ConfigApplyResult, ApiError> {
        let ticket = self.life_ticket()?;
        let update: RecipeUpdate = serde_json::from_value(params.compose).map_err(invalid)?;
        let source = ProfileSource::Compose(update);
        let apply = Apply::default();
        self.config_apply_with(
            ticket,
            Origin::Host,
            source,
            params.setup,
            core_error,
            apply,
        )
        .await
    }

    pub(super) async fn profile_preview(
        &self,
        params: ProfilePreviewParams,
    ) -> Result<ProfilePreview, ApiError> {
        let recipe = recipe_of(params.compose)?;
        let preview = self
            .engine
            .preview(recipe, params.sections, params.document)
            .await
            .map_err(core_error)?;
        Ok(convert::profile_preview(preview))
    }
}
