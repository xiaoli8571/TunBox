use std::path::PathBuf;
use std::sync::Arc;

use concord_platform::HomeDir;
use concord_rules::geo::GeoFile;

use super::providers::request_failure;
use super::{Engine, NOT_INITIALIZED};
use crate::error::Failure;
use crate::ops::{self, RuleSetSource};
use crate::resources;
use crate::views::RuleSetInfo;

impl Engine {
    pub async fn compile_rule_set(&self, name: &str, url: &str) -> Result<RuleSetInfo, Failure> {
        let (home, source, from) = self.rule_set_source(name, url).await?;
        let (spilled, compiled) = ops::read_rule_set(from, concord_rules::compile_rule_set).await?;
        if let Some(spilled) = spilled {
            spilled.store(&home, &source)?;
        }
        if let Some(mrs) = &compiled.mrs {
            let mut target = source.clone().into_os_string();
            target.push(".mrs");
            home.write_atomic(std::path::PathBuf::from(target), mrs)?;
        }
        Ok(RuleSetInfo {
            behavior: compiled.info.behavior.name(),
            format: compiled.info.format.name(),
        })
    }

    /// As `compile_rule_set` without writing an `.mrs`: what a provider that declares neither
    /// behavior nor format would read the source as.
    pub async fn inspect_rule_set(&self, name: &str, url: &str) -> Result<RuleSetInfo, Failure> {
        let (home, source, from) = self.rule_set_source(name, url).await?;
        let (spilled, info) = ops::read_rule_set(from, concord_rules::inspect_rule_set).await?;
        if let Some(spilled) = spilled {
            spilled.store(&home, &source)?;
        }
        Ok(RuleSetInfo {
            behavior: info.behavior.name(),
            format: info.format.name(),
        })
    }

    /// Where the rule set `name` is kept, and its new content: downloaded from `url`, or the
    /// file already there when `url` is empty.
    async fn rule_set_source(
        &self,
        name: &str,
        url: &str,
    ) -> Result<(Arc<HomeDir>, PathBuf, RuleSetSource), Failure> {
        let home = self.home().ok_or_else(|| Failure::core(NOT_INITIALIZED))?;
        let valid = !name.is_empty()
            && !name.starts_with('.')
            && name
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'));
        if !valid {
            return Err(Failure::InvalidArguments(
                "invalid rule set name".to_string(),
            ));
        }
        let source = home.join("providers").join("rules").join(name);
        let from = if url.is_empty() {
            RuleSetSource::Local(home.clone(), source.clone())
        } else {
            RuleSetSource::Downloaded(
                resources::download_spilled_ok(
                    &*self.shared.fetcher,
                    resources::rule_set_request(url),
                    &home,
                    home.root(),
                )
                .await
                .map_err(|err| request_failure(err, None))?,
            )
        };
        Ok((home, source, from))
    }

    /// Starts an update of `kind`, or joins the one already running, and resolves with how it
    /// ended.
    pub fn geo_update_outcome(
        &self,
        kind: &str,
    ) -> Result<impl Future<Output = Result<(), Failure>> + Send + 'static, Failure> {
        let file = GeoFile::from_kind(kind).ok_or_else(|| Failure::UnknownGeo(kind.to_string()))?;
        let fetcher = self.shared.fetcher.clone();
        Ok(self.shared.geo.update_or_join(file, fetcher))
    }

    pub fn geo_update(self: &Arc<Self>, kind: &str) -> Result<(), Failure> {
        let file = GeoFile::from_kind(kind).ok_or_else(|| Failure::UnknownGeo(kind.to_string()))?;
        let claim = self
            .shared
            .geo
            .claim(file)
            .ok_or_else(|| Failure::GeoUpdating(kind.to_string()))?;
        self.shared
            .geo
            .spawn_update(claim, self.shared.fetcher.clone());
        Ok(())
    }
}
