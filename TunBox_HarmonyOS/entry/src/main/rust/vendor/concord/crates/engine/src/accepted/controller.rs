use concord_config::general::{ControllerCors, General};
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SavedController {
    #[serde(default)]
    pub address: String,
    pub allow_origins: Vec<String>,
    pub allow_private_network: bool,
    /// What it opens with while the core runs, never saved; none leaves it closed.
    #[serde(skip)]
    pub secret: Option<String>,
}

impl Default for SavedController {
    fn default() -> Self {
        let cors = ControllerCors::default();
        SavedController {
            address: String::new(),
            allow_origins: cors.allow_origins,
            allow_private_network: cors.allow_private_network,
            secret: Some(String::new()),
        }
    }
}

impl SavedController {
    /// Listening nowhere until a request gives it a secret again.
    pub(crate) fn closed() -> Self {
        SavedController {
            secret: None,
            ..SavedController::default()
        }
    }

    pub fn listens(&self) -> Option<(&str, &str)> {
        let secret = self.secret.as_deref()?;
        (!self.address.is_empty()).then_some((self.address.as_str(), secret))
    }

    pub(crate) fn listen_in(&self, general: &mut General) {
        let (address, secret) = self.listens().unwrap_or_default();
        general.external_controller = address.to_owned();
        general.secret = secret.to_owned();
        general.external_controller_cors = self.cors();
    }

    pub fn cors(&self) -> ControllerCors {
        ControllerCors {
            allow_origins: self.allow_origins.clone(),
            allow_private_network: self.allow_private_network,
        }
    }
}

/// What a request changes of where the controller listens; an absent part keeps what is saved.
#[derive(Clone, Debug, Default)]
pub struct ControllerPatch {
    pub address: Option<String>,
    pub cors: Option<ControllerCors>,
    pub secret: Option<String>,
}

impl ControllerPatch {
    pub(crate) fn touches(&self) -> bool {
        self.address.is_some() || self.cors.is_some() || self.secret.is_some()
    }

    pub(crate) fn fold(&self, saved: &mut SavedController) {
        if let Some(address) = &self.address {
            saved.address.clone_from(address);
        }
        if let Some(cors) = &self.cors {
            saved.allow_origins.clone_from(&cors.allow_origins);
            saved.allow_private_network = cors.allow_private_network;
        }
        if let Some(secret) = &self.secret {
            saved.secret = Some(secret.clone());
        }
    }
}
