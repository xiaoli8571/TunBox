/// An `easytier` node: one EasyTier network instance this core joins, mihomo's `EasyTierOption`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EasyTierOpts {
    pub network_name: String,
    pub network_secret: String,
    pub hostname: String,
    pub ipv4: String,
    pub dhcp: bool,
    pub peers: Vec<EasyTierPeer>,
    pub listeners: Vec<String>,
    pub no_listener: Option<bool>,
    pub mapped_listeners: Vec<String>,
    pub exit_nodes: Vec<String>,
    pub proxy_networks: Vec<String>,
    pub instance_name: String,
    pub state_dir: String,
    pub accept_dns: Option<bool>,
    pub enable_exit_node: Option<bool>,
    pub enable_encryption: Option<bool>,
    pub encryption_algorithm: String,
    pub private_mode: Option<bool>,
    pub latency_first: Option<bool>,
    pub disable_p2p: Option<bool>,
    pub enable_kcp_proxy: Option<bool>,
    pub disable_kcp_input: Option<bool>,
    pub enable_quic_proxy: Option<bool>,
    pub disable_quic_input: Option<bool>,
    pub mtu: u32,
    pub tld_dns_zone: String,
    pub secure_mode: Option<bool>,
    pub local_private_key: String,
    pub local_public_key: String,
}

/// One `peers` entry with its `peer-public-key` query parameter taken out of the URI.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EasyTierPeer {
    pub uri: String,
    pub public_key: String,
}

pub(crate) const DEFAULT_LISTENER: &str = "tcp://0.0.0.0:11010";

impl EasyTierOpts {
    /// The listeners the node opens: none unless `listeners` names them or `no-listener: false`
    /// asks for EasyTier's default one.
    pub fn listeners(&self) -> Vec<String> {
        match self.no_listener {
            Some(true) => Vec::new(),
            _ if !self.listeners.is_empty() => self.listeners.clone(),
            Some(false) => vec![DEFAULT_LISTENER.to_string()],
            None => Vec::new(),
        }
    }

    pub fn state_dir_or_default(&self, name: &str) -> String {
        if self.state_dir.is_empty() {
            format!("easytier/{name}")
        } else {
            self.state_dir.clone()
        }
    }

    pub fn secure_mode_enabled(&self) -> bool {
        self.secure_mode
            .unwrap_or_else(|| self.has_secure_mode_material())
    }

    fn has_secure_mode_material(&self) -> bool {
        !self.local_private_key.is_empty()
            || !self.local_public_key.is_empty()
            || self.peers.iter().any(|peer| !peer.public_key.is_empty())
    }

    pub(crate) fn validate(&self) -> Result<(), &'static str> {
        if self.network_name.trim().is_empty() {
            return Err("easytier: network-name is required");
        }
        if self.no_listener == Some(true) && !self.listeners.is_empty() {
            return Err("easytier: no-listener cannot be combined with listeners");
        }
        if self.peers.is_empty() && self.listeners().is_empty() {
            return Err(
                "easytier: peers is required when listeners are empty; implicit public.easytier.top is disabled",
            );
        }
        if !self.local_public_key.is_empty() && self.local_private_key.is_empty() {
            return Err("easytier: local-public-key requires local-private-key");
        }
        if self.secure_mode == Some(false) && self.has_secure_mode_material() {
            return Err("easytier: local keys and peer-public-key require secure-mode");
        }
        Ok(())
    }
}
