use std::io;
use std::sync::Arc;

use rustls::ClientConfig;

use crate::ech::{Adopted, ByList, EchLookup, rejected_with};
use crate::{TlsError, TlsOptions, TrustStore, quic_client_config};

/// The QUIC client config of a node that offers ECH. A list a server answers a rejection with
/// lives as long as it does on a `TlsConnector`: until the node is rebuilt for a configured
/// list, until the lookup answers another list for a looked-up one.
pub struct QuicTls {
    source: Source,
}

enum Source {
    Fixed(Arc<Entry>),
    Lookup {
        lookup: Arc<dyn EchLookup>,
        build: Box<Build>,
        built: ByList<Entry>,
    },
}

#[derive(Clone)]
struct Build {
    options: TlsOptions,
    trust: Arc<TrustStore>,
    alpn: Vec<String>,
}

impl Build {
    fn config(&self, list: Option<Vec<u8>>) -> Result<Arc<ClientConfig>, TlsError> {
        let options = TlsOptions {
            ech_config_list: list,
            ..self.options.clone()
        };
        let alpn: Vec<&str> = self.alpn.iter().map(String::as_str).collect();
        quic_client_config(&options, self.trust.clone(), &alpn)
    }

    fn entry(&self, list: Option<Vec<u8>>) -> Result<Arc<Entry>, TlsError> {
        Ok(Arc::new(Entry {
            config: self.config(list)?,
            build: self.clone(),
            adopted: Adopted::default(),
        }))
    }
}

struct Entry {
    config: Arc<ClientConfig>,
    build: Build,
    adopted: Adopted<ClientConfig>,
}

impl QuicTls {
    pub fn new(
        options: &TlsOptions,
        trust: Arc<TrustStore>,
        alpn: &[&str],
    ) -> Result<Self, TlsError> {
        let build = Build {
            options: TlsOptions {
                ech_config_list: None,
                ech_lookup: None,
                ..options.clone()
            },
            trust,
            alpn: alpn.iter().map(|proto| (*proto).to_string()).collect(),
        };
        let source = match (&options.ech_config_list, &options.ech_lookup) {
            (None, Some(lookup)) => {
                build.config(None)?;
                Source::Lookup {
                    lookup: lookup.clone(),
                    build: Box::new(build),
                    built: ByList::new(),
                }
            }
            (list, _) => Source::Fixed(build.entry(list.clone())?),
        };
        Ok(QuicTls { source })
    }

    /// `server_name` is the name the handshake sends, which the ECH lookup is asked for.
    pub async fn offer(&self, server_name: &str) -> io::Result<QuicOffer> {
        match &self.source {
            Source::Fixed(entry) => Ok(QuicOffer(entry.clone())),
            Source::Lookup {
                lookup,
                build,
                built,
            } => built
                .get(&**lookup, server_name, |list| {
                    build.entry(Some(list.to_vec()))
                })
                .await
                .map(QuicOffer),
        }
    }
}

/// What one dial offers: the source's list, or the one a server last answered it with.
pub struct QuicOffer(Arc<Entry>);

impl QuicOffer {
    pub fn config(&self) -> Arc<ClientConfig> {
        self.0
            .adopted
            .get()
            .unwrap_or_else(|| self.0.config.clone())
    }

    /// The config to dial again with if `err` is an ECH rejection that carries a usable list,
    /// which also becomes what later dials offer.
    pub fn retry(&self, err: &rustls::Error) -> Option<Arc<ClientConfig>> {
        self.0
            .adopted
            .adopt(rejected_with(err), |list| self.0.build.config(Some(list)))
    }
}
