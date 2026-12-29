use crate::tls13::share::MLKEM768_CIPHERTEXT_LEN;
use std::io;
use std::sync::Arc;

use aws_lc_rs::agreement::{self, X25519};
use aws_lc_rs::kem::{DecapsulationKey, ML_KEM_768};
use concord_common::BoxStream;
use rustls_pki_types::ServerName;
use tokio::io::AsyncWriteExt;

use super::super::auth::{AUTH_KEY_LEN, x25519_agree};
use super::super::hello::{
    HelloAlpn, HelloParams, SESSION_ID_LEN, SESSION_ID_OFFSET, build_client_hello,
};
use super::{
    HS_FINISHED, HandshakeCore, HybridShare, SessionIdSealer, parse_server_hello,
    read_server_hello, seal_reality,
};
use crate::RealityOptions;
use crate::error::refused;
use crate::fingerprints::{GROUP_X25519, GROUP_X25519_MLKEM768, KeyShareKind};
use crate::record_io::RecordIo;
use crate::tls13::schedule::{
    CT_HANDSHAKE, HandshakeSecrets, Hash, RecordKey, Suite, finished_verify_data, handshake_secrets,
};
use crate::tls13::wire::put_u24;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum JlsFallback {
    Browser,
    Native,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ClientAuthOutcome {
    Authenticated,
    RealityFallback,
    JlsFallback(JlsFallback),
}

pub(crate) enum ClientHelloAuth {
    Reality { auth_key: [u8; AUTH_KEY_LEN] },
    Jls { auth: Arc<crate::JlsAuth> },
    Decoy,
}

pub(super) enum HelloMode<'a> {
    Reality {
        options: &'a RealityOptions,
        unix: u64,
    },
    Jls {
        auth: &'a Arc<crate::JlsAuth>,
    },
    Decoy {
        hybrid: HybridShare,
        sealer: SessionIdSealer<'a>,
    },
}

fn agree_x25519(private: &agreement::PrivateKey, peer: &[u8]) -> io::Result<[u8; 32]> {
    x25519_agree(private, peer).ok_or_else(|| refused("x25519 agreement failed"))
}

fn x25519_key() -> io::Result<(agreement::PrivateKey, [u8; 32])> {
    let private = agreement::PrivateKey::generate(&X25519).map_err(|_| refused("x25519 keygen"))?;
    let public = private
        .compute_public_key()
        .map_err(|_| refused("x25519 public key"))?
        .as_ref()
        .try_into()
        .map_err(|_| refused("x25519 public key length"))?;
    Ok((private, public))
}

fn write_session_id(message: &mut [u8], session_id: &[u8; SESSION_ID_LEN]) -> io::Result<()> {
    message
        .get_mut(SESSION_ID_OFFSET..SESSION_ID_OFFSET + SESSION_ID_LEN)
        .ok_or_else(|| refused("hello layout"))?
        .copy_from_slice(session_id);
    Ok(())
}

impl HandshakeCore {
    pub(super) fn build_hello<'a>(
        &'a self,
        name: &'a ServerName<'static>,
        mode: HelloMode<'_>,
    ) -> io::Result<Hello<'a>> {
        let sni = match name {
            ServerName::DnsName(dns) => Some(dns.as_ref().to_owned()),
            _ => None,
        };
        let (hybrid, alpn) = match &mode {
            HelloMode::Reality { options, .. } => (
                HybridShare::from_enabled(options.support_x25519mlkem768),
                HelloAlpn::Standard(&self.alpn),
            ),
            HelloMode::Jls { .. } => (HybridShare::Enabled, HelloAlpn::Jls(&self.alpn)),
            HelloMode::Decoy { hybrid, .. } => (*hybrid, HelloAlpn::Standard(&self.alpn)),
        };

        let (x25519, x25519_public) = x25519_key()?;
        let mlkem = match hybrid {
            HybridShare::Enabled if self.spec.spec().offers_mlkem() => Some(
                DecapsulationKey::generate(&ML_KEM_768).map_err(|_| refused("ml-kem keygen"))?,
            ),
            HybridShare::Enabled | HybridShare::Disabled => None,
        };
        let own_key = mlkem.is_some()
            && self
                .spec
                .spec()
                .key_shares
                .contains(&KeyShareKind::X25519MlKem768OwnKey);
        let (hybrid_x25519, hybrid_x25519_public) = own_key.then(x25519_key).transpose()?.unzip();
        let mlkem_public = match &mlkem {
            Some(key) => Some(
                key.encapsulation_key()
                    .and_then(|ek| ek.key_bytes())
                    .map_err(|_| refused("ml-kem public key"))?,
            ),
            None => None,
        };
        let mut random = [0u8; 32];
        aws_lc_rs::rand::fill(&mut random).map_err(|_| refused("random"))?;

        let mut message = build_client_hello(
            self.spec,
            &HelloParams {
                server_name: sni.as_deref(),
                alpn,
                random: &random,
                x25519_public: &x25519_public,
                hybrid_x25519_public: hybrid_x25519_public.as_ref(),
                mlkem_encapsulation_key: mlkem_public.as_ref().map(|key| key.as_ref()),
            },
        )?;

        // Commit in fixed order: generate SessionID -> write slot -> post-write JLS seal.
        let (session_id, auth) = match mode {
            HelloMode::Reality { options, unix } => {
                let (session_id, auth_key) =
                    seal_reality(options, &x25519, &random, &message, unix)?;
                (session_id, ClientHelloAuth::Reality { auth_key })
            }
            HelloMode::Jls { auth } => (
                rand::random(),
                ClientHelloAuth::Jls {
                    auth: Arc::clone(auth),
                },
            ),
            HelloMode::Decoy { sealer, .. } => (sealer(&message)?, ClientHelloAuth::Decoy),
        };
        write_session_id(&mut message, &session_id)?;
        if let ClientHelloAuth::Jls { auth } = &auth {
            auth.seal(&mut message)?;
        }

        Ok(Hello {
            core: self,
            name,
            message,
            session_id,
            auth,
            x25519,
            hybrid_x25519,
            mlkem,
        })
    }
}

/// A built ClientHello bound to the client context, server name, immutable message,
/// SessionID, and explicit authentication policy that created it.
pub(crate) struct Hello<'a> {
    core: &'a HandshakeCore,
    name: &'a ServerName<'static>,
    message: Vec<u8>,
    session_id: [u8; SESSION_ID_LEN],
    auth: ClientHelloAuth,
    x25519: agreement::PrivateKey,
    hybrid_x25519: Option<agreement::PrivateKey>,
    mlkem: Option<DecapsulationKey>,
}

impl<'a> Hello<'a> {
    #[cfg(test)]
    pub(crate) fn message(&self) -> &[u8] {
        &self.message
    }

    #[cfg(test)]
    pub(crate) fn reality_auth_key(&self) -> Option<[u8; AUTH_KEY_LEN]> {
        match self.auth {
            ClientHelloAuth::Reality { auth_key } => Some(auth_key),
            ClientHelloAuth::Jls { .. } | ClientHelloAuth::Decoy => None,
        }
    }

    pub(crate) fn record(&self) -> io::Result<Vec<u8>> {
        let mut record = vec![22, 3, 1];
        record.extend_from_slice(
            &u16::try_from(self.message.len())
                .map_err(|_| refused("hello too large"))?
                .to_be_bytes(),
        );
        record.extend_from_slice(&self.message);
        Ok(record)
    }

    /// Reads the server's answer to this `Hello`, which the caller has sent, up to its Finished,
    /// authenticating against the context and server name bound into this `Hello`.
    pub(crate) async fn handshake(self, mut io: RecordIo<BoxStream>) -> io::Result<Handshake<'a>> {
        let Self {
            core,
            name,
            message,
            session_id,
            auth,
            x25519,
            hybrid_x25519,
            mlkem,
        } = self;
        let server_hello_raw = read_server_hello(&mut io).await?;
        let server_hello = parse_server_hello(&server_hello_raw)?;
        if server_hello.session_id != session_id {
            return Err(refused("server did not echo the session id"));
        }
        let suite = Suite::from_id(server_hello.cipher)
            .ok_or_else(|| refused("unsupported cipher suite"))?;
        let hash = suite.hash();

        let shared = match (server_hello.group, &mlkem) {
            (GROUP_X25519, _) => agree_x25519(&x25519, server_hello.key_share)?.to_vec(),
            (GROUP_X25519_MLKEM768, Some(key)) => {
                let (ciphertext, x_share) = server_hello
                    .key_share
                    .split_at_checked(MLKEM768_CIPHERTEXT_LEN)
                    .filter(|(_, x)| x.len() == 32)
                    .ok_or_else(|| refused("bad hybrid key share"))?;
                let mut shared = key
                    .decapsulate(ciphertext.into())
                    .map_err(|_| refused("ml-kem decapsulation failed"))?
                    .as_ref()
                    .to_vec();
                let x_secret = agree_x25519(hybrid_x25519.as_ref().unwrap_or(&x25519), x_share)?;
                shared.extend_from_slice(&x_secret);
                shared
            }
            _ => {
                return Err(refused("server selected an unoffered key share"));
            }
        };

        let mut transcript = message;
        transcript.extend_from_slice(&server_hello_raw);
        let secrets = handshake_secrets(hash, &shared, &transcript);
        let mut server_key = RecordKey::new(suite, &secrets.server)?;
        let client_key = RecordKey::new(suite, &secrets.client)?;

        let flight = core
            .read_flight(
                &mut io,
                &mut server_key,
                &mut transcript,
                hash,
                &secrets.server,
            )
            .await?;

        let outcome = core.authenticate_client(&flight, &server_hello_raw, auth, name)?;
        Ok(Handshake {
            io,
            name,
            suite,
            hash,
            group: server_hello.group,
            secrets,
            transcript,
            client_key,
            alpn: flight.alpn,
            outcome,
        })
    }

    /// Sends this `Hello`, reads and verifies the server flight, and sends the client's Finished.
    pub(super) async fn finish(self, io: BoxStream) -> io::Result<Handshake<'a>> {
        let mut io = RecordIo::new(io);
        io.write_all(&self.record()?).await?;
        io.flush().await?;
        let mut handshake = self.handshake(io).await?;
        let finished = handshake.client_finished();
        handshake
            .io
            .write_all(&handshake.client_key.seal(CT_HANDSHAKE, &finished)?)
            .await?;
        handshake.io.flush().await?;
        Ok(handshake)
    }
}

/// A handshake read up to the server's Finished, with the client's Finished still to send.
pub(crate) struct Handshake<'a> {
    pub(crate) io: RecordIo<BoxStream>,
    pub(super) name: &'a ServerName<'static>,
    pub(crate) suite: Suite,
    pub(crate) hash: Hash,
    pub(super) group: u16,
    pub(crate) secrets: HandshakeSecrets,
    pub(crate) transcript: Vec<u8>,
    pub(crate) client_key: RecordKey,
    pub(super) alpn: Option<Vec<u8>>,
    pub(super) outcome: ClientAuthOutcome,
}

impl Handshake<'_> {
    pub(crate) fn client_finished(&self) -> Vec<u8> {
        let mut finished = vec![HS_FINISHED];
        let verify_data = finished_verify_data(self.hash, &self.secrets.client, &self.transcript);
        put_u24(&mut finished, verify_data.len());
        finished.extend_from_slice(&verify_data);
        finished
    }

    #[cfg(test)]
    pub(crate) fn is_authenticated(&self) -> bool {
        self.outcome == ClientAuthOutcome::Authenticated
    }
}
