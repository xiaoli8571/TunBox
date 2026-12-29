use std::io;
use std::sync::Arc;
use std::time::{Duration, Instant};

use aws_lc_rs::kem::{DecapsulationKey, ML_KEM_768};
use concord_common::BoxStream;
use rand::RngExt;
use tokio::io::AsyncReadExt;

use super::crypto::{Aead, Ctr};
use super::record::Session;
use super::wire::{
    GapFlush, HASH32_LEN, IV_LEN, MAX_NONCE, MIN_PFS_LEN, PFS_EXCHANGE_LEN, PfsOffer, PfsReply,
    SEALED_LEN_SIZE, SEALED_TICKET_SIZE, TICKET_LEN, TicketWire, X25519_KEY_LEN, append_sealed,
    append_sealed_padding, make_pfs_secret, unite_secrets, write_paced, x25519_agree,
    x25519_from_raw, x25519_public,
};
use super::{Client, Encrypted, Mode, PublicKey, Ticket, invalid};

impl Client {
    pub(super) fn relay_hello(&self, iv: [u8; 16]) -> io::Result<(Vec<u8>, Vec<u8>)> {
        self.relay_hello_with_x25519(iv, || rand::rng().random())
    }

    pub(super) fn relay_hello_with_x25519(
        &self,
        iv: [u8; 16],
        mut ephemeral: impl FnMut() -> [u8; 32],
    ) -> io::Result<(Vec<u8>, Vec<u8>)> {
        let mut hello = iv.to_vec();
        let mut previous: Option<Ctr> = None;
        let mut secret = Vec::new();
        for (index, relay) in self.relays.iter().enumerate() {
            let mut exchange = match &relay.key {
                PublicKey::X25519(public) => {
                    let private = x25519_from_raw(&ephemeral())?;
                    let shared = x25519_agree(&private, public, "invalid X25519 public key")?;
                    secret = shared.to_vec();
                    x25519_public(&private)?.to_vec()
                }
                PublicKey::MlKem(key) => {
                    let (ciphertext, shared) = key.encapsulate().map_err(invalid)?;
                    secret = shared.as_ref().to_vec();
                    ciphertext.as_ref().to_vec()
                }
            };
            if self.mode != Mode::Native {
                Ctr::new(&relay.bytes, iv).apply(&mut exchange);
            }
            if let Some(previous) = &mut previous {
                previous.apply(exchange.split_at_mut(HASH32_LEN).0);
            }
            hello.extend_from_slice(&exchange);
            if let Some(next) = self.relays.get(index + 1) {
                let mut ctr = Ctr::new(&secret, iv);
                let mut hash = next.hash;
                ctr.apply(&mut hash);
                hello.extend_from_slice(&hash);
                previous = Some(ctr);
            }
        }
        Ok((hello, secret))
    }

    pub(super) async fn handshake_with_cipher(
        self: &Arc<Self>,
        mut io: BoxStream,
        aes: bool,
    ) -> io::Result<Encrypted> {
        let iv: [u8; 16] = rand::rng().random();
        let (hello, nfs) = self.relay_hello(iv)?;
        let ticket = if self.resume {
            concord_common::sync::lock(&self.ticket)
                .as_ref()
                .filter(|t| Instant::now() < t.expires)
                .cloned()
        } else {
            None
        };
        if let Some(ticket) = ticket {
            let session = self.resumed_session(hello, nfs, iv, aes, ticket)?;
            return Ok(Encrypted::new(io, session));
        }
        let nfs_aead = Aead::new(&iv, &nfs, aes)?;
        self.full_handshake(&mut io, hello, nfs_aead, nfs, iv, aes)
            .await
            .map(|session| Encrypted::new(io, session))
    }

    pub(super) fn resumed_session(
        self: &Arc<Self>,
        mut hello: Vec<u8>,
        nfs: Vec<u8>,
        iv: [u8; IV_LEN],
        aes: bool,
        ticket: Ticket,
    ) -> io::Result<Session> {
        let mut nfs_aead = Aead::new(&iv, &nfs, aes)?;
        let ticket_len = u16::try_from(SEALED_TICKET_SIZE).map_err(invalid)?;
        append_sealed(&mut hello, &mut nfs_aead, &ticket_len.to_be_bytes())?;
        let sealed = append_sealed(&mut hello, &mut nfs_aead, &ticket.bytes)?;
        let united = unite_secrets(&ticket.pfs, &nfs);
        let send = Aead::new(&sealed, &united, aes)?;
        Ok(Session {
            united,
            send,
            recv: None,
            aes,
            iv,
            recv_iv: None,
            padding: None,
            prewrite: hello,
            resume: Some((self.clone(), ticket.pfs)),
            random: self.mode == Mode::Random,
        })
    }

    async fn full_handshake(
        &self,
        io: &mut BoxStream,
        hello: Vec<u8>,
        mut nfs_aead: Aead,
        nfs: Vec<u8>,
        iv: [u8; IV_LEN],
        aes: bool,
    ) -> io::Result<Session> {
        let mlkem = DecapsulationKey::generate(&ML_KEM_768).map_err(invalid)?;
        let xsecret = x25519_from_raw(&rand::rng().random::<[u8; X25519_KEY_LEN]>())?;
        let ek = mlkem
            .encapsulation_key()
            .map_err(invalid)?
            .key_bytes()
            .map_err(invalid)?;
        let public = PfsOffer::encode(ek.as_ref(), &x25519_public(&xsecret)?);
        self.write_client_hello(io, hello, &mut nfs_aead, &public)
            .await?;

        let mut reply = vec![0; PFS_EXCHANGE_LEN];
        io.read_exact(&mut reply).await?;
        // Go discards this error, but its cleared X25519 output then fails ECDH; reject explicitly.
        nfs_aead.open_nonce(&mut reply, &[], MAX_NONCE)?;
        let (ciphertext, xpublic) = PfsReply::split(&reply)?;
        let shared = mlkem.decapsulate(ciphertext.into()).map_err(invalid)?;
        let xshared = x25519_agree(&xsecret, &xpublic, "invalid server X25519 key")?;
        let pfs = make_pfs_secret(shared.as_ref(), &xshared)?;
        let united = unite_secrets(&pfs, &nfs);
        let send = Aead::new(&public, &united, aes)?;
        let mut recv = Aead::new(&reply, &united, aes)?;
        let mut ticket = vec![0; SEALED_TICKET_SIZE];
        io.read_exact(&mut ticket).await?;
        recv.open(&mut ticket, &[])?;
        let bytes: [u8; TICKET_LEN] = ticket.as_slice().try_into().map_err(invalid)?;
        let seconds = TicketWire::seconds(&bytes);
        let mut length = vec![0; SEALED_LEN_SIZE];
        io.read_exact(&mut length).await?;
        recv.open(&mut length, &[])?;
        if self.resume && seconds > 0 {
            *concord_common::sync::lock(&self.ticket) = Some(Ticket {
                expires: Instant::now() + Duration::from_secs(u64::from(seconds)),
                pfs,
                bytes,
            });
        }
        let length: [u8; 2] = length.as_slice().try_into().map_err(invalid)?;
        let padding = usize::from(u16::from_be_bytes(length));
        Ok(Session {
            united,
            send,
            recv: Some(recv),
            aes,
            iv,
            recv_iv: Some(bytes),
            padding: Some(padding),
            prewrite: Vec::new(),
            resume: None,
            random: self.mode == Mode::Random,
        })
    }

    pub(super) async fn write_client_hello(
        &self,
        io: &mut BoxStream,
        mut hello: Vec<u8>,
        nfs_aead: &mut Aead,
        public: &[u8],
    ) -> io::Result<()> {
        let offer_sealed_len = u16::try_from(MIN_PFS_LEN).map_err(invalid)?;
        append_sealed(&mut hello, nfs_aead, &offer_sealed_len.to_be_bytes())?;
        append_sealed(&mut hello, nfs_aead, public)?;
        let prefix = hello.len();
        let (lens, gaps) = self.padding.sample();
        let padding_len: usize = lens.iter().sum();
        append_sealed_padding(&mut hello, nfs_aead, padding_len)?;
        write_paced(io, &hello, prefix, &lens, &gaps, GapFlush::None).await
    }
}
