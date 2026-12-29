use aws_lc_rs::agreement::{self, ECDH_P256};
use rand::seq::SliceRandom;
use rand::{Rng, RngExt};

use crate::TlsError;
use crate::fingerprints::{
    Ext, FingerprintSpec, GREASE, GROUP_P256, GROUP_X25519, GROUP_X25519_MLKEM768, KeyShareKind,
    Tls13Fingerprint,
};
use crate::tls13::wire::{
    EXT_ALPN, EXT_COMPRESS_CERTIFICATE, EXT_DELEGATED_CREDENTIALS, EXT_EC_POINT_FORMATS, EXT_ECH,
    EXT_EXTENDED_MASTER_SECRET, EXT_KEY_SHARE, EXT_PADDING, EXT_PSK_KEY_EXCHANGE_MODES,
    EXT_RECORD_SIZE_LIMIT, EXT_RENEGOTIATION_INFO, EXT_SCT, EXT_SERVER_NAME, EXT_SESSION_TICKET,
    EXT_SIGNATURE_ALGORITHMS, EXT_SIGNATURE_ALGORITHMS_CERT, EXT_STATUS_REQUEST,
    EXT_SUPPORTED_GROUPS, EXT_SUPPORTED_VERSIONS, TLS12,
};

pub(crate) const SESSION_ID_OFFSET: usize = 39;
pub(crate) const SESSION_ID_LEN: usize = 32;

/// Protocol-specific ALPN and ALPS encoding policy for `build_client_hello`.
#[derive(Clone, Copy)]
pub(crate) enum HelloAlpn<'a> {
    /// REALITY / decoy: use explicit ALPN list when non-empty, otherwise fall back to `spec.alpn`;
    /// emit ALPS whenever the fingerprint preset includes it.
    Standard(&'a [String]),
    /// JLS: emit explicit ALPN list verbatim (including empty to omit ALPN), and emit ALPS only
    /// when `"h2"` is in the offered list.
    Jls(&'a [String]),
}

impl HelloAlpn<'_> {
    fn resolve(self, spec: &FingerprintSpec) -> Vec<String> {
        match self {
            Self::Standard(alpn) if !alpn.is_empty() => alpn.to_vec(),
            Self::Standard(_) => spec.alpn.iter().map(|proto| (*proto).to_owned()).collect(),
            Self::Jls(alpn) => alpn.to_vec(),
        }
    }

    fn allows_alps(self, protocols: &[String]) -> bool {
        match self {
            Self::Standard(_) => true,
            Self::Jls(_) => protocols.iter().any(|proto| proto == "h2"),
        }
    }
}

pub(crate) struct HelloParams<'a> {
    pub server_name: Option<&'a str>,
    pub alpn: HelloAlpn<'a>,
    pub random: &'a [u8; 32],
    pub x25519_public: &'a [u8; 32],
    /// The X25519 half of the hybrid share; `None` repeats `x25519_public`.
    pub hybrid_x25519_public: Option<&'a [u8; 32]>,
    pub mlkem_encapsulation_key: Option<&'a [u8]>,
}

struct Grease {
    cipher: u16,
    group: u16,
    extension1: u16,
    extension2: u16,
    version: u16,
}

impl Grease {
    fn from_rng(rng: &mut impl Rng) -> Self {
        let seed: [u8; 5] = rng.random();
        let value = |byte: u8| u16::from((byte & 0xf0) | 0x0a) * 0x0101;
        let [cipher, group, e1, e2, version] = seed;
        let extension1 = value(e1);
        let mut extension2 = value(e2);
        if extension2 == extension1 {
            extension2 ^= 0x1010;
        }
        Self {
            cipher: value(cipher),
            group: value(group),
            extension1,
            extension2,
            version: value(version),
        }
    }
}

fn put_u16(out: &mut Vec<u8>, value: u16) {
    out.extend_from_slice(&value.to_be_bytes());
}

pub(crate) use crate::tls13::wire::put_len16;

fn put_u16_elements(out: &mut Vec<u8>, values: &[u16], grease: u16) {
    for value in values {
        put_u16(out, if *value == GREASE { grease } else { *value });
    }
}

fn put_u16_list(out: &mut Vec<u8>, values: &[u16], grease: u16) -> Result<(), TlsError> {
    put_len16(out, values.len() * 2)?;
    put_u16_elements(out, values, grease);
    Ok(())
}

fn alpn_data(protocols: &[String]) -> Result<Vec<u8>, TlsError> {
    let mut list = Vec::new();
    for proto in protocols {
        let len = u8::try_from(proto.len())
            .ok()
            .filter(|len| *len > 0)
            .ok_or_else(|| TlsError::Config(format!("invalid ALPN protocol {proto:?}")))?;
        list.push(len);
        list.extend_from_slice(proto.as_bytes());
    }
    let mut out = Vec::with_capacity(2 + list.len());
    put_len16(&mut out, list.len())?;
    out.extend_from_slice(&list);
    Ok(out)
}

fn p256_decoy() -> Result<Vec<u8>, TlsError> {
    let key = agreement::PrivateKey::generate(&ECDH_P256)
        .and_then(|key| key.compute_public_key())
        .map_err(|_| TlsError::Handshake("p-256 key share".into()))?;
    Ok(key.as_ref().to_vec())
}

fn grease_ech(aeads: &[u16], payload_lens: &[u16], rng: &mut impl Rng) -> Vec<u8> {
    let aead = aeads
        .get(rng.random_range(0..aeads.len().max(1)))
        .copied()
        .unwrap_or(1);
    let payload = usize::from(
        payload_lens
            .get(rng.random_range(0..payload_lens.len().max(1)))
            .copied()
            .unwrap_or(144),
    );
    let mut out = Vec::with_capacity(42 + payload);
    out.push(0);
    put_u16(&mut out, 0x0001);
    put_u16(&mut out, aead);
    out.push(rng.random());
    put_u16(&mut out, 32);
    out.extend_from_slice(&rng.random::<[u8; 32]>());
    put_u16(&mut out, u16::try_from(payload).unwrap_or(144));
    let start = out.len();
    out.resize(start + payload, 0);
    if let Some(tail) = out.get_mut(start..) {
        rng.fill(tail);
    }
    out
}

fn wanted_group(group: u16, mlkem: bool) -> bool {
    mlkem || group != GROUP_X25519_MLKEM768
}

fn encode_u16_vec(values: &[u16], grease: u16) -> Result<Vec<u8>, TlsError> {
    let mut data = Vec::with_capacity(2 + values.len() * 2);
    put_u16_list(&mut data, values, grease)?;
    Ok(data)
}

fn encode_u8_u16_list(values: &[u16], grease: u16) -> Vec<u8> {
    let mut data = Vec::with_capacity(1 + values.len() * 2);
    data.push(u8::try_from(values.len() * 2).unwrap_or(0));
    put_u16_elements(&mut data, values, grease);
    data
}

fn encode_server_name(name: &str) -> Result<Vec<u8>, TlsError> {
    let mut data = Vec::with_capacity(5 + name.len());
    put_len16(&mut data, name.len() + 3)?;
    data.push(0);
    put_len16(&mut data, name.len())?;
    data.extend_from_slice(name.as_bytes());
    Ok(data)
}

fn encode_alps(protocols: &[&str]) -> Result<Vec<u8>, TlsError> {
    let mut list = Vec::new();
    for proto in protocols {
        list.push(u8::try_from(proto.len()).unwrap_or(0));
        list.extend_from_slice(proto.as_bytes());
    }
    let mut data = Vec::with_capacity(2 + list.len());
    put_len16(&mut data, list.len())?;
    data.extend_from_slice(&list);
    Ok(data)
}

fn encode_key_share(
    spec: &FingerprintSpec,
    params: &HelloParams<'_>,
    group_grease: u16,
    p256: &mut impl FnMut() -> Result<Vec<u8>, TlsError>,
) -> Result<Vec<u8>, TlsError> {
    let mut shares = Vec::with_capacity(1300);
    for share in spec.key_shares {
        match share {
            KeyShareKind::Grease => {
                put_u16(&mut shares, group_grease);
                put_u16(&mut shares, 1);
                shares.push(0);
            }
            KeyShareKind::X25519MlKem768 | KeyShareKind::X25519MlKem768OwnKey => {
                let Some(encapsulation) = params.mlkem_encapsulation_key else {
                    continue;
                };
                put_u16(&mut shares, GROUP_X25519_MLKEM768);
                put_len16(&mut shares, encapsulation.len() + 32)?;
                shares.extend_from_slice(encapsulation);
                shares
                    .extend_from_slice(params.hybrid_x25519_public.unwrap_or(params.x25519_public));
            }
            KeyShareKind::X25519 => {
                put_u16(&mut shares, GROUP_X25519);
                put_u16(&mut shares, 32);
                shares.extend_from_slice(params.x25519_public);
            }
            KeyShareKind::P256 => {
                let point = p256()?;
                put_u16(&mut shares, GROUP_P256);
                put_len16(&mut shares, point.len())?;
                shares.extend_from_slice(&point);
            }
        }
    }
    let mut data = Vec::with_capacity(2 + shares.len());
    put_len16(&mut data, shares.len())?;
    data.extend_from_slice(&shares);
    Ok(data)
}

fn permute_extensions(spec: &FingerprintSpec, rng: &mut impl Rng) -> Vec<Ext> {
    let mut order: Vec<Ext> = spec.extensions.to_vec();
    if spec.permute_extensions {
        let movable: Vec<usize> = order
            .iter()
            .enumerate()
            .filter(|(_, ext)| !ext.is_pinned())
            .map(|(index, _)| index)
            .collect();
        let mut shuffled: Vec<Ext> = movable
            .iter()
            .filter_map(|i| order.get(*i).copied())
            .collect();
        shuffled.shuffle(rng);
        for (slot, ext) in movable.into_iter().zip(shuffled) {
            if let Some(target) = order.get_mut(slot) {
                *target = ext;
            }
        }
    }
    order
}

enum EncodedExt {
    Value(u16, Vec<u8>),
    Skip,
    Padding,
}

struct ExtEncoder<'a, R, F> {
    spec: &'a FingerprintSpec,
    params: &'a HelloParams<'a>,
    protocols: &'a [String],
    grease: Grease,
    greases_seen: usize,
    rng: &'a mut R,
    p256: &'a mut F,
}

impl<R: Rng, F: FnMut() -> Result<Vec<u8>, TlsError>> ExtEncoder<'_, R, F> {
    fn encode(&mut self, ext: Ext) -> Result<EncodedExt, TlsError> {
        let mlkem = self.params.mlkem_encapsulation_key.is_some();
        let (kind, data) = match ext {
            Ext::Grease => {
                self.greases_seen += 1;
                if self.greases_seen == 1 {
                    (self.grease.extension1, Vec::new())
                } else {
                    (self.grease.extension2, vec![0])
                }
            }
            Ext::ServerName => {
                let Some(name) = self.params.server_name else {
                    return Ok(EncodedExt::Skip);
                };
                (EXT_SERVER_NAME, encode_server_name(name)?)
            }
            Ext::ExtendedMasterSecret => (EXT_EXTENDED_MASTER_SECRET, Vec::new()),
            Ext::RenegotiationInfo => (EXT_RENEGOTIATION_INFO, vec![0]),
            Ext::SupportedGroups => {
                let groups: Vec<u16> = self
                    .spec
                    .groups
                    .iter()
                    .copied()
                    .filter(|group| wanted_group(*group, mlkem))
                    .collect();
                (
                    EXT_SUPPORTED_GROUPS,
                    encode_u16_vec(&groups, self.grease.group)?,
                )
            }
            Ext::PointFormats => (EXT_EC_POINT_FORMATS, vec![1, 0]),
            Ext::SessionTicket => (EXT_SESSION_TICKET, Vec::new()),
            Ext::Alpn => {
                if self.protocols.is_empty() {
                    return Ok(EncodedExt::Skip);
                }
                (EXT_ALPN, alpn_data(self.protocols)?)
            }
            Ext::StatusRequest => (EXT_STATUS_REQUEST, vec![1, 0, 0, 0, 0]),
            Ext::SignatureAlgorithms => (
                EXT_SIGNATURE_ALGORITHMS,
                encode_u16_vec(self.spec.signature_algorithms, GREASE)?,
            ),
            Ext::SignatureAlgorithmsCert(algorithms) => (
                EXT_SIGNATURE_ALGORITHMS_CERT,
                encode_u16_vec(algorithms, GREASE)?,
            ),
            Ext::Sct => (EXT_SCT, Vec::new()),
            Ext::KeyShare => (
                EXT_KEY_SHARE,
                encode_key_share(self.spec, self.params, self.grease.group, self.p256)?,
            ),
            Ext::PskModes => (EXT_PSK_KEY_EXCHANGE_MODES, vec![1, 1]),
            Ext::SupportedVersions => (
                EXT_SUPPORTED_VERSIONS,
                encode_u8_u16_list(self.spec.versions, self.grease.version),
            ),
            Ext::CompressCertificate => (
                EXT_COMPRESS_CERTIFICATE,
                encode_u8_u16_list(self.spec.cert_compression, GREASE),
            ),
            Ext::Alps(codepoint) => {
                if !self.params.alpn.allows_alps(self.protocols) {
                    return Ok(EncodedExt::Skip);
                }
                (codepoint, encode_alps(self.spec.alps_protocols)?)
            }
            Ext::EchGrease => {
                let Some(ech) = self.spec.ech_grease else {
                    return Ok(EncodedExt::Skip);
                };
                (EXT_ECH, grease_ech(ech.aeads, ech.payload_lens, self.rng))
            }
            Ext::DelegatedCredentials => (
                EXT_DELEGATED_CREDENTIALS,
                encode_u16_vec(self.spec.delegated_credentials, GREASE)?,
            ),
            Ext::RecordSizeLimit => (
                EXT_RECORD_SIZE_LIMIT,
                self.spec.record_size_limit.to_be_bytes().to_vec(),
            ),
            Ext::NextProtocolNegotiation | Ext::ChannelId => {
                unreachable!("validated TLS 1.3 fingerprint")
            }
            Ext::Padding => return Ok(EncodedExt::Padding),
        };
        Ok(EncodedExt::Value(kind, data))
    }
}

fn append_padding(body_len: usize, exts: &mut Vec<u8>) -> Result<(), TlsError> {
    // BoringSSL pads hellos that land in 256..511 bytes up to 512.
    let unpadded = 4 + body_len + 2 + exts.len();
    if unpadded > 0xff && unpadded < 0x200 {
        let mut pad = 0x200 - unpadded;
        pad = if pad >= 5 { pad - 4 } else { 1 };
        put_u16(exts, EXT_PADDING);
        put_len16(exts, pad)?;
        exts.resize(exts.len() + pad, 0);
    }
    Ok(())
}

/// Encodes the ClientHello handshake message (4-byte header included) the way
/// `spec` would send it, with a zeroed 32-byte session id at
/// [`SESSION_ID_OFFSET`] for the REALITY seal. `mlkem` keeps the hybrid
/// X25519MLKEM768 group when the spec offers it.
pub(crate) fn build_client_hello(
    spec: Tls13Fingerprint,
    params: &HelloParams<'_>,
) -> Result<Vec<u8>, TlsError> {
    build_client_hello_with(spec, params, &mut rand::rng(), &mut p256_decoy)
}

pub(crate) fn build_client_hello_with(
    spec: Tls13Fingerprint,
    params: &HelloParams<'_>,
    rng: &mut impl Rng,
    p256: &mut impl FnMut() -> Result<Vec<u8>, TlsError>,
) -> Result<Vec<u8>, TlsError> {
    let spec = spec.spec();
    let grease = Grease::from_rng(rng);
    let order = permute_extensions(spec, rng);

    let mut body = Vec::with_capacity(1024);
    put_u16(&mut body, TLS12);
    body.extend_from_slice(params.random);
    body.push(SESSION_ID_LEN as u8);
    body.extend_from_slice(&[0u8; SESSION_ID_LEN]);
    put_u16_list(&mut body, spec.cipher_suites, grease.cipher)?;
    body.extend_from_slice(&[1, 0]);

    let protocols = params.alpn.resolve(spec);
    let mut encoder = ExtEncoder {
        spec,
        params,
        protocols: &protocols,
        grease,
        greases_seen: 0,
        rng,
        p256,
    };
    let mut exts = Vec::with_capacity(768);
    let mut padded = false;
    for ext in order {
        match encoder.encode(ext)? {
            EncodedExt::Value(kind, data) => {
                put_u16(&mut exts, kind);
                put_len16(&mut exts, data.len())?;
                exts.extend_from_slice(&data);
            }
            EncodedExt::Skip => {}
            EncodedExt::Padding => padded = true,
        }
    }

    if padded {
        append_padding(body.len(), &mut exts)?;
    }

    put_len16(&mut body, exts.len())?;
    body.extend_from_slice(&exts);

    let mut hello = Vec::with_capacity(4 + body.len());
    hello.push(1);
    let len = body.len();
    hello.extend_from_slice(&[
        u8::try_from(len >> 16).unwrap_or(0),
        u8::try_from((len >> 8) & 0xff).unwrap_or(0),
        u8::try_from(len & 0xff).unwrap_or(0),
    ]);
    hello.extend_from_slice(&body);
    Ok(hello)
}

#[cfg(test)]
mod tests {
    use aws_lc_rs::digest::{SHA256, digest};
    use rand::SeedableRng;
    use rand::rngs::StdRng;

    use super::*;
    use crate::ClientFingerprint;

    fn fixed_p256() -> Result<Vec<u8>, TlsError> {
        let mut point = vec![0x04u8; 65];
        for (idx, byte) in point[1..].iter_mut().enumerate() {
            *byte = (idx as u8).wrapping_add(1);
        }
        Ok(point)
    }

    fn sha256_hex(bytes: &[u8]) -> String {
        hex::encode(digest(&SHA256, bytes).as_ref())
    }

    #[test]
    fn deterministic_client_hello_vectors_for_tls13_profiles() {
        let ek = vec![0x42u8; 1184];
        let random = [0x11u8; 32];
        let x25519 = [0x22u8; 32];
        let custom_alpn = vec!["custom".to_owned()];
        let h2_alpn = vec!["h2".to_owned()];
        let h1_alpn = vec!["http/1.1".to_owned()];
        let jls_alpn = vec!["h2".to_owned(), "http/1.1".to_owned()];

        let cases: Vec<(&str, &FingerprintSpec, HelloParams<'_>)> = vec![
            (
                "chrome-mlkem",
                ClientFingerprint::Chrome.spec().unwrap(),
                HelloParams {
                    server_name: Some("example.com"),
                    alpn: HelloAlpn::Standard(&[]),
                    random: &random,
                    x25519_public: &x25519,
                    hybrid_x25519_public: None,
                    mlkem_encapsulation_key: Some(&ek),
                },
            ),
            (
                "chrome-no-mlkem-padded",
                ClientFingerprint::Chrome.spec().unwrap(),
                HelloParams {
                    server_name: Some("example.com"),
                    alpn: HelloAlpn::Standard(&[]),
                    random: &random,
                    x25519_public: &x25519,
                    hybrid_x25519_public: None,
                    mlkem_encapsulation_key: None,
                },
            ),
            (
                "chrome-no-sni",
                ClientFingerprint::Chrome.spec().unwrap(),
                HelloParams {
                    server_name: None,
                    alpn: HelloAlpn::Standard(&custom_alpn),
                    random: &random,
                    x25519_public: &x25519,
                    hybrid_x25519_public: None,
                    mlkem_encapsulation_key: None,
                },
            ),
            (
                "chrome-jls-h2",
                ClientFingerprint::Chrome.spec().unwrap(),
                HelloParams {
                    server_name: Some("example.com"),
                    alpn: HelloAlpn::Jls(&h2_alpn),
                    random: &random,
                    x25519_public: &x25519,
                    hybrid_x25519_public: None,
                    mlkem_encapsulation_key: Some(&ek),
                },
            ),
            (
                "chrome-jls-h1-no-alps",
                ClientFingerprint::Chrome.spec().unwrap(),
                HelloParams {
                    server_name: Some("example.com"),
                    alpn: HelloAlpn::Jls(&h1_alpn),
                    random: &random,
                    x25519_public: &x25519,
                    hybrid_x25519_public: None,
                    mlkem_encapsulation_key: Some(&ek),
                },
            ),
            (
                "chrome-jls-empty-alpn",
                ClientFingerprint::Chrome.spec().unwrap(),
                HelloParams {
                    server_name: Some("example.com"),
                    alpn: HelloAlpn::Jls(&[]),
                    random: &random,
                    x25519_public: &x25519,
                    hybrid_x25519_public: None,
                    mlkem_encapsulation_key: Some(&ek),
                },
            ),
            (
                "chrome120",
                ClientFingerprint::Chrome120.spec().unwrap(),
                HelloParams {
                    server_name: Some("example.com"),
                    alpn: HelloAlpn::Standard(&[]),
                    random: &random,
                    x25519_public: &x25519,
                    hybrid_x25519_public: None,
                    mlkem_encapsulation_key: None,
                },
            ),
            (
                "firefox120",
                ClientFingerprint::Firefox120.spec().unwrap(),
                HelloParams {
                    server_name: Some("example.com"),
                    alpn: HelloAlpn::Standard(&[]),
                    random: &random,
                    x25519_public: &x25519,
                    hybrid_x25519_public: None,
                    mlkem_encapsulation_key: None,
                },
            ),
            (
                "safari16",
                ClientFingerprint::Safari16.spec().unwrap(),
                HelloParams {
                    server_name: Some("example.com"),
                    alpn: HelloAlpn::Standard(&[]),
                    random: &random,
                    x25519_public: &x25519,
                    hybrid_x25519_public: None,
                    mlkem_encapsulation_key: None,
                },
            ),
            (
                "ios",
                ClientFingerprint::Ios.spec().unwrap(),
                HelloParams {
                    server_name: Some("example.com"),
                    alpn: HelloAlpn::Standard(&[]),
                    random: &random,
                    x25519_public: &x25519,
                    hybrid_x25519_public: None,
                    mlkem_encapsulation_key: None,
                },
            ),
            (
                "edge",
                ClientFingerprint::Edge.spec().unwrap(),
                HelloParams {
                    server_name: Some("example.com"),
                    alpn: HelloAlpn::Standard(&[]),
                    random: &random,
                    x25519_public: &x25519,
                    hybrid_x25519_public: None,
                    mlkem_encapsulation_key: None,
                },
            ),
            (
                "qq",
                ClientFingerprint::Qq.spec().unwrap(),
                HelloParams {
                    server_name: Some("example.com"),
                    alpn: HelloAlpn::Standard(&[]),
                    random: &random,
                    x25519_public: &x25519,
                    hybrid_x25519_public: None,
                    mlkem_encapsulation_key: None,
                },
            ),
            (
                "jls-native-mlkem",
                &crate::jls::NATIVE,
                HelloParams {
                    server_name: Some("jls.test"),
                    alpn: HelloAlpn::Jls(&jls_alpn),
                    random: &random,
                    x25519_public: &x25519,
                    hybrid_x25519_public: None,
                    mlkem_encapsulation_key: Some(&ek),
                },
            ),
        ];

        let expected: [(&str, usize, &str); 13] = [
            (
                "chrome-mlkem",
                1716,
                "87a5b35c180d787a1d9eb7d3642f4c7cf185f77e1665995166d32915ef330848",
            ),
            (
                "chrome-no-mlkem-padded",
                558,
                "f1e1468d0f0c40b08fffc06a804cf9536344311e70ea720f652dab42a994a124",
            ),
            (
                "chrome-no-sni",
                501,
                "5befd38e788def2b44754f8aa63e0ec8673c9404fe880cbf893ebda7185729ef",
            ),
            (
                "chrome-jls-h2",
                1771,
                "545d33558d7e7feb6a3daf32f8f0d37f92eecbe74c5aad0f2ba64e77ac91e107",
            ),
            (
                "chrome-jls-h1-no-alps",
                1800,
                "b9a8856294cd1e20e5a96e67062a27fa1fcea257c890dc9c9ec05266e1d36702",
            ),
            (
                "chrome-jls-empty-alpn",
                1721,
                "f8bb1df284ebbae04deb0a7613accf0c9aac9b95abafe70e9f0454afa4ebe568",
            ),
            (
                "chrome120",
                526,
                "77816ce6ea9269cf685675edabeb0935c9eaa817a6070cd59334df1a83eedae4",
            ),
            (
                "firefox120",
                654,
                "e4857d8880a2603a442f05998415b41b8dc5cb052f479d747f1be572426fd726",
            ),
            (
                "safari16",
                512,
                "d682dc7f24dde59e506cd34c11ab3d8d1fecdbb95985369fed142b669b8a754f",
            ),
            (
                "ios",
                512,
                "3c9c7b4e6974f8352447e141063479bf322f23dcf8b25c2348ca5e9ca0c4ec70",
            ),
            (
                "edge",
                512,
                "1ada1be2eed69c3e5ac5f323162cd8b7aff4823560f089fb228d61f95b3d79cf",
            ),
            (
                "qq",
                512,
                "1dee48c771943ab58a7f8eb68ce1b130aeb80f48e00be9ec4359c6a2ac53160a",
            ),
            (
                "jls-native-mlkem",
                1513,
                "d38493f988ca1373c43dd2207381449f7f127a2f1565072fda8e8f984c686918",
            ),
        ];

        assert_eq!(cases.len(), expected.len());
        let seeds = (0..16).filter(|index| ![10, 12, 15].contains(index));
        for (seed, ((name, spec, params), (exp_name, exp_len, exp_sha))) in
            seeds.zip(cases.iter().zip(expected.iter()))
        {
            assert_eq!(name, exp_name);
            let mut rng = StdRng::seed_from_u64(0x57c4_4b00 + seed);
            let bytes = build_client_hello_with(
                Tls13Fingerprint::new(spec).unwrap(),
                params,
                &mut rng,
                &mut fixed_p256,
            )
            .unwrap();
            assert_eq!(bytes[0], 1, "{name}");
            assert_eq!(
                &bytes[SESSION_ID_OFFSET..SESSION_ID_OFFSET + SESSION_ID_LEN],
                &[0u8; SESSION_ID_LEN],
                "{name}"
            );
            assert_eq!(bytes.len(), *exp_len, "{name} len");
            assert_eq!(sha256_hex(&bytes), *exp_sha, "{name} sha256");
        }

        // Invalid ALPN (empty and >255 bytes) must return Config error.
        let empty = vec![String::new()];
        let too_long = vec!["a".repeat(256)];
        for bad in [&empty, &too_long] {
            let mut rng = StdRng::seed_from_u64(1);
            let err = build_client_hello_with(
                Tls13Fingerprint::new(ClientFingerprint::Chrome.spec().unwrap()).unwrap(),
                &HelloParams {
                    server_name: Some("example.com"),
                    alpn: HelloAlpn::Standard(bad),
                    random: &random,
                    x25519_public: &x25519,
                    hybrid_x25519_public: None,
                    mlkem_encapsulation_key: None,
                },
                &mut rng,
                &mut fixed_p256,
            )
            .unwrap_err();
            assert!(matches!(err, TlsError::Config(_)), "{err:?}");
        }
    }
}
