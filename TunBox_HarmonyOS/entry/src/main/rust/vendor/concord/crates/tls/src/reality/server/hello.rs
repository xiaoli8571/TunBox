use crate::tls13::wire::{EXT_KEY_SHARE, EXT_SERVER_NAME, EXT_SUPPORTED_VERSIONS, TLS13};
use std::collections::HashSet;

use aws_lc_rs::agreement;
use concord_common::tls_wire::{
    ClientHelloView, HANDSHAKE_TYPE_CLIENT_HELLO, SNI_HOST_NAME, ServerNameEntries,
    parse_key_share_entries,
};

use super::super::auth::{AUTH_KEY_LEN, AuthPayload, SessionIdAuth};
use super::super::hello::{SESSION_ID_LEN, SESSION_ID_OFFSET};
use crate::fingerprints::{GROUP_X25519, GROUP_X25519_MLKEM768};
use crate::tls13::share::{MLKEM768_KEY, X25519_KEY};
use crate::tls13::wire::Cursor;

pub(super) const CLIENT_HELLO: u8 = HANDSHAKE_TYPE_CLIENT_HELLO;
const HOST_NAME: u8 = SNI_HOST_NAME;

pub(crate) struct ClientHello<'a> {
    message: &'a [u8],
    random: [u8; 32],
    session_id: &'a [u8],
    server_name: Option<&'a [u8]>,
    tls13: bool,
    shares: Vec<(u16, &'a [u8])>,
}

impl<'a> ClientHello<'a> {
    /// One handshake message. Only what REALITY reads is checked: a hello refused here and one
    /// that does not authenticate both go to `dest`, and only the key holder can seal one.
    pub(crate) fn parse(message: &'a [u8]) -> Option<Self> {
        let view = ClientHelloView::parse_handshake_exact(message).ok()?;
        let mut hello = ClientHello {
            message,
            random: *view.random,
            session_id: view.session_id,
            server_name: None,
            tls13: false,
            shares: Vec::new(),
        };
        let mut seen = HashSet::new();
        for ext in view.extensions() {
            let (kind, data) = ext.ok()?;
            if !seen.insert(kind) {
                return None;
            }
            match kind {
                EXT_SERVER_NAME => hello.server_name = host_name(data),
                EXT_SUPPORTED_VERSIONS => hello.tls13 = offers_tls13(data),
                EXT_KEY_SHARE => hello.shares = key_shares(data)?,
                _ => {}
            }
        }
        Some(hello)
    }

    /// Whether Go's `mutualVersion` settles on TLS 1.3 and the host name is one of
    /// `server_names`, the two checks of `reality.go:383` before any key is used.
    pub(crate) fn may_authenticate(&self, server_names: &HashSet<String>) -> bool {
        let name = self.server_name.unwrap_or_default();
        let named = std::str::from_utf8(name).is_ok_and(|name| server_names.contains(name));
        self.tls13 && named
    }

    pub(crate) fn message(&self) -> &'a [u8] {
        self.message
    }

    pub(crate) fn names_a_server(&self) -> bool {
        self.server_name.is_some()
    }

    pub(crate) fn random(&self) -> [u8; 32] {
        self.random
    }

    #[cfg(any(test, feature = "fuzzing"))]
    pub(crate) fn session_id(&self) -> &'a [u8] {
        self.session_id
    }

    #[cfg(any(test, feature = "fuzzing"))]
    pub(super) fn facts(&self) -> crate::fuzzing::Facts {
        crate::fuzzing::Facts {
            random: self.random,
            session_id: self.session_id.to_vec(),
            server_name: self.server_name.map(<[u8]>::to_vec),
            tls13: self.tls13,
            shares: self
                .shares
                .iter()
                .map(|&(group, share)| (group, share.to_vec()))
                .collect(),
        }
    }

    /// The first share of `group`, as `reality.go:237-242` takes it.
    pub(crate) fn share(&self, group: u16) -> Option<&'a [u8]> {
        self.shares
            .iter()
            .find(|(of, _)| *of == group)
            .map(|(_, share)| *share)
    }

    /// `reality.go:388-402`.
    pub(super) fn auth_share(&self) -> Option<&'a [u8]> {
        let first = |group, len| {
            self.shares
                .iter()
                .find(|(of, share)| *of == group && share.len() == len)
                .map(|(_, share)| *share)
        };
        first(GROUP_X25519, X25519_KEY).or_else(|| {
            first(GROUP_X25519_MLKEM768, MLKEM768_KEY + X25519_KEY)
                .and_then(|share| share.get(MLKEM768_KEY..))
        })
    }
}

fn host_name(extension: &[u8]) -> Option<&[u8]> {
    ServerNameEntries::parse_exact(extension)
        .ok()?
        .filter_map(Result::ok)
        .find_map(|(kind, name)| (kind == HOST_NAME).then_some(name))
}

fn offers_tls13(extension: &[u8]) -> bool {
    Cursor::new(extension)
        .try_vec8()
        .is_some_and(|list| list.as_chunks::<2>().0.contains(&TLS13.to_be_bytes()))
}

fn key_shares(extension: &[u8]) -> Option<Vec<(u16, &[u8])>> {
    parse_key_share_entries(extension)
        .ok()?
        .map(|entry| entry.ok().filter(|(_, share)| !share.is_empty()))
        .collect()
}

/// `reality.go:403-425`. A low-order share, for which Go's `curve25519.X25519` fails, opens
/// nothing.
pub(crate) fn open_session_id(
    private: &agreement::PrivateKey,
    hello: &ClientHello<'_>,
) -> Option<([u8; AUTH_KEY_LEN], AuthPayload)> {
    let session_id: &[u8; SESSION_ID_LEN] = hello.session_id.try_into().ok()?;
    let share = hello.auth_share()?;
    let auth = SessionIdAuth::derive(private, share, &hello.random)?;
    let mut aad = hello.message.to_vec();
    aad.get_mut(SESSION_ID_OFFSET..SESSION_ID_OFFSET + SESSION_ID_LEN)?
        .fill(0);
    let payload = auth.open(session_id, &aad)?;
    Some((auth.auth_key(), payload))
}

#[cfg(test)]
mod tests {
    use aws_lc_rs::agreement::X25519;

    use super::super::super::auth::CLIENT_VERSION;
    use super::super::testing::*;
    use super::*;

    #[test]
    fn a_low_order_share_opens_no_session_id() {
        let private = agreement::PrivateKey::generate(&X25519).unwrap();
        let message = with_shares(&[(GROUP_X25519, &[0; X25519_KEY])]);
        let hello = ClientHello::parse(&message).unwrap();
        assert_eq!(hello.auth_share(), Some(&[0; X25519_KEY][..]));
        assert!(open_session_id(&private, &hello).is_none());
    }

    #[test]
    fn a_client_with_only_a_hybrid_share_authenticates_with_its_x25519_half() {
        let server = agreement::PrivateKey::generate(&X25519).unwrap();
        let client = agreement::PrivateKey::generate(&X25519).unwrap();
        let mut share = vec![5; MLKEM768_KEY];
        share.extend_from_slice(client.compute_public_key().unwrap().as_ref());
        let mut message = with_shares(&[(GROUP_X25519_MLKEM768, &share)]);
        let short_id = [1, 2, 3, 4, 5, 6, 7, 8];
        let public = server
            .compute_public_key()
            .unwrap()
            .as_ref()
            .try_into()
            .unwrap();
        let auth_key = seal(&mut message, &client, public, short_id, 1_700_000_000);
        let (opened_key, payload) =
            open_session_id(&server, &ClientHello::parse(&message).unwrap()).unwrap();
        assert_eq!(opened_key, auth_key);
        assert_eq!(payload.short_id, short_id);
    }

    #[test]
    fn the_first_share_of_a_group_is_the_one_taken() {
        let message = with_shares(&[
            (GROUP_X25519, &[1; 31]),
            (GROUP_X25519, &[2; X25519_KEY]),
            (GROUP_X25519, &[3; X25519_KEY]),
        ]);
        let hello = ClientHello::parse(&message).unwrap();
        assert_eq!(hello.share(GROUP_X25519), Some(&[1; 31][..]));
        assert_eq!(hello.auth_share(), Some(&[2; X25519_KEY][..]));
    }

    #[test]
    fn a_malformed_hello_is_refused() {
        let share = key_share(&[(GROUP_X25519, &[2; X25519_KEY])]);
        let mut trailing = hello([7; 32], Some(&share));
        trailing.push(0);
        let twice = [share.clone(), share.clone()].concat();
        let mut long_share = share.clone();
        long_share.push(0);
        long_share[3] += 1;
        let refused = [
            trailing,
            hello([7; 32], Some(&twice)),
            hello([7; 32], Some(&long_share)),
            with_shares(&[(GROUP_X25519, &[])]),
        ];
        for message in refused {
            assert!(ClientHello::parse(&message).is_none(), "{message:?}");
        }
    }

    #[test]
    fn the_first_host_name_and_tls13_are_read() {
        let names = HashSet::from(["a.test".to_owned()]);
        let mut extensions = server_name(&[(1, b"other"), (HOST_NAME, b"a.test")]);
        extensions.extend_from_slice(&supported_versions(&[0x0a0a, TLS13]));
        let message = hello([7; 32], Some(&extensions));
        assert!(
            ClientHello::parse(&message)
                .unwrap()
                .may_authenticate(&names)
        );
        let unnamed = hello([7; 32], Some(&supported_versions(&[TLS13])));
        assert!(
            !ClientHello::parse(&unnamed)
                .unwrap()
                .may_authenticate(&names)
        );
        let named = HashSet::from([String::new()]);
        assert!(
            ClientHello::parse(&unnamed)
                .unwrap()
                .may_authenticate(&named)
        );
    }

    /// Go takes a hello with no extensions and a session ID of another length, and then
    /// fails to authenticate it, as this does.
    #[test]
    fn a_hello_with_no_extensions_or_a_short_session_id_does_not_authenticate() {
        let private = agreement::PrivateKey::generate(&X25519).unwrap();
        let bare = hello([7; 32], None);
        let hello = ClientHello::parse(&bare).unwrap();
        assert!(hello.auth_share().is_none());
        assert!(open_session_id(&private, &hello).is_none());
        let mut short = with_shares(&[(GROUP_X25519, &[2; X25519_KEY])]);
        short[SESSION_ID_OFFSET - 1] = 16;
        short.drain(SESSION_ID_OFFSET + 16..SESSION_ID_OFFSET + SESSION_ID_LEN);
        let length = short.len() - 4;
        short[1..4].copy_from_slice(&u32::try_from(length).unwrap().to_be_bytes()[1..]);
        let short = ClientHello::parse(&short).unwrap();
        assert_eq!(short.session_id().len(), 16);
        assert!(open_session_id(&private, &short).is_none());
    }

    fn decode_hex(hex: &str) -> Vec<u8> {
        let cleaned: Vec<u8> = hex.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
        let (pairs, rem) = cleaned.as_chunks::<2>();
        assert!(rem.is_empty());
        pairs
            .iter()
            .map(|pair| {
                let s = std::str::from_utf8(pair).unwrap();
                u8::from_str_radix(s, 16).unwrap()
            })
            .collect()
    }

    fn decode_array<const N: usize>(hex: &str) -> [u8; N] {
        decode_hex(hex).try_into().unwrap()
    }

    /// Upstream known-answer vectors generated offline from mihomo `component/tls/reality.go`
    /// (`GetRealityConn`) with deterministic RNG (invariant to Go `randutil.MaybeReadByte`) and
    /// clock hooks:
    /// 1. `x25519` (`HelloChrome_102`, standalone X25519),
    /// 2. `x25519_and_mlkem768` (`HelloChrome_133`, both hybrid + standalone X25519, locking
    ///    standalone X25519 priority),
    /// 3. `x25519_mlkem768_only` (`HelloChrome_133` spec without standalone X25519, locking
    ///    hybrid-tail X25519 fallback in both upstream `MlkemEcdhe` and Concord `auth_share`).
    #[test]
    fn upstream_mihomo_reality_session_id_vectors_match_seal_and_open() {
        #[derive(Clone, Copy)]
        enum ShareShape {
            StandaloneOnly,
            DualStandaloneWins,
            HybridOnly,
        }

        struct Vector {
            name: &'static str,
            shape: ShareShape,
            unix: u64,
            short_id: &'static str,
            server_priv: &'static str,
            server_pub: &'static str,
            client_priv: &'static str,
            random: &'static str,
            session_id: &'static str,
            auth_key: &'static str,
            hello_sealed: &'static str,
        }

        const VECTORS: &[Vector] = &[
            Vector {
                name: "x25519",
                shape: ShareShape::StandaloneOnly,
                unix: 1_700_000_000,
                short_id: "0123456789abcdef",
                server_priv: "404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f",
                server_pub: "79a631eede1bf9c98f12032cdeadd0e7a079398fc786b88cc846ec89af85a51a",
                client_priv: "7b7c7d7e7f808182838485868788898a8b8c8d8e8f909192939495969798999a",
                random: "1112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f30",
                session_id: "9827fd3adfeed8bde99dc4141d78ce0d35420702b734577f30f6f4d0c918c7bd",
                auth_key: "cf4d48ff6d23f9eea027ab56bcbadaff70b246e4ed450077c1fa634eb69348b7",
                hello_sealed: "\
                    010001fc03031112131415161718191a1b1c1d1e1f202122232425262728292a\
                    2b2c2d2e2f30209827fd3adfeed8bde99dc4141d78ce0d35420702b734577f30\
                    f6f4d0c918c7bd00205a5a130113021303c02bc02fc02cc030cca9cca8c013c0\
                    14009c009d002f0035010001935a5a000000000010000e00000b6578616d706c\
                    652e636f6d00170000ff01000100000a000a00085a5a001d00170018000b0002\
                    0100002300000010000e000c02683208687474702f312e310005000501000000\
                    00000d0012001004030804040105030805050108060601001200000033002b00\
                    295a5a000100001d002058beb810319f96fd205f00af8f00f7446bf59ca57708\
                    6f18cd82852d064e7471002d00020101002b0007065a5a03040303001b000302\
                    00024469000500030268324a4a000100001500cc000000000000000000000000\
                    0000000000000000000000000000000000000000000000000000000000000000\
                    0000000000000000000000000000000000000000000000000000000000000000\
                    0000000000000000000000000000000000000000000000000000000000000000\
                    0000000000000000000000000000000000000000000000000000000000000000\
                    0000000000000000000000000000000000000000000000000000000000000000\
                    0000000000000000000000000000000000000000000000000000000000000000",
            },
            Vector {
                name: "x25519_and_mlkem768",
                shape: ShareShape::DualStandaloneWins,
                unix: 1_700_000_123,
                short_id: "fedcba9876543210",
                server_priv: "404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f",
                server_pub: "79a631eede1bf9c98f12032cdeadd0e7a079398fc786b88cc846ec89af85a51a",
                client_priv: "232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f404142",
                random: "595a5b5c5d5e5f606162636465666768696a6b6c6d6e6f707172737475767778",
                session_id: "00e625f67be986f64a8056662e103b09634c1ee20e1801a00a5c539ca6a2a687",
                auth_key: "41efb32bc92f0fe96908f00be8a0bb4238bdb94ebb8da555ccab76dac1dd4148",
                hello_sealed: "\
                    010007100303595a5b5c5d5e5f606162636465666768696a6b6c6d6e6f707172\
                    7374757677782000e625f67be986f64a8056662e103b09634c1ee20e1801a00a\
                    5c539ca6a2a68700209a9a130113021303c02bc02fc02cc030cca9cca8c013c0\
                    14009c009d002f0035010006a79a9a0000000d00120010040308040401050308\
                    0505010806060100170000000a000c000a9a9a11ec001d00170018000b000201\
                    0000120000000500050100000000fe0d011a0000010001430020d87a9cb8b89e\
                    c911ce8e7cc97cf61b6fc37936d237ee67f29956d8931130180600f063646566\
                    6768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f80818283848586\
                    8788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9fa0a1a2a3a4a5a6\
                    a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebfc0c1c2c3c4c5c6\
                    c7c8c9cacbcccdcecfd0d1d2d3d4d5d6d7d8d9dadbdcdddedfe0e1e2e3e4e5e6\
                    e7e8e9eaebecedeeeff0f1f2f3f4f5f6f7f8f9fafbfcfdfeff00010203040506\
                    0708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20212223242526\
                    2728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f40414243444546\
                    4748494a4b4c4d4e4f505152003304ef04ed9a9a00010011ec04c017d3bcc60a\
                    85562222dd98453112aac16b24a275941db99002629a4e3c077d7870a796bd27\
                    715edc1453df2065e19b6ad1383670144b26db82544059b6642f6c268a3c785f\
                    0ad1443f8668727c8ba7f7b22682053e880932a31074629fde50a890ac55faab\
                    15c02b8a0c49810b9958a6d12397201212b558eb71c408d7bca7974b3df2a96f\
                    01375661acb8b3bb53005466b905e37b4b18648a22e88507b008468941c2a2b3\
                    bfcc788f8b1d97f15474acbf42227f73e8b06b08cd1c4702a1eb4f6e6a5dd3f0\
                    64541a414d52b62d1727458cad9f81a9fba45d777319a9665f8781987977314f\
                    835bd3a555dd41342d820abdbb938294c6076498e9a40ae7219013ac23755233\
                    8f2c0e83608b2b1a531a5498ba8817d7a13d6cdcce8b60c995b6a01afa6b7157\
                    8c1f06afd4d72a9036b5438857aa001c5bb97bcfa16331b4c915e1cbfa52ab74\
                    127cd0b7c2a274c38ac51fbd31ca9af5aef7eab7caea85c6ba660970c45662af\
                    9bec0e529460b6713501c7950778757f4646abd672c3268741e33f18c619f016\
                    34308b38c5143cd980b3d49abc20a25f162ca1ad6aad60bcb43f708d31bb77a0\
                    8c648a7814771c421c83c88d2628ae8ac6c4609ee7ab8d5a2bc4c6cb63c89428\
                    98801649c380e6851a06657c46b35828123bad86598e543887155610f6701998\
                    577938bac884251ee275786bcd8be052994240bdd9331f9980f95cc0cb136dc7\
                    86221fb22bb5249cfc12616ef735cd6a6edeb58ffbcab0e285384636065fccc1\
                    4425b058b4069275477e201bafba75c6f46fce2c62cf7b5eb9e7530a0bce0ee0\
                    ce86308b3239c77f8447639829aada8bd4b3035af88aaf62108022c71b7a7876\
                    7339b80a3a50a247409632b3ab11e6388988cb2e2860a4259a5ceb839cb76319\
                    73902e56aa13ed791b60ca0182041ffeab9f0e9aa73d10182fe99b9ce0267814\
                    59d517ca9294ac5231aef99b797618125aca426474805ed34a5d45b32e49795a\
                    326235bab0b290ceb61c7c71dac3995bb8f6cb95336acb233845cc9138d2c97b\
                    848bc275e82770d61371f1cf2cb07e4345840b455d2b6630b8f242bccc7a3dfc\
                    35790b3d9c0659bbd691ba07b1e109b3c3a40343ec791960952829cbae206c71\
                    77c72bf8bf3cf4449eb50ff0d248d200876243076565a9a072567e663e1817c5\
                    9212aa2a8272269395aaea1a7231a99da178cb365592279a88a801b6bc3d6f74\
                    4dd4e56cf48b1553f47e2097129187c399077e9d03a99726c04442496e053a67\
                    87a365072e7d32794540a8dcba2f2bf90d78ca0de20140bdf39afb485a7b53ad\
                    a9722676d79864b677e32b919cd77294818069e942f99ab604ac3882b3711849\
                    2e0cba1461294ec3c6bfb330c78a964c6b71c759474e39841c73949c92d5aa96\
                    7239f4850275212b6a7aa919f2cd831c49b081751acbbc44631acc18ab464693\
                    5c251717f422959407cf72ce2c392252d104da1bc05787ba5a450315f99bbe56\
                    ccba649fcd33a3cccccfebf691ab976de54567ad5a08d14279f24571c404aca5\
                    bb80e681c934311205783fea81739042ac988604aaea89398c0be429a59bfac8\
                    819c0240f108826a83ff533e614c09f16c14ddf2601198708596392558d3fe38\
                    03dcb0d12f70f7ae6c763f0b2431ddfa1023d8d8867bf232b14660da3a8fd5a5\
                    0ffa3b641f1bf224143d9084505b907d2323410c259fbb653ddf32001d00208c\
                    487cee69b3a2e00df7707c67bbf9814f03a4756e766166ec8c82c74756bd5e00\
                    1b00030200020010000e000c02683208687474702f312e31002d000201010023\
                    0000002b000706aaaa03040303ff0100010000000010000e00000b6578616d70\
                    6c652e636f6d44cd000500030268328a8a000100",
            },
            Vector {
                name: "x25519_mlkem768_only",
                shape: ShareShape::HybridOnly,
                unix: 1_700_000_456,
                short_id: "aabbccddeeff1122",
                server_priv: "404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f",
                server_pub: "79a631eede1bf9c98f12032cdeadd0e7a079398fc786b88cc846ec89af85a51a",
                client_priv: "ebecedeeeff0f1f2f3f4f5f6f7f8f9fafbfcfdfeff000102030405060708090a",
                random: "8182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9fa0",
                session_id: "0787258a124f6f8349b7ebd035e3f4618e06954f064e4d8f8e489ed9ec1d37b5",
                auth_key: "ba04ba589ec5ee7d5781469671fdc2689f0862e1acff2704087308ec2006157f",
                hello_sealed: "\
                    010006ec03038182838485868788898a8b8c8d8e8f909192939495969798999a\
                    9b9c9d9e9fa0200787258a124f6f8349b7ebd035e3f4618e06954f064e4d8f8e\
                    489ed9ec1d37b50020caca130113021303c02bc02fc02cc030cca9cca8c013c0\
                    14009c009d002f003501000683caca0000fe0d011a00000100014b002003ed06\
                    afb770177ad0645d82f61cb75fdf898564c655bca5abd4565f84d46a4500f06b\
                    6c6d6e6f707172737475767778797a7b7c7d7e7f808182838485868788898a8b\
                    8c8d8e8f909192939495969798999a9b9c9d9e9fa0a1a2a3a4a5a6a7a8a9aaab\
                    acadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebfc0c1c2c3c4c5c6c7c8c9cacb\
                    cccdcecfd0d1d2d3d4d5d6d7d8d9dadbdcdddedfe0e1e2e3e4e5e6e7e8e9eaeb\
                    ecedeeeff0f1f2f3f4f5f6f7f8f9fafbfcfdfeff000102030405060708090a0b\
                    0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b\
                    2c2d2e2f303132333435363738393a3b3c3d3e3f404142434445464748494a4b\
                    4c4d4e4f505152535455565758595a000a000c000acaca11ec001d0017001800\
                    0d00120010040308040401050308050501080606010010000e000c0268320868\
                    7474702f312e310017000000230000000500050100000000003304cb04c9caca\
                    00010011ec04c0e770abc1e2b01db09e2d135443817d0d43199e8ca2c8d3ca91\
                    4b3454b54ce435b9c78a27dcd580c1c7c2ec6682167c673da00926235848c02e\
                    61333bce3a6b2e6875f7eb907471ad11898d0c2bcfea9207798871622b682d81\
                    927a37769e34aedd1732fb690c7f34c765472151b21cdb2ac24b331056126f93\
                    4390753bce300932209c71930272dc968e858a214ceb8fd98894be113e933527\
                    b7990eaecc2c77876a4b6273c84649e2422502b55dae07c59a303140c96769fb\
                    a72c68524cbb471d7a2050740700737956279fc8646b9449b876681419d88a7d\
                    c074a0268fead37863c107ce60763cf5c69ac35a1ab1bf921b5ff27885d86286\
                    85cc0cdfb57af7b680a9d408e6f821913999e68230b41bb4ed03be17828898e5\
                    30e4a60e090a2aa1a6329feb8cc7fb0ecb2a37ea87b753b47a4dcc495ff0bd71\
                    b127c2b9aa533216920a6247224c9e2085448a6d0bb514dbd03d1faa8584573e\
                    91f99da4a124a7539cd60002d6b41ce3972378633e48c5469774abb0ec4280a7\
                    0d0a9b7061b65ea2ccccd8c0244be06d79dbc1bd44cf8421303aa25374e2646f\
                    7526f6035b2d54226a53014dc7032309bc83728ce856416dabb57a051dca2c2e\
                    9b121d6c903f63055d3179794255829a0b8911f479ba631e9ca9c497c96a0428\
                    39b31943af1a83899b8903ac17c7f24a4ee041cfd0063481bbce10b6bf159a76\
                    886dbd899cea02a8fc211d7c216c92f39f87a146a29760d75a7add9c713e830a\
                    a05724431678e50137e0490a65c99cbdd5a6f2db3902430d32c8634db8078282\
                    550406987d981f12589cfd95838c76c6ad5987bdbb19495892e760190dcb921b\
                    a1401ac1a77b11be2209515efbb1b5d71bb6ea4697f619ac891b1f9926e2b1ad\
                    c5f9ac8c722de1f116e3164299c923f7152249e4c97f27227cbc6c92f55a59e8\
                    72f70ca0178789353517da27cbaaeab45afb5320e832335a184cc90234267fbe\
                    5ac3eac74d65c0c28ac545eb577c9ce00a2c5aa512b01682ba1b71a40db77b13\
                    26b0cc5dc034008362173b853ab085465b87032a6a0534a20550aa87dc705087\
                    6feac9cd3fd026e0eb29d19b7111009462e036e38b7cc332720f194c76f991d6\
                    00779f39543d8782cbab9b660827b0d563a96b4c55c3c64cf7b4ab8098b7226e\
                    21b3416bba4b3e53807d7a591aea1488dc449e77ab34e9843311c76179ba9998\
                    b95dd5aae51c906b30ae04a06a5fb2c150076895f08519116e01d868d51835bd\
                    6640aad70c0fc03f55a7bc882907341998b8336c1f18b5e19aaba4ec6224a260\
                    45b5cf48bc88d6354c9dd20c1db25c84d60c5d28b51b7c4b6b36a1269552e269\
                    089d51bd9568b12bf94ddbf6302f6351fe243aa3f2c8ecc36e40c58d8c4451c6\
                    a08aa9936f50872147f6b2494557be96a85962b9f2366541483d845a4db34abc\
                    3ef260d80980d1d624dffa03d97a53415ca90a358c034613734591aa0a518cd0\
                    95525b3772772a42e4c48dd6c04f66503197cca36a224b692e33eba8852744f4\
                    36c5cdfb87d83bc360f14a1e4095dd9b9acbf001a6963367c740893baf729ac6\
                    44f6051fd10020b95a345c9944c503e4f68c6cb86479390603c22374f37d6ee5\
                    774e5716d1526e3f4a8b08cf36563455b961118dfa1775350086197e90cb1dc0\
                    ce726e8a57b9ad12906684719584ef2d446a1a7c173329280a20bc735d526c4b\
                    8121bb887ecb0e001b000302000200120000000b0002010044cd000500030268\
                    32002b000706caca0304030300000010000e00000b6578616d706c652e636f6d\
                    ff01000100002d00020101dada000100",
            },
        ];

        for vector in VECTORS {
            let short_id = decode_array::<8>(vector.short_id);
            let server_priv_bytes = decode_array::<32>(vector.server_priv);
            let server_pub = decode_array::<32>(vector.server_pub);
            let client_priv_bytes = decode_array::<32>(vector.client_priv);
            let random = decode_array::<32>(vector.random);
            let expected_session_id = decode_array::<SESSION_ID_LEN>(vector.session_id);
            let expected_auth_key = decode_array::<AUTH_KEY_LEN>(vector.auth_key);
            let hello_sealed = decode_hex(vector.hello_sealed);

            assert_eq!(&hello_sealed[6..38], &random, "{}", vector.name);
            assert_eq!(
                &hello_sealed[SESSION_ID_OFFSET..SESSION_ID_OFFSET + SESSION_ID_LEN],
                &expected_session_id,
                "{}",
                vector.name
            );

            let server_priv =
                agreement::PrivateKey::from_private_key(&X25519, &server_priv_bytes).unwrap();
            assert_eq!(
                server_priv.compute_public_key().unwrap().as_ref(),
                &server_pub,
                "{}",
                vector.name
            );
            let client_priv =
                agreement::PrivateKey::from_private_key(&X25519, &client_priv_bytes).unwrap();
            let client_pub = client_priv.compute_public_key().unwrap();

            // Verify share layout and which key share matches the observed upstream private key.
            let parsed = ClientHello::parse(&hello_sealed).unwrap();
            match vector.shape {
                ShareShape::StandaloneOnly => {
                    assert_eq!(parsed.share(GROUP_X25519), Some(client_pub.as_ref()));
                    assert!(parsed.share(GROUP_X25519_MLKEM768).is_none());
                }
                ShareShape::DualStandaloneWins => {
                    let standalone = parsed.share(GROUP_X25519).unwrap();
                    let hybrid = parsed.share(GROUP_X25519_MLKEM768).unwrap();
                    assert_eq!(hybrid.len(), MLKEM768_KEY + X25519_KEY);
                    assert_eq!(standalone, client_pub.as_ref());
                    assert_ne!(&hybrid[MLKEM768_KEY..], standalone);
                }
                ShareShape::HybridOnly => {
                    assert!(parsed.share(GROUP_X25519).is_none());
                    let hybrid = parsed.share(GROUP_X25519_MLKEM768).unwrap();
                    assert_eq!(hybrid.len(), MLKEM768_KEY + X25519_KEY);
                    assert_eq!(&hybrid[MLKEM768_KEY..], client_pub.as_ref());
                    assert_eq!(parsed.auth_share(), Some(client_pub.as_ref()));
                }
            }

            // Outbound sealing must reproduce upstream 32B session_id and 32B auth_key exactly.
            let mut hello_zeroed = hello_sealed.clone();
            hello_zeroed[SESSION_ID_OFFSET..SESSION_ID_OFFSET + SESSION_ID_LEN].fill(0);
            let options = crate::RealityOptions {
                public_key: server_pub,
                short_id,
                support_x25519mlkem768: matches!(
                    vector.shape,
                    ShareShape::DualStandaloneWins | ShareShape::HybridOnly
                ),
            };
            let (session_id, auth_key) = super::super::super::handshake::seal_reality(
                &options,
                &client_priv,
                &random,
                &hello_zeroed,
                vector.unix,
            )
            .unwrap();
            assert_eq!(session_id, expected_session_id, "{}", vector.name);
            assert_eq!(auth_key, expected_auth_key, "{}", vector.name);

            // Low-order peer public key must be rejected by outbound sealing too.
            let weak_options = crate::RealityOptions {
                public_key: [0u8; 32],
                short_id,
                support_x25519mlkem768: false,
            };
            assert!(
                super::super::super::handshake::seal_reality(
                    &weak_options,
                    &client_priv,
                    &random,
                    &hello_zeroed,
                    vector.unix,
                )
                .is_err(),
                "{}",
                vector.name
            );

            // Inbound opening must authenticate upstream ClientHello and recover exact auth_key + payload.
            let (auth_key, payload) = open_session_id(&server_priv, &parsed).unwrap();
            assert_eq!(auth_key, expected_auth_key, "{}", vector.name);
            assert_eq!(
                payload,
                AuthPayload {
                    version: CLIENT_VERSION,
                    unix_secs: u32::try_from(vector.unix).unwrap(),
                    short_id,
                },
                "{}",
                vector.name
            );
            let mut expected_plaintext = vec![1, 8, 2, 0];
            expected_plaintext
                .extend_from_slice(&u32::try_from(vector.unix).unwrap().to_be_bytes());
            expected_plaintext.extend_from_slice(&short_id);
            assert_eq!(
                payload.encode().as_slice(),
                expected_plaintext.as_slice(),
                "{}",
                vector.name
            );

            // Tampering with AAD (outside SessionID) or GCM tag must reject authentication.
            let mut bad_aad = hello_sealed.clone();
            let last = bad_aad.len() - 1;
            bad_aad[last] ^= 0x01;
            assert!(
                open_session_id(&server_priv, &ClientHello::parse(&bad_aad).unwrap()).is_none(),
                "{}: tampered AAD must fail",
                vector.name
            );

            let mut bad_tag = hello_sealed.clone();
            bad_tag[SESSION_ID_OFFSET + SESSION_ID_LEN - 1] ^= 0x01;
            assert!(
                open_session_id(&server_priv, &ClientHello::parse(&bad_tag).unwrap()).is_none(),
                "{}: tampered tag must fail",
                vector.name
            );
        }
    }

    #[test]
    fn production_outbound_hybrid_hello_uses_same_x25519_key_for_share_and_auth() {
        let server_priv = agreement::PrivateKey::generate(&X25519).unwrap();
        let server_pub: [u8; 32] = server_priv
            .compute_public_key()
            .unwrap()
            .as_ref()
            .try_into()
            .unwrap();
        let short_id = [0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0xde, 0xf0];
        let unix = 1_700_000_789;
        let client = super::super::super::RealityClient::new(
            crate::RealityOptions {
                public_key: server_pub,
                short_id,
                support_x25519mlkem768: true,
            },
            Some(crate::ClientFingerprint::Chrome),
            Vec::new(),
            crate::TrustStore::from_parts(Vec::new(), b"", Vec::new()),
            &None,
        )
        .unwrap();
        let name = rustls_pki_types::ServerName::try_from("example.com".to_owned()).unwrap();
        let hello = client.hello(&name, unix).unwrap();
        let expected_auth_key = hello.reality_auth_key().unwrap();

        let parsed = ClientHello::parse(hello.message()).unwrap();
        let standalone = parsed.share(GROUP_X25519).unwrap();
        let hybrid = parsed.share(GROUP_X25519_MLKEM768).unwrap();
        assert_eq!(hybrid.len(), MLKEM768_KEY + X25519_KEY);
        assert_eq!(
            &hybrid[MLKEM768_KEY..],
            standalone,
            "hybrid share tail and standalone X25519 share must carry the same client public key"
        );

        let (auth_key, payload) = open_session_id(&server_priv, &parsed).unwrap();
        assert_eq!(auth_key, expected_auth_key);
        assert_eq!(
            payload,
            AuthPayload {
                version: CLIENT_VERSION,
                unix_secs: u32::try_from(unix).unwrap(),
                short_id,
            }
        );

        // Also authenticate directly from the hybrid share tail to verify the exact same key sealed SessionID.
        let hybrid_auth =
            SessionIdAuth::derive(&server_priv, &hybrid[MLKEM768_KEY..], &parsed.random()).unwrap();
        let mut aad = hello.message().to_vec();
        aad[SESSION_ID_OFFSET..SESSION_ID_OFFSET + SESSION_ID_LEN].fill(0);
        let session_id: &[u8; SESSION_ID_LEN] = parsed.session_id().try_into().unwrap();
        assert_eq!(hybrid_auth.open(session_id, &aad).unwrap(), payload);
        assert_eq!(hybrid_auth.auth_key(), expected_auth_key);
    }

    #[test]
    fn client_hello_parse_refuses_short_or_trailing_input_and_reads_empty_extensions() {
        let refused = [
            &[][..],
            &[CLIENT_HELLO],
            &[CLIENT_HELLO, 0],
            &[CLIENT_HELLO, 0, 0],
            &[2],
            &[2, 0],
            &[2, 0, 0],
            &[2, 0, 0, 0],
            &[CLIENT_HELLO, 0, 0, 10, 3, 3],
        ];
        for message in refused {
            assert!(ClientHello::parse(message).is_none(), "{message:?}");
        }

        // Complete slice > 64 KiB (e.g. 65,534-byte cipher suites) remains accepted by ClientHello::parse.
        let mut large_body = vec![3, 3];
        large_body.extend_from_slice(&[7; 32]);
        large_body.push(0);
        large_body.extend_from_slice(&65_534u16.to_be_bytes());
        large_body.extend(std::iter::repeat_n(0x13u8, 65_534));
        large_body.extend_from_slice(&[1, 0]);
        let mut large_msg = vec![CLIENT_HELLO];
        large_msg.extend_from_slice(&u32::try_from(large_body.len()).unwrap().to_be_bytes()[1..]);
        large_msg.extend_from_slice(&large_body);
        assert!(ClientHello::parse(&large_msg).is_some());

        // Trailing bytes after the extensions block inside the handshake body are refused.
        let mut trailing_after_exts = hello([7; 32], Some(&[]));
        trailing_after_exts.push(0xaa);
        let body_len = trailing_after_exts.len() - 4;
        trailing_after_exts[1..4]
            .copy_from_slice(&u32::try_from(body_len).unwrap().to_be_bytes()[1..]);
        assert!(ClientHello::parse(&trailing_after_exts).is_none());

        // Explicit empty extensions block behaves identically to absent extensions.
        let empty_exts_msg = hello([7; 32], Some(&[]));
        let empty_exts = ClientHello::parse(&empty_exts_msg).unwrap();
        assert!(!empty_exts.names_a_server());
        assert!(empty_exts.auth_share().is_none());

        let non_host_sni = hello([7; 32], Some(&server_name(&[(1, b"other")])));
        let parsed = ClientHello::parse(&non_host_sni).unwrap();
        assert!(!parsed.names_a_server());
    }
}
