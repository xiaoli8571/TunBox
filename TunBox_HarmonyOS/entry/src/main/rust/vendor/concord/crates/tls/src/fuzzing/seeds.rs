//! The seed corpora `client_hello` and `hello_records` start from: hellos the browser
//! fingerprints build, sealed for REALITY or not, and the records that carry them.
//! `CONCORD_BLESS=1` rewrites them.

use concord_common::fuzzing::encode_marks;
use rand::SeedableRng;
use rand::rngs::StdRng;

use super::hello::{judge, read_flight};
use crate::fingerprints::{ClientFingerprint, Tls13Fingerprint};
use crate::reality::hello::{HelloAlpn, HelloParams, build_client_hello_with};
use crate::reality::server::fuzzing::{Mirrored, dest_flight};
use crate::reality::server::testing::record;
use crate::tls13::schedule::{CT_ALERT, CT_APPLICATION_DATA, CT_HANDSHAKE};

fn browser_hello(fingerprint: ClientFingerprint, seed: u64) -> Vec<u8> {
    let random = [0x5a; 32];
    let mut x25519 = [0; 32];
    x25519[0] = 9;
    let params = HelloParams {
        server_name: Some("example.com"),
        alpn: HelloAlpn::Standard(&[]),
        random: &random,
        x25519_public: &x25519,
        hybrid_x25519_public: None,
        mlkem_encapsulation_key: None,
    };
    let spec = Tls13Fingerprint::new(fingerprint.spec().unwrap()).unwrap();
    let mut p256 = || {
        let mut point = vec![4; 65];
        point[1] = 0x6b;
        Ok(point)
    };
    build_client_hello_with(spec, &params, &mut StdRng::seed_from_u64(seed), &mut p256).unwrap()
}

fn judged(flags: u8, skew: i16, flip: u16, message: &[u8]) -> Vec<u8> {
    let mut out = vec![flags];
    out.extend_from_slice(&skew.to_be_bytes());
    out.extend_from_slice(&flip.to_be_bytes());
    out.extend_from_slice(message);
    out
}

fn client_hello_seeds() -> Vec<(&'static str, Vec<u8>, Option<bool>)> {
    let chrome = browser_hello(ClientFingerprint::Chrome, 1);
    let firefox = browser_hello(ClientFingerprint::Firefox, 2);
    let safari = browser_hello(ClientFingerprint::Safari, 3);
    let bare = {
        let mut body = vec![3, 3];
        body.extend_from_slice(&[0x11; 32]);
        body.extend_from_slice(&[0, 0, 2, 0x13, 0x01, 1, 0]);
        let mut message = vec![1, 0, 0, body.len() as u8];
        message.extend_from_slice(&body);
        message
    };
    vec![
        ("chrome_let_in", judged(3, 0, 200, &chrome), Some(true)),
        (
            "chrome_unchecked_time",
            judged(2, -30_000, 5, &chrome),
            Some(true),
        ),
        ("firefox_late", judged(3, 3_600, 300, &firefox), Some(false)),
        (
            "safari_unknown_short_id",
            judged(1, 10, 40, &safari),
            Some(false),
        ),
        ("bare_no_extensions", judged(3, 0, 0, &bare), None),
    ]
}

fn flight(marks: &[u16], bytes: &[u8]) -> Vec<u8> {
    let mut out = encode_marks(marks);
    out.extend_from_slice(bytes);
    out
}

/// A seed, with what REALITY and JLS must read of it.
type FlightSeed = (&'static str, Vec<u8>, Mirrored, Option<Vec<u8>>);

fn hello_records_seeds() -> Vec<FlightSeed> {
    let hello = browser_hello(ClientFingerprint::Chrome, 4);
    let one = record(CT_HANDSHAKE, &hello);
    let mut split = record(CT_HANDSHAKE, &hello[..100]);
    split.extend(record(CT_HANDSHAKE, &hello[100..]));
    let mut alert_first = record(CT_ALERT, &[1, 112]);
    alert_first.extend_from_slice(&one);
    let mut trailing = one.clone();
    trailing.extend(record(CT_APPLICATION_DATA, &[0x17; 40]));
    let found = || Mirrored::Hello(hello.clone());
    vec![
        (
            "one_record",
            flight(&[], &one),
            found(),
            Some(hello.clone()),
        ),
        (
            "two_records_cut",
            flight(&[3, 50, 120], &split),
            found(),
            Some(hello.clone()),
        ),
        ("alert_first", flight(&[7], &alert_first), found(), None),
        (
            "trailing_data",
            flight(&[200], &trailing),
            found(),
            Some(hello.clone()),
        ),
        (
            "dest_flight",
            flight(&[5, 60], &dest_flight()),
            Mirrored::NotHello,
            None,
        ),
    ]
}

#[test]
fn client_hello_seeds_are_current_and_reach_their_point() {
    let seeds = client_hello_seeds();
    for (name, bytes, let_in) in &seeds {
        assert_eq!(judge(bytes), *let_in, "{name}");
    }
    concord_test_support::fuzz_seeds::check(
        "client_hello",
        seeds.into_iter().map(|(name, bytes, _)| (name, bytes)),
    );
}

#[test]
fn hello_records_seeds_are_current_and_reach_their_point() {
    let seeds = hello_records_seeds();
    for (name, bytes, by_reality, by_jls) in &seeds {
        assert_eq!(
            read_flight(bytes),
            (by_reality.clone(), by_jls.clone()),
            "{name}"
        );
    }
    concord_test_support::fuzz_seeds::check(
        "hello_records",
        seeds.into_iter().map(|(name, bytes, _, _)| (name, bytes)),
    );
}
