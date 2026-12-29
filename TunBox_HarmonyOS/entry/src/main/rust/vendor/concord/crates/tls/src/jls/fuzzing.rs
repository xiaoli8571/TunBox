//! The JLS listener's reads of what a client sends first, as the `client_hello` and
//! `hello_records` fuzz targets drive them.

use concord_common::fuzzing::{Pieces, runtime};

use super::JlsAuth;
use super::hello::{ParsedClientHello, ReadHello, read_client_hello};
use crate::fuzzing::Facts;
use crate::record_io::RECORD_HEADER_LEN;

/// Where a ClientHello message carries its random, which JLS authentication replaces.
const RANDOM: std::ops::Range<usize> = 6..38;

pub(crate) fn facts(message: &[u8]) -> Option<Facts> {
    let hello = ParsedClientHello::parse(message)?;
    Some(Facts {
        random: hello.random,
        session_id: hello.session_id.to_vec(),
        server_name: hello.server_name.map(String::into_bytes),
        tls13: hello.offers_tls13,
        shares: hello
            .key_shares
            .iter()
            .map(|&(group, share)| (group, share.to_vec()))
            .collect(),
    })
}

/// Seals `message`'s random as a JLS client does, its PSK binders zeroed, then checks the
/// seal: it must verify with the binders back in place, and no longer once the byte `flip`
/// picks, outside the random and the binders, is changed.
pub(crate) fn seal_binds_hello(message: &[u8], flip: u16) {
    let Some(hello) = ParsedClientHello::parse(message) else {
        return;
    };
    let binders = hello.psk_binder_ranges;
    let auth = JlsAuth {
        username: "user".to_owned(),
        password: "password".to_owned(),
    };
    let mut sealed = message.to_vec();
    for range in &binders {
        sealed
            .get_mut(range.clone())
            .into_iter()
            .for_each(|b| b.fill(0));
    }
    if auth.seal(&mut sealed).is_err() {
        return;
    }
    for range in &binders {
        if let (Some(to), Some(from)) = (sealed.get_mut(range.clone()), message.get(range.clone()))
        {
            to.copy_from_slice(from);
        }
    }
    assert!(
        auth.verify_client_hello(&sealed, &binders).unwrap_or(false),
        "a sealed hello did not verify"
    );

    let at = usize::from(flip) % sealed.len();
    if RANDOM.contains(&at) || binders.iter().any(|range| range.contains(&at)) {
        return;
    }
    if let Some(byte) = sealed.get_mut(at) {
        *byte ^= 1;
    }
    assert!(
        !auth.verify_client_hello(&sealed, &binders).unwrap_or(false),
        "the hello still verified with byte {at} changed"
    );
}

/// Reads a client's first flight from `bytes` in the pieces `cuts` makes. What it records is
/// exactly what it read, and a ClientHello it finds is the payloads of the records before
/// what it read past them.
pub(crate) fn read_hello(bytes: &[u8], cuts: &[usize]) -> Option<Vec<u8>> {
    let runtime = runtime().ok()?;
    let mut client = Pieces::new(bytes, cuts);
    let read = runtime.block_on(read_client_hello(&mut client)).ok()?;
    let taken = bytes.get(..client.read());
    match read {
        ReadHello::NotHello { recorded } => {
            assert_eq!(
                Some(recorded.as_slice()),
                taken,
                "recorded is not what was read"
            );
            None
        }
        ReadHello::ClientHello {
            message,
            recorded,
            rest,
        } => {
            assert_eq!(
                Some(recorded.as_slice()),
                taken,
                "recorded is not what was read"
            );
            let records = recorded
                .len()
                .checked_sub(rest.len())
                .and_then(|end| recorded.get(..end));
            assert_eq!(records.map(payloads), Some(message.clone()));
            Some(message)
        }
    }
}

fn payloads(mut records: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    while let Some((header, rest)) = records.split_at_checked(RECORD_HEADER_LEN) {
        let &[_, _, _, hi, lo] = header else {
            break;
        };
        let len = usize::from(u16::from_be_bytes([hi, lo]));
        let (payload, after) = rest.split_at(len.min(rest.len()));
        out.extend_from_slice(payload);
        records = after;
    }
    out
}
