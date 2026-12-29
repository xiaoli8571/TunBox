//! The REALITY listener's reads of what a client and `dest` send, as the `client_hello` and
//! `hello_records` fuzz targets drive them.

use std::collections::HashSet;
use std::io;
use std::sync::Arc;
use std::time::Duration;

use aws_lc_rs::agreement::{PrivateKey, X25519};
use concord_common::fuzzing::{Pieces, pieces, runtime};

use super::super::auth::{AuthPayload, SessionIdAuth};
use super::super::hello::{SESSION_ID_LEN, SESSION_ID_OFFSET};
use super::auth::{RealityAuth, RealityReplays};
use super::dest::{DestRead, DestReader, REALITY_SIZE};
use super::hello::ClientHello;
use super::mirror::mirror_client_hello;
use crate::fuzzing::{
    Facts, REALITY_MAX_TIME_DIFF, REALITY_NOW, REALITY_PRIVATE_KEY, REALITY_SERVER_NAME,
    REALITY_SHORT_ID, REALITY_UNKNOWN_SHORT_ID,
};
use crate::record_io::RECORD_HEADER_LEN;

pub(crate) fn facts(message: &[u8]) -> Option<Facts> {
    ClientHello::parse(message).map(|hello| hello.facts())
}

/// Seals `message`'s session ID as a client holding the listener's public key would, sent
/// `skew` seconds off the listener's clock with a short ID the listener knows or not, then has
/// the listener judge it twice. It must let the hello in, with the key it was sealed under,
/// exactly when the hello offers TLS 1.3, names the listener's server, carries a known short ID
/// and, when `checked`, a time within a minute; and never let it in again.
pub(crate) fn authenticates_once(
    message: &[u8],
    checked: bool,
    known: bool,
    skew: i16,
) -> Option<bool> {
    let hello = ClientHello::parse(message)?;
    let share = hello.auth_share()?;
    let private = PrivateKey::from_private_key(&X25519, &REALITY_PRIVATE_KEY).ok()?;
    if hello.session_id().len() != SESSION_ID_LEN {
        return None;
    }
    let auth = SessionIdAuth::derive(&private, share, &hello.random())?;
    let sent = REALITY_NOW.saturating_add_signed(i64::from(skew));
    let short_id = if known {
        REALITY_SHORT_ID
    } else {
        REALITY_UNKNOWN_SHORT_ID
    };
    let id = SESSION_ID_OFFSET..SESSION_ID_OFFSET + SESSION_ID_LEN;
    let mut sealed = message.to_vec();
    sealed
        .get_mut(id.clone())
        .into_iter()
        .for_each(|id| id.fill(0));
    let session_id = auth.seal(AuthPayload::for_client(sent, short_id), &sealed)?;
    if let Some(id) = sealed.get_mut(id) {
        id.copy_from_slice(&session_id);
    }
    let hello = ClientHello::parse(&sealed);
    assert!(hello.is_some(), "the hello stopped parsing once sealed");
    let hello = hello?;

    let max_time_diff = if checked {
        REALITY_MAX_TIME_DIFF
    } else {
        Duration::ZERO
    };
    let listener = RealityAuth::new(
        &REALITY_PRIVATE_KEY,
        HashSet::from([REALITY_SERVER_NAME.to_owned()]),
        HashSet::from([REALITY_SHORT_ID]),
        max_time_diff,
        Arc::new(RealityReplays::default()),
    )
    .ok()?;
    let facts = hello.facts();
    let expected = facts.tls13
        && facts.server_name.as_deref() == Some(REALITY_SERVER_NAME.as_bytes())
        && known
        && (!checked || u64::from(skew.unsigned_abs()) <= REALITY_MAX_TIME_DIFF.as_secs());
    let now = || Duration::from_secs(REALITY_NOW);
    let first = listener.authenticate(&hello, now);
    assert_eq!(
        first.is_some(),
        expected,
        "tls13 {}, name {:?}, known {known}, checked {checked}, skew {skew}",
        facts.tls13,
        facts.server_name
    );
    if let Some(key) = first {
        assert_eq!(key, auth.auth_key(), "let in under another key");
    }
    assert!(
        listener.authenticate(&hello, now).is_none(),
        "a replayed hello was let in"
    );
    Some(expected)
}

/// What reading a client's first flight came to, apart from what was read past it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Mirrored {
    Hello(Vec<u8>),
    NotHello,
    Failed(io::ErrorKind),
}

/// Reads a client's first flight from `bytes` in the pieces `cuts` makes, mirroring it to a
/// `dest` that must get exactly the bytes taken from the client.
pub(crate) fn mirror(bytes: &[u8], cuts: &[usize]) -> Mirrored {
    let Ok(runtime) = runtime() else {
        return Mirrored::NotHello;
    };
    let mut client = Pieces::new(bytes, cuts);
    let mut dest = Vec::new();
    let mirrored = runtime.block_on(mirror_client_hello(&mut client, &mut dest));
    assert_eq!(
        Some(dest.as_slice()),
        bytes.get(..client.read()),
        "dest was not sent what the client sent"
    );
    match mirrored {
        Ok(Some(hello)) => {
            assert!(
                dest.ends_with(&hello.rest),
                "the rest is not what came last"
            );
            Mirrored::Hello(hello.message)
        }
        Ok(None) => Mirrored::NotHello,
        Err(err) => Mirrored::Failed(err.kind()),
    }
}

/// Feeds `bytes` to a reader of `dest`'s answer in the pieces `cuts` makes, each read at most
/// as long as the listener's. A ServerHello it takes is the first record it measured, and what
/// it refuses before taking one is every byte it was given, to replay to the client.
pub(crate) fn dest_reads(bytes: &[u8], cuts: &[usize]) {
    let mut reader = DestReader::default();
    let mut pushed = Vec::new();
    for read in pieces(bytes, cuts)
        .into_iter()
        .flat_map(|piece| piece.chunks(REALITY_SIZE))
    {
        pushed.extend_from_slice(read);
        match reader.push(read) {
            DestRead::More => {}
            DestRead::Ready => {
                let hello = reader.server_hello();
                assert!(hello.is_some(), "ready without a ServerHello");
                let first = reader.lengths().first().copied();
                assert_eq!(first, hello.map(|h| RECORD_HEADER_LEN + h.len()));
                return;
            }
            DestRead::Refused(saved) => {
                match saved {
                    Some(saved) => assert_eq!(saved, pushed, "the replay is not what dest sent"),
                    None => assert!(reader.server_hello().is_some()),
                }
                return;
            }
        }
    }
}

/// A `dest` answer the reader takes: a ServerHello, a ChangeCipherSpec and one coalesced record.
#[cfg(test)]
pub(crate) fn dest_flight() -> Vec<u8> {
    use super::testing::{record, server_hello};
    use crate::fingerprints::GROUP_X25519;
    use crate::tls13::schedule::{CT_APPLICATION_DATA, CT_CHANGE_CIPHER_SPEC, CT_HANDSHAKE};

    let mut flight = record(CT_HANDSHAKE, &server_hello(0x1301, GROUP_X25519, 32, true));
    flight.extend(record(CT_CHANGE_CIPHER_SPEC, &[1]));
    flight.extend(record(CT_APPLICATION_DATA, &[0x17; 600]));
    flight
}
