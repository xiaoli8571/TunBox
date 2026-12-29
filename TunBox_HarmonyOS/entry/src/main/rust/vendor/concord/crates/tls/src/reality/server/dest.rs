use std::io;

use super::server_hello::ServerHelloMsg;
use crate::fingerprints::{GROUP_X25519, GROUP_X25519_MLKEM768};
use crate::record_io::RECORD_HEADER_LEN as HEADER;
use crate::tls13::schedule::{CT_APPLICATION_DATA, CT_CHANGE_CIPHER_SPEC, CT_HANDSHAKE, Suite};
use crate::tls13::share::MLKEM768_CIPHERTEXT_LEN;
use crate::tls13::share::X25519_KEY;
use crate::tls13::wire::Cursor;
use crate::tls13::wire::{HS_SERVER_HELLO, TLS12, TLS13};

/// `reality.go:72`: the most of `dest`'s answer kept before it is measured, the longest
/// record taken from it, and what Go reads of it at a time.
pub(crate) const REALITY_SIZE: usize = 16384;
const CCS_RECORD: usize = 6;
const COALESCED: usize = 512;
const RECORDS: usize = 7;

/// `dest`'s answer, read record by record as `reality.go:455-530` reads it, for the lengths
/// the server's own flight takes on.
#[derive(Default)]
pub(crate) struct DestReader {
    saved: Vec<u8>,
    at: usize,
    pending: usize,
    lengths: [usize; RECORDS],
    server_hello: Option<Vec<u8>>,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum DestRead {
    More,
    Ready,
    Refused(Option<Vec<u8>>),
}

impl DestReader {
    /// One read of at most [`REALITY_SIZE`] (`reality.go:456`); none after `Ready` or `Refused`.
    pub(crate) fn push(&mut self, bytes: &[u8]) -> DestRead {
        self.saved.extend_from_slice(bytes);
        if self.unparsed().len() > REALITY_SIZE {
            return self.refuse();
        }
        for index in 0..RECORDS {
            if self.lengths.get(index).is_some_and(|len| *len != 0) {
                continue;
            }
            let rest = self.saved.get(self.at..).unwrap_or_default();
            if index == RECORDS - 1 && rest.is_empty() {
                return DestRead::Ready;
            }
            if self.pending == 0 && rest.len() > HEADER {
                let Some(len) = record_len(index, rest) else {
                    return self.refuse();
                };
                self.pending = HEADER + len;
            }
            let pending = self.pending;
            if pending > REALITY_SIZE || (index == 1 && pending != 0 && pending != CCS_RECORD) {
                return self.refuse();
            }
            if (index == 2 && pending > COALESCED) || (index == RECORDS - 1 && pending != 0) {
                self.set(index, pending);
                return DestRead::Ready;
            }
            if pending == 0 || rest.len() < pending {
                return DestRead::More;
            }
            if index == 0 {
                let Some(message) = rest.get(HEADER..pending).filter(|m| usable(m)) else {
                    return self.refuse();
                };
                self.server_hello = Some(message.to_vec());
            }
            self.set(index, pending);
            self.at += pending;
            self.pending = 0;
        }
        DestRead::Ready
    }

    fn unparsed(&self) -> &[u8] {
        self.saved.get(self.at..).unwrap_or_default()
    }

    fn set(&mut self, index: usize, len: usize) {
        if let Some(slot) = self.lengths.get_mut(index) {
            *slot = len;
        }
    }

    fn refuse(&mut self) -> DestRead {
        DestRead::Refused(self.saved())
    }

    /// Takes the bytes to replay when no ServerHello was accepted (`reality.go:563-572`).
    fn saved(&mut self) -> Option<Vec<u8>> {
        self.server_hello
            .is_none()
            .then(|| std::mem::take(&mut self.saved))
    }

    pub(crate) fn server_hello(&self) -> Option<&[u8]> {
        self.server_hello.as_deref()
    }

    /// `hc.handshakeLen` (`conn.go:540-578`); zero for a record `dest` did not send apart.
    pub(crate) fn lengths(&self) -> [usize; RECORDS] {
        self.lengths
    }

    /// Whether `dest` sent its flight in one record of more than 512 bytes (`reality.go:504-507`).
    pub(crate) fn coalesced(&self) -> bool {
        self.lengths[3] == 0
    }

    /// What is left of the record the reading stopped in, which `reality.go:540-542`
    /// reads off `dest` before it goes on.
    pub(crate) fn owed(&self) -> usize {
        self.pending.saturating_sub(self.unparsed().len())
    }
}

fn record_len(index: usize, rest: &[u8]) -> Option<usize> {
    let mut header = Cursor::new(rest);
    let kind = header.u8().ok()?;
    let version = header.u16().ok()?;
    let len = usize::from(header.u16().ok()?);
    let first = header.u8().ok()?;
    let expected = match index {
        0 => kind == CT_HANDSHAKE && first == HS_SERVER_HELLO,
        1 => kind == CT_CHANGE_CIPHER_SPEC && first == 1,
        _ => kind == CT_APPLICATION_DATA,
    };
    (version == TLS12 && expected).then_some(len)
}

/// `reality.go:517-525`.
fn usable(message: &[u8]) -> bool {
    let Some(hello) = ServerHelloMsg::unmarshal(message) else {
        return false;
    };
    let share = match hello.share_group {
        GROUP_X25519 => X25519_KEY,
        GROUP_X25519_MLKEM768 => MLKEM768_CIPHERTEXT_LEN + X25519_KEY,
        _ => return false,
    };
    hello.vers == TLS12
        && hello.supported_version == TLS13
        && Suite::from_id(hello.cipher_suite).is_some()
        && hello.share.len() == share
}

pub(super) fn dest_gone() -> io::Error {
    io::Error::new(io::ErrorKind::UnexpectedEof, "REALITY: dest closed")
}

#[cfg(test)]
mod tests {
    use super::super::testing::{record, server_hello};
    use super::*;

    fn good_hello() -> Vec<u8> {
        server_hello(0x1301, GROUP_X25519, X25519_KEY, true)
    }

    fn opening() -> Vec<u8> {
        [
            record(CT_HANDSHAKE, &good_hello()),
            record(CT_CHANGE_CIPHER_SPEC, &[1]),
        ]
        .concat()
    }

    fn encrypted(len: usize) -> Vec<u8> {
        record(CT_APPLICATION_DATA, &vec![0; len])
    }

    fn flight() -> Vec<u8> {
        [40, 400, 90, 53].map(encrypted).concat()
    }

    #[test]
    fn the_lengths_of_dests_records_are_read_as_they_come() {
        let wire = [opening(), flight()].concat();
        let mut reader = DestReader::default();
        for (at, byte) in wire.iter().enumerate() {
            let wanted = if at + 1 == wire.len() {
                DestRead::Ready
            } else {
                DestRead::More
            };
            assert_eq!(reader.push(&[*byte]), wanted, "byte {at}");
        }
        let hello = good_hello();
        assert_eq!(
            reader.lengths(),
            [hello.len() + HEADER, CCS_RECORD, 45, 405, 95, 58, 0]
        );
        assert_eq!(reader.owed(), 0);
        assert_eq!(reader.server_hello(), Some(hello.as_slice()));
    }

    #[test]
    fn a_record_that_came_with_the_finished_is_measured_from_its_header() {
        let ticket = encrypted(200);
        let wire = [opening(), flight(), ticket[..20].to_vec()].concat();
        let mut reader = DestReader::default();
        assert_eq!(reader.push(&wire), DestRead::Ready);
        assert_eq!(reader.lengths()[6], 205);
        assert_eq!(reader.owed(), 205 - 20);
    }

    #[test]
    fn a_flight_in_one_record_stops_at_that_record() {
        let mut reader = DestReader::default();
        let coalesced = encrypted(3000);
        let head = coalesced.get(..10).unwrap();
        assert_eq!(
            reader.push(&[opening(), head.to_vec()].concat()),
            DestRead::Ready
        );
        assert_eq!(reader.lengths()[2..], [3005, 0, 0, 0, 0]);
        assert_eq!(reader.owed(), 3005 - 10);
    }

    #[test]
    fn a_flight_with_nothing_after_its_finished_is_ready_at_once() {
        let whole = [opening(), flight()].concat();
        assert_eq!(DestReader::default().push(&whole), DestRead::Ready);
        let mut started = DestReader::default();
        assert_eq!(
            started.push(&[whole, vec![23, 3, 3]].concat()),
            DestRead::More
        );
    }

    #[test]
    fn an_answer_the_server_cannot_take_on_is_refused() {
        let hello = |hello: Vec<u8>| record(CT_HANDSHAKE, &hello);
        let before_hello = [
            hello(server_hello(0x1301, GROUP_X25519, X25519_KEY, false)),
            hello(server_hello(0x1301, 23, 65, true)),
            hello(server_hello(0x1301, GROUP_X25519, 31, true)),
            hello(server_hello(0x00ff, GROUP_X25519, X25519_KEY, true)),
            hello([good_hello(), vec![0]].concat()),
            record(CT_APPLICATION_DATA, &good_hello()),
            vec![CT_HANDSHAKE, 3, 3, 0xff, 0xff, HS_SERVER_HELLO],
            b"HTTP/1.1 400 Bad Request\r\n".to_vec(),
        ];
        for wire in before_hello {
            let mut reader = DestReader::default();
            assert_eq!(reader.push(&wire), DestRead::Refused(Some(wire)));
        }
        let after_hello = [
            record(CT_CHANGE_CIPHER_SPEC, &[1, 1]),
            [
                record(CT_CHANGE_CIPHER_SPEC, &[1]),
                record(CT_HANDSHAKE, &[0; 40]),
            ]
            .concat(),
        ];
        for tail in after_hello {
            let mut reader = DestReader::default();
            let wire = [record(CT_HANDSHAKE, &good_hello()), tail].concat();
            assert_eq!(reader.push(&wire), DestRead::Refused(None));
        }
    }

    #[test]
    fn the_edges_are_drawn_where_go_draws_them() {
        let mut measured = DestReader::default();
        assert_eq!(
            measured.push(&[opening(), encrypted(507)].concat()),
            DestRead::More
        );
        assert_eq!(measured.lengths()[2], 512);
        let head = |len: usize| encrypted(len)[..6].to_vec();
        for (len, wanted) in [
            (508, DestRead::Ready),
            (16379, DestRead::Ready),
            (16380, DestRead::Refused(None)),
        ] {
            let mut reader = DestReader::default();
            assert_eq!(
                reader.push(&[opening(), head(len)].concat()),
                wanted,
                "{len}"
            );
        }
        let hybrid = server_hello(
            0x1301,
            GROUP_X25519_MLKEM768,
            MLKEM768_CIPHERTEXT_LEN + X25519_KEY,
            true,
        );
        let mut reader = DestReader::default();
        let wire = [
            record(CT_HANDSHAKE, &hybrid),
            record(CT_CHANGE_CIPHER_SPEC, &[1]),
        ];
        assert_eq!(reader.push(&wire.concat()), DestRead::More);
        assert_eq!(reader.server_hello(), Some(hybrid.as_slice()));
    }

    #[test]
    fn a_record_go_would_not_measure_is_refused() {
        let mut old = good_hello();
        old[4..6].copy_from_slice(&[3, 1]);
        let mut reader = DestReader::default();
        let wire = record(CT_HANDSHAKE, &old);
        assert_eq!(reader.push(&wire), DestRead::Refused(Some(wire)));
        let mut tls10 = encrypted(40);
        tls10[2] = 1;
        for tail in [
            record(CT_CHANGE_CIPHER_SPEC, &[2]),
            [record(CT_CHANGE_CIPHER_SPEC, &[1]), tls10].concat(),
        ] {
            let mut reader = DestReader::default();
            let wire = [record(CT_HANDSHAKE, &good_hello()), tail].concat();
            assert_eq!(reader.push(&wire), DestRead::Refused(None));
        }
    }

    #[test]
    fn what_is_not_yet_measured_is_held_to_gos_limit() {
        let certificate = encrypted(16000);
        let ticket = encrypted(10000);
        let first = [opening(), encrypted(40), certificate[..10000].to_vec()].concat();
        let second = [
            certificate[10000..].to_vec(),
            encrypted(90),
            encrypted(53),
            ticket[..10000].to_vec(),
        ]
        .concat();
        assert!(second.len() <= REALITY_SIZE);
        let mut reader = DestReader::default();
        assert_eq!(reader.push(&first), DestRead::More);
        assert_eq!(reader.push(&second), DestRead::Refused(None));
    }
}
