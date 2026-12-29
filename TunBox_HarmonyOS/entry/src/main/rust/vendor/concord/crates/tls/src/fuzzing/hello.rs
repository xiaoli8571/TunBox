use concord_common::fuzzing::{Input, cuts};
use concord_common::tls_wire::sniff_client_hello_sni;

use crate::jls::fuzzing as jls;
use crate::reality::server::fuzzing as reality;

/// Reads a flag byte, a clock skew and a byte position, then takes the rest as one ClientHello
/// message. The SNI sniffer and the REALITY and JLS listeners each parse it: the two listeners,
/// when both accept it, agree on what they read, and the sniffer finds the name REALITY reads. Then REALITY must let the hello in, once,
/// exactly when it should once sealed for it, and JLS must hold its seal to every byte.
pub fn client_hello(data: &[u8]) {
    judge(data);
}

/// Whether REALITY let the sealed hello in, when it got that far.
pub(super) fn judge(data: &[u8]) -> Option<bool> {
    let mut input = Input::new(data);
    let flags = input.u8();
    let skew = i16::from_be_bytes(input.u16().to_be_bytes());
    let flip = input.u16();
    let message = input.rest();

    let sniffed = sniff_client_hello_sni(message);
    let by_reality = reality::facts(message);
    let by_jls = jls::facts(message);
    if let (Some(by_reality), Some(by_jls)) = (&by_reality, &by_jls) {
        assert_eq!(by_reality, by_jls, "REALITY and JLS read the hello apart");
    }
    if let (Some(by_reality), Ok(name)) = (&by_reality, sniffed) {
        assert_eq!(by_reality.server_name.as_deref(), Some(name));
    }

    jls::seal_binds_hello(message, flip);
    reality::authenticates_once(message, flags & 1 != 0, flags & 2 != 0, skew)
}

/// Reads a count of cut marks and the marks, then takes the rest as what a client sends first.
/// The REALITY and JLS listeners must each come to the same reading of it whatever pieces it
/// arrives in; REALITY's reader of `dest` is fed the same bytes as `dest`'s answer.
pub fn hello_records(data: &[u8]) {
    read_flight(data);
}

/// What REALITY and JLS read of the flight.
pub(super) fn read_flight(data: &[u8]) -> (reality::Mirrored, Option<Vec<u8>>) {
    let mut input = Input::new(data);
    let marks = input.marks();
    let bytes = input.rest();
    let cuts = cuts(&marks, bytes.len());

    let whole = reality::mirror(bytes, &[]);
    let in_pieces = reality::mirror(bytes, &cuts);
    assert_eq!(
        in_pieces, whole,
        "REALITY read the flight apart cut at {cuts:?}"
    );

    let by_jls = jls::read_hello(bytes, &[]);
    let in_pieces = jls::read_hello(bytes, &cuts);
    assert_eq!(
        in_pieces, by_jls,
        "JLS read the flight apart cut at {cuts:?}"
    );

    reality::dest_reads(bytes, &cuts);
    (whole, by_jls)
}
