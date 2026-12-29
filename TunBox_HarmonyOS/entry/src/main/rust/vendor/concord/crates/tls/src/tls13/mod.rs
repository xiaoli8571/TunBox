//! Shared TLS 1.3 handshake primitives (key schedule, wire cursor, key-share agreement,
//! server flight encoding, and client Finished verification) reused by REALITY and JLS.

pub(crate) mod finish;
pub(crate) mod flight;
pub(crate) mod schedule;
pub(crate) mod share;
pub(crate) mod stream;
pub(crate) mod wire;
