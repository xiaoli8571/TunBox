use std::borrow::Cow;

use concord_common::tls_wire::{
    HANDSHAKE_HEADER_LEN as TLS_HANDSHAKE_HEADER_LEN, HANDSHAKE_TYPE_CLIENT_HELLO, HandshakeHeader,
    MAX_TLS_PLAINTEXT as MAX_PLAINTEXT, RECORD_HEADER_LEN as TLS_RECORD_HEADER_LEN,
    RECORD_TYPE_HANDSHAKE, RecordHeader, SniffClientHelloError, sniff_client_hello_sni,
};

use super::dispatcher::DataSniffer;
use super::error::SniffError;

pub(super) const RECORD_HEADER_LEN: usize = TLS_RECORD_HEADER_LEN;
pub(super) const HANDSHAKE_HEADER_LEN: usize = TLS_HANDSHAKE_HEADER_LEN;

pub(super) struct TlsSniffer;

impl DataSniffer for TlsSniffer {
    fn sniff(&self, data: &[u8]) -> Result<String, SniffError> {
        sniff_tls(data)
    }
}

/// Returns the server name as soon as its field is complete in a ClientHello
/// prefix that starts with the four-byte handshake header.
pub(super) fn read_client_hello(data: &[u8]) -> Result<String, SniffError> {
    match sniff_client_hello_sni(data) {
        Ok(name) => Ok(String::from_utf8_lossy(name).into_owned()),
        Err(SniffClientHelloError::NeedAtLeast(n)) => Err(SniffError::NeedAtLeast(n)),
        Err(SniffClientHelloError::NotClientHello) => Err(SniffError::NotClientHello),
        Err(SniffClientHelloError::NoServerName) => Err(SniffError::NotTls),
    }
}

pub(super) fn client_hello_size(data: &[u8]) -> Result<usize, SniffError> {
    let Ok((header, _)) = HandshakeHeader::parse(data) else {
        return Err(SniffError::NoClue);
    };
    if header.handshake_type != HANDSHAKE_TYPE_CLIENT_HELLO {
        return Err(SniffError::NotClientHello);
    }
    Ok(header.total_len())
}

/// Walks TLS records, joining their payloads, until the ClientHello yields a
/// server name or a verdict. Only a ClientHello split across records copies.
pub(super) fn sniff_tls(b: &[u8]) -> Result<String, SniffError> {
    let mut client_hello: Cow<'_, [u8]> = Cow::Borrowed(&[]);
    let mut wire_offset = 0usize;
    let mut hello_need = 1usize;

    loop {
        let rest = b.get(wire_offset..).unwrap_or_default();
        let Ok((record, payload_and_more)) = RecordHeader::parse(rest) else {
            return Err(SniffError::NeedAtLeast(wire_offset + RECORD_HEADER_LEN));
        };
        if record.content_type != RECORD_TYPE_HANDSHAKE || record.major_version != 3 {
            return Err(SniffError::NotTls);
        }

        let record_len = record.length;
        if record_len > MAX_PLAINTEXT {
            return Err(SniffError::NotTls);
        }
        if record_len == 0 {
            return Err(SniffError::NotClientHello);
        }

        let payload_offset = wire_offset + RECORD_HEADER_LEN;
        let record_end = payload_offset + record_len;
        let payload_end = b.len().min(record_end);
        let payload = payload_and_more
            .get(..payload_end - payload_offset)
            .unwrap_or_default();
        if wire_offset == 0 {
            client_hello = Cow::Borrowed(payload);
        } else {
            client_hello.to_mut().extend_from_slice(payload);
        }

        if client_hello.len() >= hello_need {
            hello_need = match read_client_hello(&client_hello) {
                Ok(domain) => return Ok(domain),
                Err(SniffError::NeedAtLeast(length)) => length,
                Err(err) => return Err(err),
            };
        }

        if payload_end < record_end {
            // Translate the required ClientHello prefix back to a wire offset,
            // stopping at this record's boundary.
            let missing = hello_need
                .saturating_sub(client_hello.len())
                .min(record_end - payload_end);
            return Err(SniffError::NeedAtLeast(payload_end + missing));
        }
        wire_offset = record_end;
    }
}

#[cfg(test)]
#[path = "tls_tests.rs"]
mod tests;
