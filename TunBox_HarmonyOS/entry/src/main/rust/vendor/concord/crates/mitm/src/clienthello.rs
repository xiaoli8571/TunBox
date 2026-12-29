use std::io;

use bytes::Bytes;
use concord_common::BoxStream;
use concord_common::stream::PeekedStream;
use concord_common::tls_wire::{
    ClientHelloView, EXT_SERVER_NAME as EXTENSION_SERVER_NAME, HANDSHAKE_TYPE_CLIENT_HELLO,
    HandshakeHeader, MAX_TLS_PLAINTEXT, RECORD_HEADER_LEN,
    RECORD_TYPE_HANDSHAKE as TLS_RECORD_TYPE_HANDSHAKE, RecordHeader, SNI_HOST_NAME,
    ServerNameEntries, split_vec16,
};
use tokio::io::AsyncReadExt;

use crate::body_pool::{BodyLease, reserve_charged};

pub(crate) const RECORD_TYPE_HANDSHAKE: u8 = TLS_RECORD_TYPE_HANDSHAKE;
const MAX_CLIENT_HELLO_LEN: usize = 64 * 1024;
const MAX_SERVER_NAME_LEN: usize = 255;
const EXTENSION_ALPN: u16 = 16;

#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct ClientHello {
    pub server_name: String,
    pub alpn: Alpn,
}

/// What a ClientHello's ALPN list offers of the protocols served here.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum Alpn {
    #[default]
    Unnamed,
    Served,
    Unserved,
}

#[derive(Debug)]
pub(crate) enum HelloError {
    NotClientHello,
    OverBudget,
    Io(io::Error),
}

impl std::fmt::Display for HelloError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            HelloError::NotClientHello => f.write_str("not a TLS ClientHello"),
            HelloError::OverBudget => f.write_str("the MITM memory budget is full"),
            HelloError::Io(err) => err.fmt(f),
        }
    }
}

impl From<io::Error> for HelloError {
    fn from(err: io::Error) -> Self {
        HelloError::Io(err)
    }
}

struct ReadAhead {
    buf: Vec<u8>,
    _lease: BodyLease,
}

impl AsRef<[u8]> for ReadAhead {
    fn as_ref(&self) -> &[u8] {
        &self.buf
    }
}

/// A stream whose first bytes were read to decide what it carries; `buf` is
/// replayed ahead of it when the connection is not taken.
pub(crate) struct Peeker {
    stream: BoxStream,
    pub buf: Vec<u8>,
    /// Covers what a ClientHello grows `buf` to.
    lease: BodyLease,
}

impl Peeker {
    pub fn new(stream: BoxStream, head: Vec<u8>, lease: BodyLease) -> Peeker {
        Peeker {
            stream,
            buf: head,
            lease,
        }
    }

    /// The stream and what was read ahead of it, whose budget returns once that is dropped.
    pub fn into_parts(self) -> (BoxStream, Bytes) {
        let ahead = if self.lease.accounted() == 0 {
            Bytes::from(self.buf)
        } else {
            Bytes::from_owner(ReadAhead {
                buf: self.buf,
                _lease: self.lease,
            })
        };
        (self.stream, ahead)
    }

    /// The stream with what was read ahead of it replayed first.
    pub fn into_replay(self) -> PeekedStream<BoxStream> {
        let (stream, ahead) = self.into_parts();
        PeekedStream::new(ahead, stream)
    }

    /// Reads until `n` bytes are buffered; an end of stream is an error.
    pub async fn fill(&mut self, n: usize) -> io::Result<()> {
        while self.buf.len() < n {
            let mut chunk = [0u8; 4096];
            let want = chunk.len().min(n - self.buf.len()).max(1);
            let read = self
                .stream
                .read(chunk.get_mut(..want).unwrap_or_default())
                .await?;
            if read == 0 {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
            self.buf
                .extend_from_slice(chunk.get(..read).unwrap_or_default());
        }
        Ok(())
    }

    async fn at(&mut self, offset: usize, length: usize) -> Result<&[u8], HelloError> {
        let end = offset + length;
        if end > MAX_CLIENT_HELLO_LEN {
            return Err(HelloError::NotClientHello);
        }
        reserve(&mut self.buf, end, &mut self.lease)?;
        self.fill(end).await?;
        self.buf.get(offset..end).ok_or(HelloError::NotClientHello)
    }
}

/// Grows a ClientHello buffer to hold `need` bytes, charging its capacity first.
fn reserve(buf: &mut Vec<u8>, need: usize, lease: &mut BodyLease) -> Result<(), HelloError> {
    reserve_charged(buf, need, MAX_CLIENT_HELLO_LEN, |target| {
        lease.ensure(target)
    })
    .then_some(())
    .ok_or(HelloError::OverBudget)
}

fn record_payload_len(header: &[u8]) -> Result<usize, HelloError> {
    let (record, _) = RecordHeader::parse(header).map_err(|_| HelloError::NotClientHello)?;
    if record.content_type != RECORD_TYPE_HANDSHAKE
        || record.major_version != 3
        || record.length == 0
        || record.length > MAX_TLS_PLAINTEXT
    {
        return Err(HelloError::NotClientHello);
    }
    Ok(record.length)
}

fn try_parse_message(message: &[u8], served: &[&str]) -> Result<Option<ClientHello>, HelloError> {
    let Ok((header, rest)) = HandshakeHeader::parse(message) else {
        return Ok(None);
    };
    if header.handshake_type != HANDSHAKE_TYPE_CLIENT_HELLO {
        return Err(HelloError::NotClientHello);
    }
    let Some(body) = rest.get(..header.body_len) else {
        return Ok(None);
    };
    parse_client_hello(body, served)
        .map(Some)
        .ok_or(HelloError::NotClientHello)
}

/// Leaves the ClientHello in the buffer, so a connection that is not decrypted
/// still reaches the server whole. It may span several records.
pub(crate) async fn peek_client_hello(
    peeker: &mut Peeker,
    served: &[&str],
) -> Result<ClientHello, HelloError> {
    let first_len = record_payload_len(peeker.at(0, RECORD_HEADER_LEN).await?)?;
    let first = peeker.at(RECORD_HEADER_LEN, first_len).await?;
    if let Some(hello) = try_parse_message(first, served)? {
        return Ok(hello);
    }
    let mut joined = peeker.lease.sibling();
    let mut message = Vec::new();
    let first = peeker
        .buf
        .get(RECORD_HEADER_LEN..RECORD_HEADER_LEN + first_len)
        .ok_or(HelloError::NotClientHello)?;
    reserve(&mut message, first.len(), &mut joined)?;
    message.extend_from_slice(first);
    let mut offset = RECORD_HEADER_LEN + first_len;
    loop {
        let length = record_payload_len(peeker.at(offset, RECORD_HEADER_LEN).await?)?;
        let payload = peeker.at(offset + RECORD_HEADER_LEN, length).await?;
        let joined_len = message.len() + payload.len();
        reserve(&mut message, joined_len, &mut joined)?;
        message.extend_from_slice(payload);
        offset += RECORD_HEADER_LEN + length;
        if let Some(hello) = try_parse_message(&message, served)? {
            return Ok(hello);
        }
    }
}

fn parse_client_hello(body: &[u8], served: &[&str]) -> Option<ClientHello> {
    let view = ClientHelloView::parse_body_exact(body).ok()?;
    let mut hello = ClientHello::default();
    for ext in view.extensions() {
        let (kind, data) = ext.ok()?;
        match kind {
            EXTENSION_SERVER_NAME => {
                for entry in ServerNameEntries::parse_prefix(data).ok()? {
                    let (name_type, name) = entry.ok()?;
                    if name_type == SNI_HOST_NAME {
                        // The copy is charged to nothing, so the name as sent is no longer than a DNS name.
                        if name.len() > MAX_SERVER_NAME_LEN {
                            return None;
                        }
                        hello.server_name = String::from_utf8_lossy(name).into_owned();
                    }
                }
            }
            EXTENSION_ALPN => {
                let mut rest = split_vec16(data).ok()?.0;
                while let Some((&len, tail)) = rest.split_first() {
                    let (proto, next) = tail.split_at_checked(usize::from(len))?;
                    if served.iter().any(|known| known.as_bytes() == proto) {
                        hello.alpn = Alpn::Served;
                    } else if hello.alpn == Alpn::Unnamed {
                        hello.alpn = Alpn::Unserved;
                    }
                    rest = next;
                }
            }
            _ => {}
        }
    }
    Some(hello)
}

#[cfg(test)]
mod tests {
    use tokio::io::AsyncReadExt;
    use tokio::io::{AsyncWriteExt, duplex};

    use super::*;
    use crate::engine::{ALPN_H2, ALPN_HTTP1};

    fn hello_body(server_name: &str, protocols: &[&str]) -> Vec<u8> {
        let mut extensions = Vec::new();
        if !server_name.is_empty() {
            let name = server_name.as_bytes();
            let mut entry = vec![0u8];
            entry.extend((name.len() as u16).to_be_bytes());
            entry.extend(name);
            let mut list = (entry.len() as u16).to_be_bytes().to_vec();
            list.extend(entry);
            extensions.extend(EXTENSION_SERVER_NAME.to_be_bytes());
            extensions.extend((list.len() as u16).to_be_bytes());
            extensions.extend(list);
        }
        if !protocols.is_empty() {
            let mut list = Vec::new();
            for protocol in protocols {
                list.push(protocol.len() as u8);
                list.extend(protocol.as_bytes());
            }
            let mut data = (list.len() as u16).to_be_bytes().to_vec();
            data.extend(list);
            extensions.extend(EXTENSION_ALPN.to_be_bytes());
            extensions.extend((data.len() as u16).to_be_bytes());
            extensions.extend(data);
        }
        let mut body = vec![3, 3];
        body.extend([0u8; 32]);
        body.push(0);
        body.extend([0, 2, 0x13, 0x01]);
        body.extend([1, 0]);
        body.extend((extensions.len() as u16).to_be_bytes());
        body.extend(extensions);
        body
    }

    fn handshake(body: &[u8]) -> Vec<u8> {
        let mut out = vec![HANDSHAKE_TYPE_CLIENT_HELLO];
        out.extend(&(body.len() as u32).to_be_bytes()[1..]);
        out.extend(body);
        out
    }

    fn record(payload: &[u8]) -> Vec<u8> {
        let mut out = vec![RECORD_TYPE_HANDSHAKE, 3, 1];
        out.extend((payload.len() as u16).to_be_bytes());
        out.extend(payload);
        out
    }

    const SERVED: &[&str] = &[ALPN_H2, ALPN_HTTP1];

    fn lease() -> BodyLease {
        BodyLease::empty(crate::body_pool::BodyPool::new(1 << 20))
    }

    async fn peek(wire: Vec<u8>) -> (Result<ClientHello, HelloError>, Peeker) {
        let (mut far, near) = duplex(1 << 18);
        far.write_all(&wire).await.unwrap();
        let mut peeker = Peeker::new(Box::new(near), Vec::new(), lease());
        let result = peek_client_hello(&mut peeker, SERVED).await;
        (result, peeker)
    }

    #[tokio::test]
    async fn reads_the_name_and_protocols_across_records() {
        let message = handshake(&hello_body("split.example.test", &["http/1.1"]));
        let one = record(&message);
        let split = [
            record(message.get(..10).unwrap()),
            record(message.get(10..).unwrap()),
        ]
        .concat();
        let tiny_first = [
            record(message.get(..2).unwrap()),
            record(message.get(2..).unwrap()),
        ]
        .concat();
        for (name, wire) in [
            ("one record", one),
            ("two records", split),
            ("tiny first record", tiny_first),
        ] {
            let (hello, peeker) = peek(wire.clone()).await;
            let hello = hello.unwrap_or_else(|e| panic!("{name}: {e}"));
            assert_eq!(hello.server_name, "split.example.test", "{name}");
            assert_eq!(hello.alpn, Alpn::Served, "{name}");
            assert_eq!(peeker.buf, wire, "{name}: the hello stays buffered");
        }
    }

    #[tokio::test]
    async fn a_hello_without_extensions_has_no_name() {
        let mut body = hello_body("", &[]);
        body.truncate(body.len() - 2);
        let (hello, _) = peek(record(&handshake(&body))).await;
        assert_eq!(hello.unwrap(), ClientHello::default());
    }

    #[tokio::test]
    async fn anything_else_is_not_a_hello() {
        for wire in [
            b"GET / HTTP/1.1\r\n\r\n".to_vec(),
            record(&[2, 0, 0, 0]),
            vec![22, 3, 1, 0, 0],
        ] {
            let (result, _) = peek(wire).await;
            assert!(matches!(result, Err(HelloError::NotClientHello)));
        }
    }

    #[tokio::test]
    async fn record_exceeding_max_plaintext_is_refused_at_header() {
        assert_eq!(
            record_payload_len(&[RECORD_TYPE_HANDSHAKE, 3, 1, 0x40, 0x00]).unwrap(),
            MAX_TLS_PLAINTEXT
        );
        // Header alone claiming 16,385 bytes (MAX_TLS_PLAINTEXT + 1) must be rejected
        // immediately at the header (NotClientHello) without trying to read the payload
        // (dropping `far` right away ensures a regression hits Io(UnexpectedEof) instead of hanging).
        let (mut far, near) = duplex(64);
        let header = [RECORD_TYPE_HANDSHAKE, 3, 1, 0x40, 0x01];
        far.write_all(&header).await.unwrap();
        drop(far);
        let mut peeker = Peeker::new(Box::new(near), Vec::new(), lease());
        let result = peek_client_hello(&mut peeker, SERVED).await;
        assert!(matches!(result, Err(HelloError::NotClientHello)));
        assert_eq!(peeker.buf, header);
    }

    #[tokio::test]
    async fn the_buffer_and_the_joined_copy_are_both_charged() {
        let message = handshake(&hello_body("split.example.test", &["http/1.1"]));
        let wire = [
            record(message.get(..10).unwrap()),
            record(message.get(10..).unwrap()),
        ]
        .concat();
        let (_, roomy) = peek(wire.clone()).await;
        // Room for the buffer and the first record's copy, not for the joined message.
        let pool = crate::body_pool::BodyPool::new(roomy.buf.capacity() + 20);
        let (mut far, near) = duplex(1 << 16);
        far.write_all(&wire).await.unwrap();
        let lease = BodyLease::empty(pool.clone());
        let mut peeker = Peeker::new(Box::new(near), Vec::new(), lease);
        let result = peek_client_hello(&mut peeker, SERVED).await;
        assert!(matches!(result, Err(HelloError::OverBudget)), "{result:?}");
        assert!(pool.used() >= peeker.buf.len());
        drop(peeker);
        assert_eq!(pool.used(), 0);
    }

    #[tokio::test]
    async fn the_budget_of_a_replayed_hello_returns_once_it_is_read() {
        let pool = crate::body_pool::BodyPool::new(1 << 16);
        let (_far, near) = duplex(64);
        let mut lease = BodyLease::empty(pool.clone());
        assert!(lease.ensure(5));
        let peeker = Peeker::new(Box::new(near), b"hello".to_vec(), lease);
        let mut stream = peeker.into_replay();
        let mut part = [0u8; 4];
        stream.read_exact(&mut part).await.unwrap();
        assert_eq!(pool.used(), 5);
        stream.read_exact(&mut part[..1]).await.unwrap();
        assert_eq!(pool.used(), 0);
    }

    #[tokio::test]
    async fn a_hello_past_the_size_limit_is_refused() {
        // Use legal <= MAX_TLS_PLAINTEXT records so the total MAX_CLIENT_HELLO_LEN peek
        // budget (not the per-record 16 KiB limit) is what refuses the ClientHello.
        let mut body = vec![HANDSHAKE_TYPE_CLIENT_HELLO, 0x01, 0x11, 0x70]; // 70,000 B body
        body.resize(70_004, 0xff);
        let mut wire = Vec::new();
        for chunk in body.chunks(MAX_TLS_PLAINTEXT) {
            wire.extend_from_slice(&record(chunk));
        }
        let (result, _) = peek(wire).await;
        assert!(matches!(result, Err(HelloError::NotClientHello)));
    }

    #[test]
    fn what_is_copied_out_of_a_hello_stays_small() {
        let mut offered = vec!["a"; 2000];
        offered.extend(["h2", "h2"]);
        let hello = parse_client_hello(&hello_body("", &offered), SERVED).unwrap();
        assert_eq!(hello.alpn, Alpn::Served);
        let long = "a".repeat(MAX_SERVER_NAME_LEN + 1);
        assert_eq!(parse_client_hello(&hello_body(&long, &[]), SERVED), None);
    }

    #[test]
    fn parse_client_hello_locks_extensions_trailing_and_last_sni_policy() {
        // Explicit empty extensions block -> default ClientHello.
        let empty_exts = hello_body("", &[]);
        assert_eq!(
            parse_client_hello(&empty_exts, SERVED),
            Some(ClientHello::default())
        );

        // Trailing bytes after extensions block are rejected.
        let mut with_tail = empty_exts.clone();
        with_tail.push(0x00);
        assert_eq!(parse_client_hello(&with_tail, SERVED), None);

        // Multiple HOST_NAME entries take the last one (lossy UTF-8, trailing dot allowed),
        // trailing bytes inside SNI/ALPN extensions are tolerated, and ALPN preserves order.
        let sni_list = [
            0, 0, 6, b'a', b'.', b't', b'e', b's', b't', 0, 0, 4, b'b', b'.', 0xff, b'.',
        ];
        let mut sni_data = (sni_list.len() as u16).to_be_bytes().to_vec();
        sni_data.extend_from_slice(&sni_list);
        sni_data.push(0x99); // trailing byte inside SNI extension body
        let alpn_list = [
            2, b'h', b'2', 8, b'h', b't', b't', b'p', b'/', b'1', b'.', b'1',
        ];
        let mut alpn_data = (alpn_list.len() as u16).to_be_bytes().to_vec();
        alpn_data.extend_from_slice(&alpn_list);
        alpn_data.push(0x77); // trailing byte inside ALPN extension body

        let mut extensions = Vec::new();
        for (kind, data) in [
            (EXTENSION_SERVER_NAME, sni_data),
            (EXTENSION_ALPN, alpn_data),
        ] {
            extensions.extend_from_slice(&kind.to_be_bytes());
            extensions.extend_from_slice(&(data.len() as u16).to_be_bytes());
            extensions.extend_from_slice(&data);
        }
        let mut body = vec![3, 3];
        body.extend_from_slice(&[0u8; 32]);
        body.push(0);
        body.extend_from_slice(&[0, 2, 0x13, 0x01]);
        body.extend_from_slice(&[1, 0]);
        body.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
        body.extend_from_slice(&extensions);

        let parsed = parse_client_hello(&body, SERVED).unwrap();
        assert_eq!(parsed.server_name, "b.\u{fffd}.");
        assert_eq!(parsed.alpn, Alpn::Served);
    }
}
