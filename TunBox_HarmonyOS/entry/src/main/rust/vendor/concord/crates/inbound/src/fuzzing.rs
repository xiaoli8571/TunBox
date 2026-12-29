//! What the libFuzzer targets in `fuzz/` drive: the heads the SOCKS and HTTP inbounds read
//! from a client before they dial.

use std::io;
use std::net::Ipv4Addr;
use std::pin::Pin;
use std::task::{Context, Poll};

use concord_common::fuzzing::{Input, Pieces, cuts, runtime};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::spec::{CredentialPolicy, ListenSpec, Policy};

/// Past the largest head and body a seed carries, short of the request head bound.
const MAX_INPUT: usize = 64 * 1024;
pub(crate) const USER: &str = "user";
pub(crate) const PASSWORD: &str = "password";

/// A client that sends what [`Pieces`] would and keeps what it is answered.
pub(crate) struct Client<'a> {
    pub(crate) sent: Pieces<'a>,
    pub(crate) answer: Vec<u8>,
}

impl AsyncRead for Client<'_> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.sent).poll_read(cx, buf)
    }
}

impl AsyncWrite for Client<'_> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.answer.extend_from_slice(buf);
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

/// What a head read came to, the bytes it took from the client and what it answered.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Read {
    pub(crate) outcome: String,
    pub(crate) taken: usize,
    pub(crate) answer: Vec<u8>,
}

/// Reads a mode byte, a count of cut marks and the marks, then takes the rest as what a client
/// sends. Bits 0-1 of the mode pick the SOCKS4, SOCKS5, HTTP request or HTTP response reader,
/// bit 2 has the inbound require a password, and bit 3 has a response answer a HEAD request.
/// Each must read the same, take the same bytes and answer the same whatever pieces the bytes
/// arrive in.
pub fn inbound_head(data: &[u8]) {
    read(data);
}

pub(crate) fn read(data: &[u8]) -> Option<Read> {
    let mut input = Input::new(data);
    let mode = input.u8();
    let marks = input.marks();
    let bytes = input.rest();
    let bytes = bytes.get(..MAX_INPUT).unwrap_or(bytes);
    let cuts = cuts(&marks, bytes.len());
    let required = mode & 4 != 0;
    let whole = read_with(mode, required, bytes, &[])?;
    let in_pieces = read_with(mode, required, bytes, &cuts)?;
    assert!(whole.taken <= bytes.len(), "took more than was sent");
    assert_eq!(in_pieces, whole, "read apart cut at {cuts:?}");
    Some(whole)
}

fn read_with(mode: u8, required: bool, bytes: &[u8], cuts: &[usize]) -> Option<Read> {
    let runtime = runtime().ok()?;
    let policy = Policy::from_spec(&ListenSpec {
        authentication: if required {
            vec![(USER.to_owned(), PASSWORD.to_owned())]
        } else {
            Vec::new()
        },
        ..Default::default()
    });
    let auth = policy.authenticator(Ipv4Addr::LOCALHOST.into());
    let mut client = Client {
        sent: Pieces::new(bytes, cuts),
        answer: Vec::new(),
    };
    let (outcome, taken) = runtime.block_on(async {
        match mode & 3 {
            0 => {
                let creds = CredentialPolicy::from_parts(auth, None);
                let read = crate::socks4::server_handshake(&mut client, creds).await;
                let outcome = read.map(|request| format!("{} {:?}", request.target, request.user));
                (describe(outcome), client.sent.read())
            }
            1 => {
                let creds = CredentialPolicy::from_parts(auth, None);
                let read = crate::socks5::server_handshake(&mut client, creds).await;
                let outcome =
                    read.map(|request| format!("{:?} {:?}", request.command, request.auth));
                (describe(outcome), client.sent.read())
            }
            2 => crate::http::fuzzing::request(&mut client).await,
            _ => crate::http::fuzzing::response(&mut client, mode & 8 != 0).await,
        }
    });
    Some(Read {
        outcome,
        taken,
        answer: client.answer,
    })
}

pub(crate) fn describe(outcome: io::Result<String>) -> String {
    match outcome {
        Ok(read) => read,
        Err(err) => format!("{:?}", err.kind()),
    }
}

#[cfg(test)]
mod seeds {
    //! The seed corpus `inbound_head` starts from: a request each reader takes, with and
    //! without a password, and the HTTP bodies each framing reads. `CONCORD_BLESS=1` rewrites
    //! it.

    use concord_common::fuzzing::encode_marks;

    use super::*;

    const POST_CHUNKED: &[u8] = b"POST http://example.com/ HTTP/1.1\r\nHost: example.com\r\n\
Transfer-Encoding: chunked\r\nTrailer: X-Sum\r\n\r\n5\r\nhello\r\n6\r\n world\r\n0\r\nX-Sum: 1\r\n\r\n";
    const POST_LENGTH: &[u8] = b"POST http://example.com/ HTTP/1.1\r\nHost: example.com\r\n\
Content-Length: 5\r\n\r\nhelloGET http://example.com/ HTTP/1.1\r\n";
    const CONNECT: &[u8] = b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n";

    struct Seed {
        name: &'static str,
        input: Vec<u8>,
        reads: &'static str,
        taken: usize,
    }

    fn seed(
        name: &'static str,
        mode: u8,
        marks: &[u16],
        bytes: &[u8],
        reads: &'static str,
    ) -> Seed {
        seed_taking(name, mode, marks, bytes, reads, bytes.len())
    }

    fn seed_taking(
        name: &'static str,
        mode: u8,
        marks: &[u16],
        bytes: &[u8],
        reads: &'static str,
        taken: usize,
    ) -> Seed {
        Seed {
            name,
            input: [vec![mode], encode_marks(marks), bytes.to_vec()].concat(),
            reads,
            taken,
        }
    }

    fn seeds() -> Vec<Seed> {
        let socks4 = b"\x04\x01\x01\xbb\x01\x02\x03\x04bob\0";
        let socks4a = b"\x04\x01\x00\x50\x00\x00\x00\x01\0example.com\0";
        let socks5_domain = b"\x05\x01\x00\x05\x01\x00\x03\x0bexample.com\x01\xbb";
        let socks5_password = [
            &b"\x05\x01\x02\x01\x04"[..],
            USER.as_bytes(),
            b"\x08",
            PASSWORD.as_bytes(),
            b"\x05\x01\x00\x01\x01\x02\x03\x04\x00\x50",
        ]
        .concat();
        let socks5_udp = b"\x05\x01\x00\x05\x03\x00\x01\x00\x00\x00\x00\x00\x00";
        let response_chunked =
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n";
        let response_eof = b"HTTP/1.0 200 OK\r\n\r\nbody until close";
        let head_response = b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\n";
        let length_taken = POST_LENGTH.len() - b"GET http://example.com/ HTTP/1.1\r\n".len();
        vec![
            seed(
                "socks4_connect",
                0,
                &[3],
                socks4,
                "1.2.3.4:443 Some(\"bob\")",
            ),
            seed("socks4a_host", 0, &[9, 14], socks4a, "example.com:80"),
            seed("socks4_identd_mismatch", 4, &[], socks4, "InvalidData"),
            seed(
                "socks5_connect_domain",
                1,
                &[2, 6],
                socks5_domain,
                "example.com",
            ),
            seed(
                "socks5_password",
                5,
                &[3, 9],
                &socks5_password,
                "VerifiedUser",
            ),
            seed("socks5_udp_associate", 1, &[4], socks5_udp, "UdpAssociate"),
            seed("http_connect", 2, &[20], CONNECT, "CONNECT"),
            seed(
                "http_post_chunked",
                2,
                &[40, 100, 110],
                POST_CHUNKED,
                "[104, 101, 108, 108, 111, 32, 119, 111, 114, 108, 100]",
            ),
            seed_taking(
                "http_post_length",
                2,
                &[60],
                POST_LENGTH,
                "Length",
                length_taken,
            ),
            seed(
                "http_response_chunked",
                3,
                &[30],
                response_chunked,
                "[97, 98, 99]",
            ),
            seed("http_response_eof", 3, &[20], response_eof, "Eof"),
            seed(
                "http_head_response",
                11,
                &[],
                head_response,
                "HeaderOnlyLength",
            ),
        ]
    }

    #[test]
    fn inbound_head_findings_pass() {
        for (finding, bytes) in concord_test_support::fuzz_seeds::findings("inbound_head") {
            let passed = std::panic::catch_unwind(|| {
                read(&bytes);
            });
            assert!(passed.is_ok(), "{finding}");
        }
    }

    #[test]
    fn inbound_head_seeds_are_current_and_reach_their_point() {
        let seeds = seeds();
        for seed in &seeds {
            let read = read(&seed.input).unwrap();
            assert!(
                read.outcome.contains(seed.reads),
                "{}: {}",
                seed.name,
                read.outcome
            );
            assert_eq!(read.taken, seed.taken, "{}: {}", seed.name, read.outcome);
        }
        concord_test_support::fuzz_seeds::check(
            "inbound_head",
            seeds.into_iter().map(|seed| (seed.name, seed.input)),
        );
    }
}
