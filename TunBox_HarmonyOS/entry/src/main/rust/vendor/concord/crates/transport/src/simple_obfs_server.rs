use std::io;
use std::sync::LazyLock;
use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE;
use concord_common::BoxStream;
use concord_common::layered::Layered;
use rand::RngExt;

use crate::http_obfs::{FirstRequest, HeadStrip};
use crate::http1::{HeadReader, invalid, percent_decode};
use crate::request_target::split_request_target;
use crate::server::MAX_REQUEST_HEAD;
use crate::simple_obfs::{ObfsMode, TlsRead, TlsWrite};

static NGINX_VERSION: LazyLock<(u8, u8)> = LazyLock::new(|| {
    let mut rng = rand::rng();
    (rng.random_range(0..11), rng.random_range(0..12))
});

pub fn wrap_simple_obfs_server(io: BoxStream, mode: ObfsMode) -> BoxStream {
    match mode {
        ObfsMode::Http => Box::new(Layered::new(
            io,
            HeadStrip::validated(
                HeadReader::with_limit(MAX_REQUEST_HEAD).with_line_check(check_head_line),
                validate_http_head,
            ),
            FirstRequest::new(Box::new(http_response)),
        )),
        ObfsMode::Tls => Box::new(Layered::new(
            io,
            TlsRead::server(),
            TlsWrite::new(server_hello),
        )),
    }
}

fn is_token(bytes: &[u8]) -> bool {
    !bytes.is_empty()
        && bytes
            .iter()
            .all(|&b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
}

/// `http.ReadRequest`'s `parseRequestLine`, `validMethod`, `ParseHTTPVersion` and
/// `ParseRequestURI`.
fn check_request_line(line: &[u8]) -> io::Result<()> {
    let mut parts = line.splitn(3, |&b| b == b' ');
    let (Some(method), Some(target), Some(proto)) = (parts.next(), parts.next(), parts.next())
    else {
        return Err(invalid("malformed HTTP request line"));
    };
    let version = proto.strip_prefix(b"HTTP/");
    if !is_token(method)
        || !matches!(version, Some([major, b'.', minor]) if major.is_ascii_digit() && minor.is_ascii_digit())
        || !split_request_target(method, target)
            .is_some_and(|(_, path, _)| percent_decode(path).is_ok())
    {
        return Err(invalid("malformed HTTP request line"));
    }
    Ok(())
}

/// `textproto.ReadMIMEHeader` fails a line without a colon at once, and a bad key or value
/// once the next line starts. A folded line is refused.
fn check_head_line(index: usize, line: &[u8], next: Option<u8>) -> io::Result<()> {
    if index == 0 {
        return check_request_line(line);
    }
    let colon = line.iter().position(|&b| b == b':');
    let Some((name, value)) = colon.and_then(|at| line.split_at_checked(at)) else {
        return Err(invalid("malformed MIME header: missing colon"));
    };
    if matches!(line.first(), Some(b' ' | b'\t')) {
        return Err(invalid("folded MIME header line"));
    }
    if next.is_none_or(|b| b == b' ' || b == b'\t') {
        return Ok(());
    }
    let key_byte = |b: &u8| *b == b' ' || is_token(std::slice::from_ref(b));
    let value_byte = |b: &u8| *b == b'\t' || (*b >= b' ' && *b != 0x7f);
    if name.is_empty() || !name.iter().all(key_byte) || !value.iter().all(value_byte) {
        return Err(invalid("malformed MIME header"));
    }
    Ok(())
}

/// What the whole head must say, once [`check_head_line`] has passed each of its lines.
fn validate_http_head(head: &[u8]) -> io::Result<()> {
    let mut lines = head.split(|&b| b == b'\n');
    let request = lines.next().unwrap_or_default().trim_ascii_end();
    let get = request.starts_with(b"GET ");
    // `check_request_line` has passed it, so it ends in a `d.d` version; `net/http` frames
    // `HTTP/0.0` as 1.1 (`transfer.go` `readTransfer`).
    let http_11 = matches!(request, [.., major, _, minor]
        if (*major, *minor) >= (b'1', b'1') || (*major, *minor) == (b'0', b'0'));
    let mut connection = None;
    let mut length = None;
    let mut hosts = 0;
    for line in lines {
        let mut header = line.splitn(2, |&b| b == b':');
        let (Some(name), Some(value)) = (header.next(), header.next()) else {
            continue;
        };
        let value = value.trim_ascii();
        if name.eq_ignore_ascii_case(b"host") {
            hosts += 1;
        } else if name.eq_ignore_ascii_case(b"connection") {
            connection.get_or_insert(value);
        } else if name.eq_ignore_ascii_case(b"content-length") {
            // `net/http` `fixLength`: a 63-bit unsigned number, repeated only unchanged.
            let number = value.first().is_some_and(u8::is_ascii_digit)
                && std::str::from_utf8(value).is_ok_and(|v| v.parse::<i64>().is_ok());
            if !number || *length.get_or_insert(value) != value {
                return Err(invalid("bad Content-Length"));
            }
        } else if name.eq_ignore_ascii_case(b"transfer-encoding") && http_11 {
            // `net/http` takes only `chunked`, which no simple-obfs client sends, and
            // ignores the field before HTTP/1.1.
            return Err(invalid("unsupported transfer encoding"));
        }
    }
    if !get || connection != Some(b"Upgrade".as_slice()) || hosts > 1 {
        return Err(invalid(
            "simple-obfs HTTP request must be GET with Connection: Upgrade",
        ));
    }
    Ok(())
}

pub(crate) fn rfc1123_utc(at: SystemTime) -> String {
    const DAYS: [&str; 7] = ["Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"];
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let secs = at.duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs());
    let days = (secs / 86_400) as i64;
    let tod = secs % 86_400;
    let wday = DAYS
        .get((days.rem_euclid(7)) as usize)
        .copied()
        .unwrap_or("Thu");
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let mut year = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    if month <= 2 {
        year += 1;
    }
    let mon = MONTHS.get((month - 1) as usize).copied().unwrap_or("Jan");
    format!(
        "{wday}, {day:02} {mon} {year:04} {:02}:{:02}:{:02} GMT",
        tod / 3600,
        (tod % 3600) / 60,
        tod % 60
    )
}

fn http_response(data: &[u8]) -> Vec<u8> {
    let (major, minor) = *NGINX_VERSION;
    let accept: [u8; 16] = rand::rng().random();
    let date = rfc1123_utc(SystemTime::now());
    let head = format!(
        "HTTP/1.1 101 Switching Protocols\r\n\
         Server: nginx/1.{major}.{minor}\r\n\
         Date: {date}\r\n\
         Upgrade: websocket\r\n\
         Connection: Upgrade\r\n\
         Sec-WebSocket-Accept: {}\r\n\r\n",
        URL_SAFE.encode(accept)
    );
    let mut out = Vec::with_capacity(head.len() + data.len());
    out.extend_from_slice(head.as_bytes());
    out.extend_from_slice(data);
    out
}

/// 105-byte ServerHello + ChangeCipherSpec + record header before the first payload length,
/// matching mihomo v1.19.33 `transport/simple-obfs/tls_server.go:138-169`.
fn server_hello(data: &[u8]) -> Vec<u8> {
    let mut rng = rand::rng();
    let random: [u8; 28] = rng.random();
    let session_id: [u8; 32] = rng.random();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as u32);
    let mut out = Vec::with_capacity(107 + data.len());
    out.extend_from_slice(&[0x16, 0x03, 0x01, 0x00, 91]);
    out.extend_from_slice(&[2, 0, 0, 87, 0x03, 0x03]);
    out.extend_from_slice(&now.to_be_bytes());
    out.extend_from_slice(&random);
    out.push(32);
    out.extend_from_slice(&session_id);
    out.extend_from_slice(&[0xcc, 0xa8, 0]);
    out.extend_from_slice(&[0x00, 0x00]);
    out.extend_from_slice(&[0xff, 0x01, 0x00, 0x01, 0x00]);
    out.extend_from_slice(&[0x00, 0x17, 0x00, 0x00]);
    out.extend_from_slice(&[0x00, 0x0b, 0x00, 0x02, 0x01, 0x00]);
    out.extend_from_slice(&[0x14, 0x03, 0x03, 0x00, 0x01, 0x01]);
    out.extend_from_slice(&[0x16, 0x03, 0x03]);
    out.extend_from_slice(&(data.len() as u16).to_be_bytes());
    out.extend_from_slice(data);
    out
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};

    use super::*;
    use crate::simple_obfs::{ObfsOptions, wrap};

    async fn round_trip(mode: ObfsMode) {
        let (client_io, server_io) = duplex(1 << 16);
        let mut client = wrap(
            Box::new(client_io),
            &ObfsOptions {
                mode,
                host: "example.com".into(),
                port: "443".into(),
                clock: Arc::new(SystemTime::now),
            },
        );
        let mut server = wrap_simple_obfs_server(Box::new(server_io), mode);
        let send_a = b"first-flight".to_vec();
        let send_b = vec![0x5au8; 40_000];
        let reply_a = b"back-first".to_vec();
        let reply_b = vec![0xa5u8; 40_000];

        let (c_a, c_b, r_a, r_b) = (
            send_a.clone(),
            send_b.clone(),
            reply_a.clone(),
            reply_b.clone(),
        );
        let srv = tokio::spawn(async move {
            let mut got = vec![0u8; c_a.len() + c_b.len()];
            server.read_exact(&mut got).await.unwrap();
            assert_eq!(&got[..c_a.len()], c_a.as_slice());
            assert_eq!(&got[c_a.len()..], c_b.as_slice());
            server.write_all(&r_a).await.unwrap();
            server.write_all(&r_b).await.unwrap();
            server.shutdown().await.unwrap();
        });
        client.write_all(&send_a).await.unwrap();
        client.write_all(&send_b).await.unwrap();
        client.flush().await.unwrap();

        let mut got = Vec::new();
        client.read_to_end(&mut got).await.unwrap();
        srv.await.unwrap();
        assert_eq!(&got[..reply_a.len()], reply_a.as_slice());
        assert_eq!(&got[reply_a.len()..], reply_b.as_slice());
    }

    #[tokio::test]
    async fn http_and_tls_obfs_round_trip_between_client_and_server() {
        round_trip(ObfsMode::Http).await;
        round_trip(ObfsMode::Tls).await;
    }

    #[tokio::test]
    async fn http_server_matches_mihomo_header_validation_and_bounds_head_size() {
        for bad in [
            &b"POST / HTTP/1.1\r\nConnection: Upgrade\r\n\r\n"[..],
            &b"GET / HTTP/1.1\r\nHost: a.test\r\n\r\n"[..],
            &b"GET / HTTP/1.1\r\nConnection: upgrade\r\n\r\n"[..],
            &b"GET / HTTP/1.1\r\nConnection: keep-alive\r\nConnection: Upgrade\r\n\r\n"[..],
            &b"GET / HTTP/1.1\r\nConnection: Upgrade\r\nTransfer-Encoding: chunked\r\n\r\n"[..],
            &b"GET / HTTP/1.1\r\nConnection:\r\n Upgrade\r\n\r\n"[..],
            &b"GET / HTTP/1.1\r\nConnection: Upgrade\r\nContent-Length: \r\n\r\n"[..],
            &b"GET / HTTP/1.1\r\nConnection: Upgrade\r\nContent-Length: x\r\n\r\n"[..],
            &b"GET / HTTP/1.1\r\nConnection: Upgrade\r\nContent-Length: +1\r\n\r\n"[..],
            &b"GET / HTTP/1.1\r\nConnection: Upgrade\r\nContent-Length: 9223372036854775808\r\n\r\n"[..],
            &b"GET / HTTP/1.1\r\nConnection: Upgrade\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\n"[..],
            &b"GET / HTTP/1.1\r\nConnection: Upgrade\r\nTransfer-Encoding: gzip\r\n\r\n"[..],
            &b"GET / HTTP/0.0\r\nConnection: Upgrade\r\nTransfer-Encoding: gzip\r\n\r\n"[..],
            &b"GET / HTTP/0.0\r\nConnection: Upgrade\r\nTransfer-Encoding: chunked\r\n\r\n"[..],
            &b"GET / HTTP/1.1\r\nConnection: Upgrade\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n\r\n"[..],
        ] {
            let (mut peer, server_io) = duplex(1024);
            let mut server = wrap_simple_obfs_server(Box::new(server_io), ObfsMode::Http);
            peer.write_all(bad).await.unwrap();
            drop(peer);
            let err = server.read(&mut [0u8; 16]).await.unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        }

        for ok in [
            &b"GET / HTTP/1.1\nConnection: Upgrade\n\nhello"[..],
            &b"GET / HTTP/1.1\r\nConnection: Upgrade\r\nContent-Length: 9223372036854775807\r\n\r\nhello"[..],
            &b"GET / HTTP/1.1\r\nConnection: Upgrade\r\nContent-Length: 5\r\nContent-Length:  5 \r\n\r\nhello"[..],
            &b"GET / HTTP/1.0\r\nConnection: Upgrade\r\nTransfer-Encoding: gzip\r\n\r\nhello"[..],
            &b"GET / HTTP/1.1\r\nX-Raw: \xff\xfe\r\nconnection: Upgrade\r\n\r\nhello"[..],
            &b"GET http://a]b/ HTTP/1.1\r\nConnection: Upgrade\r\n\r\nhello"[..],
            &b"GET http://[::1]:80/ HTTP/1.1\r\nConnection: Upgrade\r\n\r\nhello"[..],
            &b"GET http://[fe80::1%25en0]:80/ HTTP/1.1\r\nConnection: Upgrade\r\n\r\nhello"[..],
            &b"GET http://[fe80::1%25\xff]/ HTTP/1.1\r\nConnection: Upgrade\r\n\r\nhello"[..],
        ] {
            let (mut peer, server_io) = duplex(1024);
            let mut server = wrap_simple_obfs_server(Box::new(server_io), ObfsMode::Http);
            peer.write_all(ok).await.unwrap();
            let mut got = [0u8; 5];
            server.read_exact(&mut got).await.unwrap();
            assert_eq!(&got, b"hello");
        }

        let (mut peer, server_io) = duplex(1 << 16);
        let mut server = wrap_simple_obfs_server(Box::new(server_io), ObfsMode::Http);
        let flood = tokio::spawn(async move {
            let line = [b'X'; 4096];
            for _ in 0..300 {
                if peer.write_all(&line).await.is_err() {
                    break;
                }
            }
        });
        let err = server.read(&mut [0u8; 16]).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        drop(server);
        let _ = flood.await;

        for early_reject in [
            &b"NOT_HTTP_GARBAGE\nmore-bytes"[..],
            &b"GET foo HTTP/1.1\r\n"[..],
            &b"GET / HTTP/1.1junk\r\n"[..],
            &b"GET / HTTP/1.1 x\r\n"[..],
            &b"GET http://a^b/ HTTP/1.1\r\n"[..],
            &b"GET http://a%41b/ HTTP/1.1\r\n"[..],
            &b"GET http://[1.2.3.4]/ HTTP/1.1\r\n"[..],
            &b"GET http://[x]/ HTTP/1.1\r\n"[..],
            &b"GET http://[a[b]/ HTTP/1.1\r\n"[..],
            &b"GET http://[fe80::1%25%C3%A9]/ HTTP/1.1\r\n"[..],
            &b"GET http://a:1:bad/ HTTP/1.1\r\n"[..],
            &b"GET / HTTP/1.1\r\nmalformed-header\r\n"[..],
            &b"GET / HTTP/1.1\r\n leading-space: 1\r\n"[..],
            &b"GET / HTTP/1.1\r\nBad\x01: v\r\nX"[..],
            &b"GET / HTTP/1.1\r\nHost: a\x01\r\nX"[..],
        ] {
            let (mut peer, server_io) = duplex(1024);
            let mut server = wrap_simple_obfs_server(Box::new(server_io), ObfsMode::Http);
            peer.write_all(early_reject).await.unwrap();
            let err = tokio::time::timeout(Duration::from_secs(2), server.read(&mut [0u8; 16]))
                .await
                .unwrap_or_else(|_| panic!("expected immediate reject for {early_reject:?}"))
                .unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::InvalidData);
            drop(peer);
        }

        for wait_for_head in [
            &b"POST / HTTP/1.1\r\n"[..],
            &b"get / HTTP/1.1\r\n"[..],
            &b"GET / HTTP/2.0\r\n"[..],
            &b"GET http://a]b/ HTTP/1.1\r\n"[..],
            &b"GET http://a:1:2/ HTTP/1.1\r\n"[..],
            &b"GET http://[::1]:80/ HTTP/1.1\r\n"[..],
            &b"GET http://[fe80::1%25en0]/ HTTP/1.1\r\n"[..],
            &b"GET http://[fe80::1%25\xff]/ HTTP/1.1\r\n"[..],
            &b"GET / HTTP/1.1\r\nBad\x01: v\r\n"[..],
            &b"GET / HTTP/1.1\r\nHost: a\x01\r\n"[..],
        ] {
            let (mut peer, server_io) = duplex(1024);
            let mut server = wrap_simple_obfs_server(Box::new(server_io), ObfsMode::Http);
            peer.write_all(wait_for_head).await.unwrap();
            assert!(
                tokio::time::timeout(Duration::from_millis(80), server.read(&mut [0u8; 16]))
                    .await
                    .is_err(),
                "expected server to wait for headers after {wait_for_head:?}"
            );
            drop(peer);
        }
    }

    #[tokio::test]
    async fn http_server_streams_without_buffering_huge_content_length() {
        let (mut peer, server_io) = duplex(1024);
        let mut server = wrap_simple_obfs_server(Box::new(server_io), ObfsMode::Http);
        peer.write_all(
            b"GET / HTTP/1.1\r\nHost: a.test\r\nConnection: Upgrade\r\nContent-Length: 999999999\r\n\r\nhello",
        )
        .await
        .unwrap();
        let mut got = [0u8; 5];
        server.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"hello");
    }

    #[test]
    fn http_server_keeps_one_nginx_version_and_formats_fixed_dates() {
        assert_eq!(rfc1123_utc(UNIX_EPOCH), "Thu, 01 Jan 1970 00:00:00 GMT");
        assert_eq!(
            rfc1123_utc(UNIX_EPOCH + Duration::from_secs(1_709_210_096)),
            "Thu, 29 Feb 2024 12:34:56 GMT"
        );
        assert_eq!(
            rfc1123_utc(UNIX_EPOCH + Duration::from_secs(1_709_251_200)),
            "Fri, 01 Mar 2024 00:00:00 GMT"
        );
        let server_line = |resp: Vec<u8>| {
            String::from_utf8(resp)
                .unwrap()
                .lines()
                .find(|line| line.starts_with("Server: "))
                .unwrap()
                .to_owned()
        };
        let a = server_line(http_response(b"a"));
        let b = server_line(http_response(b"b"));
        assert!(a.starts_with("Server: nginx/1."));
        assert_eq!(a, b);
    }

    #[tokio::test]
    async fn tls_server_streams_long_sni_byte_by_byte_and_rejects_truncated_length() {
        let (mut peer, server_io) = duplex(4096);
        let mut server = wrap_simple_obfs_server(Box::new(server_io), ObfsMode::Tls);
        let mut wire = vec![0u8; 9 * 16 - 4];
        wire.extend_from_slice(&[0, 2, b'h', b'i']);
        wire.extend_from_slice(&[0u8; 7]);
        wire.extend_from_slice(&260u16.to_be_bytes());
        wire.extend_from_slice(&[b'a'; 260]);
        wire.extend_from_slice(&[0u8; 4 * 16 + 2]);
        wire.extend_from_slice(&[0x17, 0x03, 0x03, 0, 3, b'b', b'y', b'e']);
        let writer = tokio::spawn(async move {
            for byte in wire {
                peer.write_all(&[byte]).await.unwrap();
            }
        });
        let mut got = [0u8; 5];
        server.read_exact(&mut got).await.unwrap();
        writer.await.unwrap();
        assert_eq!(&got, b"hibye");

        let (mut peer, server_io) = duplex(1024);
        let mut server = wrap_simple_obfs_server(Box::new(server_io), ObfsMode::Tls);
        peer.write_all(&[0u8; 9 * 16 - 4 + 1]).await.unwrap();
        drop(peer);
        let err = server.read(&mut [0u8; 16]).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);
    }

    #[test]
    fn server_hello_matches_mihomo_fixed_bytes() {
        let out = server_hello(b"abc");
        assert_eq!(out.len(), 105 + 2 + 3);
        assert_eq!(
            &out[0..11],
            &[0x16, 0x03, 0x01, 0x00, 91, 2, 0, 0, 87, 0x03, 0x03]
        );
        assert_eq!(out[43], 32);
        assert_eq!(
            &out[76..105],
            &[
                0xcc, 0xa8, 0, 0x00, 0x00, 0xff, 0x01, 0x00, 0x01, 0x00, 0x00, 0x17, 0x00, 0x00,
                0x00, 0x0b, 0x00, 0x02, 0x01, 0x00, 0x14, 0x03, 0x03, 0x00, 0x01, 0x01, 0x16, 0x03,
                0x03,
            ]
        );
        assert_eq!(&out[105..107], &[0, 3]);
        assert_eq!(&out[107..], b"abc");
    }
}
