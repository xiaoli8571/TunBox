use std::io;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use super::dest::{REALITY_SIZE, dest_gone};
use super::hello::CLIENT_HELLO;
use crate::record_io::RECORD_HEADER_LEN as HEADER;
use crate::tls13::schedule::{CT_ALERT, CT_HANDSHAKE, MAX_PLAINTEXT};
use crate::tls13::wire::Cursor;
use crate::tls13::wire::MAX_HANDSHAKE;

const MESSAGE_HEADER: usize = 4;
/// Go's `maxCiphertext` (`common.go:66`), the longest record read before its body is judged.
const MAX_CIPHERTEXT: usize = 16384 + 2048;
const FIRST_IMPOSSIBLE_VERSION: u16 = 0x1000;
/// Go's `maxUselessRecords` (`common.go:71`).
pub(crate) const MAX_USELESS: usize = 32;
const WARNING: u8 = 1;
pub(crate) use crate::tls13::wire::CLOSE_NOTIFY;

pub(crate) struct MirroredHello {
    pub(crate) message: Vec<u8>,
    /// What came after the records that carried `message`.
    pub(crate) rest: Vec<u8>,
}

/// Mirrors bytes to `dest` as in `realityMirrorConn.Read` (`reality.go:38-50`).
/// A failed write bars handoff after the hello finishes. On a read error this half
/// shuts down dest writes; the caller releases the rest of the connection.
pub(crate) async fn mirror_client_hello<C, D>(
    client: &mut C,
    dest: &mut D,
) -> io::Result<Option<MirroredHello>>
where
    C: AsyncRead + Unpin + ?Sized,
    D: AsyncWrite + Unpin + ?Sized,
{
    let mut raw = Vec::new();
    let mut message = Vec::new();
    let mut useless = 0;
    let mut dest_failed = false;
    let mut buf = vec![0; REALITY_SIZE];
    let hello = 'hello: loop {
        loop {
            match next_record(&raw) {
                Record::Refused => {
                    break 'hello None;
                }
                Record::Short => break,
                Record::Dropped(len) => {
                    raw.drain(..HEADER + len);
                    useless += 1;
                    if useless > MAX_USELESS {
                        break 'hello None;
                    }
                    continue;
                }
                Record::Handshake(len) => {
                    message.extend(raw.drain(..HEADER + len).skip(HEADER));
                    useless = 0;
                }
            }
            match message_len(&message) {
                None => {
                    break 'hello None;
                }
                Some(Some(len)) if message.len() >= len => {
                    break 'hello (message.first() == Some(&CLIENT_HELLO) && message.len() == len)
                        .then_some(MirroredHello { message, rest: raw });
                }
                Some(_) => {}
            }
        }
        let read = client.read(&mut buf).await;
        let Some(chunk) = read
            .as_ref()
            .ok()
            .and_then(|n| buf.get(..*n))
            .filter(|c| !c.is_empty())
        else {
            let _ = dest.shutdown().await;
            return Err(read
                .err()
                .unwrap_or_else(|| io::ErrorKind::UnexpectedEof.into()));
        };
        if !dest_failed {
            dest_failed = match dest.write_all(chunk).await {
                Ok(()) => dest.flush().await.is_err(),
                Err(_) => true,
            };
        }
        raw.extend_from_slice(chunk);
    };
    if dest_failed {
        Err(dest_gone())
    } else {
        Ok(hello)
    }
}

enum Record {
    Short,
    Refused,
    Dropped(usize),
    Handshake(usize),
}

/// `conn.go:714-789` before the version is known.
fn next_record(raw: &[u8]) -> Record {
    let mut header = Cursor::new(raw);
    let (Ok(kind), Ok(version), Ok(len)) = (header.u8(), header.u16(), header.u16()) else {
        return Record::Short;
    };
    let len = usize::from(len);
    if (kind != CT_HANDSHAKE && kind != CT_ALERT)
        || version >= FIRST_IMPOSSIBLE_VERSION
        || len > MAX_CIPHERTEXT
    {
        return Record::Refused;
    }
    let Some(body) = raw.get(HEADER..HEADER + len) else {
        return Record::Short;
    };
    match (kind, body) {
        _ if len > MAX_PLAINTEXT => Record::Refused,
        (CT_HANDSHAKE, [_, ..]) => Record::Handshake(len),
        (CT_ALERT, [WARNING, alert]) if *alert != CLOSE_NOTIFY => Record::Dropped(len),
        _ => Record::Refused,
    }
}

/// `conn.go:1165-1186`: the length is judged from the header, the type once all of it is in.
fn message_len(message: &[u8]) -> Option<Option<usize>> {
    let mut header = Cursor::new(message);
    let (Ok(_), Ok(len)) = (header.u8(), header.u24()) else {
        return Some(None);
    };
    (len <= MAX_HANDSHAKE).then_some(Some(MESSAGE_HEADER + len))
}

#[cfg(test)]
mod tests {
    use tokio::io::duplex;

    use super::super::testing::{hello, record};
    use super::*;
    use crate::tls13::schedule::CT_CHANGE_CIPHER_SPEC;

    async fn mirrored_in(
        parts: &[&[u8]],
        close: bool,
    ) -> (io::Result<Option<MirroredHello>>, Vec<u8>) {
        let wait = std::time::Duration::from_secs(5);
        let (mut sender, mut client) = duplex(1 << 18);
        let (mut dest, mut dest_far) = duplex(1 << 18);
        let mut read = Box::pin(mirror_client_hello(&mut client, &mut dest));
        for (sent, part) in parts.iter().enumerate() {
            if sent > 0 {
                let early = tokio::time::timeout(wait, &mut read).await;
                assert!(early.is_err(), "stopped before part {sent}");
            }
            sender.write_all(part).await.unwrap();
        }
        let _open = (!close).then_some(sender);
        let got = tokio::time::timeout(wait, read)
            .await
            .expect("still reading");
        if got.is_ok() {
            drop(dest);
        }
        let mut forwarded = Vec::new();
        tokio::time::timeout(wait, dest_far.read_to_end(&mut forwarded))
            .await
            .expect("dest left open")
            .unwrap();
        (got, forwarded)
    }

    async fn mirrored(wire: &[u8], close: bool) -> (Option<MirroredHello>, Vec<u8>) {
        let (got, forwarded) = mirrored_in(&[wire], close).await;
        (got.unwrap(), forwarded)
    }

    #[tokio::test]
    async fn the_hello_reaches_dest_as_the_client_sent_it_and_what_follows_is_kept() {
        let message = hello([7; 32], None);
        let (head, tail) = message.split_at(50);
        let after = record(CT_CHANGE_CIPHER_SPEC, &[1]);
        let wire = [
            record(CT_HANDSHAKE, head),
            record(CT_HANDSHAKE, tail),
            after.clone(),
        ]
        .concat();
        let (got, forwarded) = mirrored(&wire, false).await;
        let got = got.unwrap();
        assert_eq!(got.message, message);
        assert_eq!(got.rest, after);
        assert_eq!(forwarded, wire);
    }

    #[tokio::test]
    async fn what_is_not_a_client_hello_goes_to_dest_and_no_further() {
        let message = hello([7; 32], None);
        let mut server_hello = message.clone();
        server_hello[0] = 2;
        let refused = [
            (b"GET / HTTP/1.1\r\n\r\n".to_vec(), false),
            (record(CT_HANDSHAKE, &server_hello), false),
            (record(23, &message), false),
            (record(23, &message)[..10].to_vec(), false),
            (record(CT_HANDSHAKE, &[]), false),
            (vec![CT_HANDSHAKE, 3, 3, 0x48, 0x01], false),
        ];
        for (wire, close) in refused {
            let (got, forwarded) = mirrored(&wire, close).await;
            assert!(got.is_none(), "{wire:?}");
            assert_eq!(forwarded, wire);
        }
    }

    #[tokio::test]
    async fn a_first_record_go_would_not_read_goes_to_dest_and_no_further() {
        let message = hello([7; 32], None);
        let mut wire = record(CT_HANDSHAKE, &message);
        wire[1] = 0x10;
        wire[2] = 0;
        let (got, forwarded) = mirrored(&wire, false).await;
        assert!(got.is_none());
        assert_eq!(forwarded, wire);
        wire[1..3].copy_from_slice(&[0x0f, 0xff]);
        assert_eq!(mirrored(&wire, false).await.0.unwrap().message, message);
    }

    #[tokio::test(start_paused = true)]
    async fn what_go_judges_by_its_body_is_read_whole_first() {
        let whole_hello = [&[CLIENT_HELLO, 0, 0x3f, 0xfd][..], &[0; 16381]].concat();
        let mut server_hello = hello([7; 32], None);
        server_hello[0] = 2;
        let header_first = record(CT_HANDSHAKE, &server_hello[..MESSAGE_HEADER]);
        let refused = [
            (record(CT_HANDSHAKE, &whole_hello), HEADER + 1),
            (record(CT_HANDSHAKE, &vec![0; MAX_CIPHERTEXT]), HEADER + 1),
            (record(CT_ALERT, &[WARNING, 90, 0]), HEADER + 1),
            (
                [
                    header_first.clone(),
                    record(CT_HANDSHAKE, &server_hello[MESSAGE_HEADER..]),
                ]
                .concat(),
                header_first.len(),
            ),
        ];
        for (wire, at) in refused {
            let (got, forwarded) = mirrored_in(&[&wire[..at], &wire[at..]], false).await;
            let got = got.unwrap();
            assert!(got.is_none(), "{:?}", &wire[..HEADER]);
            assert_eq!(forwarded, wire);
        }
    }

    #[tokio::test]
    async fn a_hello_claiming_more_than_gos_largest_handshake_is_refused_at_once() {
        let wire = record(CT_HANDSHAKE, &[CLIENT_HELLO, 0x01, 0x00, 0x01, 0xaa]);
        let (got, forwarded) = mirrored(&wire, false).await;
        assert!(got.is_none());
        assert_eq!(forwarded, wire);
    }

    #[tokio::test]
    async fn bytes_after_the_hello_in_its_record_send_the_client_to_dest() {
        let message = hello([7; 32], None);
        let wire = record(CT_HANDSHAKE, &[message, vec![0]].concat());
        let (got, forwarded) = mirrored(&wire, false).await;
        assert!(got.is_none());
        assert_eq!(forwarded, wire);
    }

    #[tokio::test]
    async fn warning_alerts_are_dropped_up_to_gos_limit() {
        let message = hello([7; 32], None);
        let (head, tail) = message.split_at(50);
        let alerts = |count: usize| record(CT_ALERT, &[WARNING, 90]).repeat(count);
        let taken = [
            [alerts(1), record(CT_HANDSHAKE, &message)].concat(),
            [
                record(CT_HANDSHAKE, head),
                alerts(1),
                record(CT_HANDSHAKE, tail),
            ]
            .concat(),
            [alerts(MAX_USELESS), record(CT_HANDSHAKE, &message)].concat(),
            [
                alerts(MAX_USELESS),
                record(CT_HANDSHAKE, head),
                alerts(MAX_USELESS),
                record(CT_HANDSHAKE, tail),
            ]
            .concat(),
        ];
        for wire in taken {
            assert_eq!(mirrored(&wire, false).await.0.unwrap().message, message);
        }
        let wire = [alerts(MAX_USELESS + 1), record(CT_HANDSHAKE, &message)].concat();
        let (got, forwarded) = mirrored(&wire, false).await;
        assert!(got.is_none());
        assert_eq!(forwarded, wire);
    }

    #[tokio::test]
    async fn other_alerts_send_the_client_to_dest() {
        let refused = [
            record(CT_ALERT, &[WARNING, CLOSE_NOTIFY]),
            record(CT_ALERT, &[2, CLOSE_NOTIFY]),
            record(CT_ALERT, &[2, 40]),
            record(CT_ALERT, &[3, 90]),
            record(CT_ALERT, &[WARNING]),
        ];
        for wire in refused {
            let (got, forwarded) = mirrored(&wire, false).await;
            assert!(got.is_none(), "{wire:?}");
            assert_eq!(forwarded, wire);
        }
    }

    #[tokio::test]
    async fn a_dest_that_is_gone_does_not_stop_the_hello_being_read() {
        let message = hello([7; 32], None);
        let (mut sender, mut client) = duplex(1 << 18);
        let (mut dest, dest_far) = duplex(1 << 18);
        drop(dest_far);
        let (start, end) = message.split_at(20);
        sender
            .write_all(&record(CT_HANDSHAKE, start))
            .await
            .unwrap();
        let mut mirrored = std::pin::pin!(mirror_client_hello(&mut client, &mut dest));
        tokio::select! {
            biased;
            _ = &mut mirrored => panic!("mirror finished before reading the complete hello"),
            () = std::future::ready(()) => {}
        }
        sender.write_all(&record(CT_HANDSHAKE, end)).await.unwrap();
        let error = mirrored.await.err().unwrap();
        assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof);
    }

    #[tokio::test]
    async fn mirror_records_first_dest_flush_error_while_finishing_hello() {
        use std::pin::Pin;
        use std::task::{Context, Poll};

        struct FailFirstFlush {
            failed: bool,
        }

        impl AsyncWrite for FailFirstFlush {
            fn poll_write(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                buf: &[u8],
            ) -> Poll<io::Result<usize>> {
                Poll::Ready(Ok(buf.len()))
            }

            fn poll_flush(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                if !self.failed {
                    self.failed = true;
                    return Poll::Ready(Err(io::ErrorKind::ConnectionReset.into()));
                }
                Poll::Ready(Ok(()))
            }

            fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }

        let message = hello([7; 32], None);
        let (mut sender, mut client) = duplex(1 << 18);
        let mut dest = FailFirstFlush { failed: false };
        sender
            .write_all(&record(CT_HANDSHAKE, &message))
            .await
            .unwrap();
        let error = mirror_client_hello(&mut client, &mut dest)
            .await
            .err()
            .unwrap();
        assert!(dest.failed);
        assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof);
    }

    #[tokio::test]
    async fn a_record_as_long_as_gos_plaintext_limit_is_taken() {
        let whole_hello = [&[CLIENT_HELLO, 0, 0x3f, 0xfc][..], &[0; 16380]].concat();
        let wire = record(CT_HANDSHAKE, &whole_hello);
        assert_eq!(mirrored(&wire, false).await.0.unwrap().message, whole_hello);
    }

    /// `reality.go:46-48`: Go closes `dest` the moment the client does.
    #[tokio::test(start_paused = true)]
    async fn a_client_that_closes_while_its_hello_is_read_has_dest_shut() {
        let message = hello([7; 32], None);
        let long = record(
            CT_HANDSHAKE,
            &[&[CLIENT_HELLO, 0, 0x3f, 0xfd][..], &[0; 16381]].concat(),
        );
        let cut = [
            record(CT_HANDSHAKE, &message[..30]),
            [
                record(CT_ALERT, &[WARNING, 90]),
                record(CT_HANDSHAKE, &message[..30]),
            ]
            .concat(),
            record(CT_HANDSHAKE, &message)[..40].to_vec(),
            long[..100].to_vec(),
        ];
        for wire in cut {
            let (got, forwarded) = mirrored_in(&[&wire], true).await;
            assert_eq!(got.err().unwrap().kind(), io::ErrorKind::UnexpectedEof);
            assert_eq!(forwarded, wire);
        }
    }
}
