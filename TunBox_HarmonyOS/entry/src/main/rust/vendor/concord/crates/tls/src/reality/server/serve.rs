use std::io;
use std::sync::Arc;
use std::time::{Duration, UNIX_EPOCH};

use concord_common::{BoxStream, ClockOffset};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadHalf, WriteHalf, split};
use tokio::sync::oneshot;
use tokio_util::sync::CancellationToken;

use super::answer::answer;
use super::auth::RealityAuth;
use super::cert::RealityCert;
use super::dest::{DestRead, DestReader, REALITY_SIZE, dest_gone};
use super::fallback::{self, relay};
use super::hello::ClientHello;
use super::limit::FallbackLimit;
use super::mirror::{MAX_USELESS, MirroredHello, mirror_client_hello};
use crate::server::ServeOutcome;
use crate::tls13::finish::{
    FINISHED_TIMEOUT, Finished, FinishedDue, Refusal, complete_finished, read_finished,
};
use crate::tls13::stream::Tls13Stream;

type Half<T> = (ReadHalf<T>, WriteHalf<T>);

/// A listener's REALITY settings, as `RealityConfig` holds them (`reality.go:97-116`).
pub struct RealityServer {
    pub(super) auth: RealityAuth,
    pub(super) cert: RealityCert,
    pub(super) upload: FallbackLimit,
    pub(super) download: FallbackLimit,
    /// mihomo's `ntp.Now` (`listener/reality/reality.go:42`), which the client's time is
    /// checked against.
    pub(super) clock: Arc<ClockOffset>,
}

/// Go's `RealityServer` (`reality.go:345-596`) on a client and the `dest` dialed for it.
/// A relayed or failed connection is closed whole, as Go closes
/// them on every way out but the handshake's end (`:577-586`).
pub(super) async fn serve(
    client: BoxStream,
    dest: BoxStream,
    server: &RealityServer,
    decided: oneshot::Sender<()>,
) -> io::Result<ServeOutcome<Tls13Stream>> {
    let (mut client_read, client_write) = split(client);
    let (mut dest_read, mut dest_write) = split(dest);
    let mut buf = vec![0; REALITY_SIZE];
    let mirror = async move {
        let hello = mirror_client_hello(&mut client_read, &mut dest_write).await?;
        io::Result::Ok((client_read, dest_write, hello))
    };
    tokio::pin!(mirror);
    let read = tokio::select! {
        biased;
        hello = &mut mirror => {
            let (client_read, dest_write, hello) = hello?;
            let client = (client_read, client_write);
            let dest = (dest_read, dest_write);
            let Some(mirrored) = hello else {
                drop(decided);
                return fall_back(client, dest, Vec::new(), server).await;
            };
            return authenticate(client, dest, mirrored, server, decided).await;
        }
        read = dest_read.read(&mut buf) => read,
    };
    let saved = read
        .ok()
        .and_then(|read| buf.get(..read))
        .filter(|bytes| !bytes.is_empty())
        .ok_or_else(dest_gone)?;
    drop(decided);
    let ended = CancellationToken::new();
    let up = async {
        let (mut client_read, mut dest_write, _) = mirror.await?;
        fallback::forward(&mut client_read, &mut dest_write, &server.upload, &ended).await;
        io::Result::Ok(())
    };
    let down = async {
        let mut client_write = client_write;
        fallback::answer_prefixed(
            &mut dest_read,
            &mut client_write,
            saved,
            &server.download,
            &ended,
        )
        .await;
        Ok(())
    };
    tokio::try_join!(up, down)?;
    Ok(ServeOutcome::Relayed)
}

async fn authenticate(
    mut client: Half<BoxStream>,
    mut dest: Half<BoxStream>,
    mirrored: MirroredHello,
    server: &RealityServer,
    decided: oneshot::Sender<()>,
) -> io::Result<ServeOutcome<Tls13Stream>> {
    let let_in = ClientHello::parse(&mirrored.message).and_then(|hello| {
        let auth_key = server.auth.authenticate(&hello, || unix(&server.clock))?;
        Some((hello, auth_key))
    });
    drop(decided);
    let Some((hello, auth_key)) = let_in else {
        return fall_back(client, dest, Vec::new(), server).await;
    };
    let mut reader = DestReader::default();
    let mut buf = vec![0; REALITY_SIZE];
    loop {
        let read = match dest.0.read(&mut buf).await {
            Ok(read) if read > 0 => read,
            _ => return Err(dest_gone()),
        };
        let chunk = buf.get(..read).unwrap_or_default();
        match reader.push(chunk) {
            DestRead::More => {}
            DestRead::Ready => break,
            // `reality.go:562`: once dest's ServerHello is taken, a bad answer is not relayed.
            DestRead::Refused(None) => {
                return Err(io::Error::other("REALITY: dest's answer refused"));
            }
            DestRead::Refused(Some(saved)) => return fall_back(client, dest, saved, server).await,
        }
    }
    let answer = answer(&hello, &reader, &auth_key, &server.cert)?;
    client.1.write_all(&answer.wire).await?;
    client.1.flush().await?;
    let (suite, group) = (answer.suite, answer.group);
    let mut client = client.0.unsplit(client.1);
    let finished = client_finished(
        &mut client,
        mirrored.rest,
        &mut dest.0,
        reader.owed(),
        answer.due,
    )
    .await?;
    drop(dest);
    finished
        .into_stream(client, suite, group, None)
        .map(ServeOutcome::Established)
}

async fn fall_back(
    mut client: Half<BoxStream>,
    mut dest: Half<BoxStream>,
    saved: Vec<u8>,
    server: &RealityServer,
) -> io::Result<ServeOutcome<Tls13Stream>> {
    relay(
        (&mut client.0, &mut client.1),
        (&mut dest.0, &mut dest.1),
        saved,
        &server.upload,
        &server.download,
    )
    .await;
    Ok(ServeOutcome::Relayed)
}

/// Go's `readClientFinished` (`reality.go:552`), bounded by [`FINISHED_TIMEOUT`], while `dest`
/// is read as `reality.go:539-551` reads it; a `dest` that fails or closes first ends the handshake.
pub(crate) async fn client_finished<C, D>(
    client: &mut C,
    early: Vec<u8>,
    dest: &mut D,
    owed: usize,
    due: FinishedDue,
) -> io::Result<Finished>
where
    C: AsyncRead + AsyncWrite + Unpin + ?Sized,
    D: AsyncRead + Unpin + ?Sized,
{
    let FinishedDue {
        client_key,
        awaiting,
        server_key,
    } = due;
    let read = tokio::time::timeout(
        FINISHED_TIMEOUT,
        read_finished(client, early, client_key, awaiting, MAX_USELESS),
    );
    let read = tokio::select! {
        done = read => done.unwrap_or_else(|_| {
            Err(Refusal::quiet(io::Error::new(
                io::ErrorKind::TimedOut,
                "REALITY: no client Finished",
            )))
        }),
        gone = dest_closed_during_finish(dest, owed) => Err(Refusal::quiet(gone)),
    };
    complete_finished(client, server_key, read).await
}

async fn dest_closed_during_finish<D: AsyncRead + Unpin + ?Sized>(
    dest: &mut D,
    owed: usize,
) -> io::Error {
    let mut buf = vec![0; REALITY_SIZE];
    if let Some(rest) = buf.get_mut(..owed) {
        let _ = dest.read_exact(rest).await;
    }
    match dest.read(&mut buf).await {
        Ok(read) if read > 0 => std::future::pending().await,
        Ok(_) => io::ErrorKind::UnexpectedEof.into(),
        Err(err) => err,
    }
}

fn unix(clock: &ClockOffset) -> Duration {
    clock.now().duration_since(UNIX_EPOCH).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;
    use std::sync::Arc;
    use std::time::Duration;

    use aws_lc_rs::agreement::{self, X25519};
    use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream, duplex};
    use tokio::task::JoinHandle;

    use super::super::testing::{reality_cert, record, sealed_hello, server_hello};
    use super::*;
    use crate::fingerprints::GROUP_X25519;
    use crate::tls13::schedule::{CT_APPLICATION_DATA, CT_CHANGE_CIPHER_SPEC, CT_HANDSHAKE, Suite};
    use crate::tls13::share::X25519_KEY;

    const NAME: &str = "reality.test";
    const SHORT_ID: [u8; 8] = [0x5e, 0x77, 0, 0, 0, 0, 0, 0];

    struct Served {
        serve: JoinHandle<io::Result<ServeOutcome<Tls13Stream>>>,
        client: DuplexStream,
        dest: DuplexStream,
        hello: Vec<u8>,
    }

    fn served() -> Served {
        served_by(Duration::ZERO, ClockOffset::default())
    }

    fn served_by(max_time_diff: Duration, clock: ClockOffset) -> Served {
        let mut key = [0; 32];
        aws_lc_rs::rand::fill(&mut key).unwrap();
        let public = agreement::PrivateKey::from_private_key(&X25519, &key)
            .unwrap()
            .compute_public_key()
            .unwrap()
            .as_ref()
            .try_into()
            .unwrap();
        let auth = RealityAuth::new(
            &key,
            HashSet::from([NAME.to_owned()]),
            HashSet::from([SHORT_ID]),
            max_time_diff,
            Arc::default(),
        )
        .unwrap();
        let server = RealityServer {
            auth,
            cert: reality_cert(),
            upload: FallbackLimit::default(),
            download: FallbackLimit::default(),
            clock: Arc::new(clock),
        };
        let (near_client, client) = duplex(1 << 16);
        let (near_dest, dest) = duplex(1 << 16);
        let serve = tokio::spawn(async move {
            serve(
                Box::new(near_client),
                Box::new(near_dest),
                &server,
                oneshot::channel().0,
            )
            .await
        });
        let hello = record(
            CT_HANDSHAKE,
            &sealed_hello(
                public,
                [7; 32],
                NAME,
                SHORT_ID,
                unix(&ClockOffset::default()).as_secs(),
            ),
        );
        Served {
            serve,
            client,
            dest,
            hello,
        }
    }

    fn opening() -> Vec<u8> {
        [
            record(
                CT_HANDSHAKE,
                &server_hello(0x1301, GROUP_X25519, X25519_KEY, true),
            ),
            record(CT_CHANGE_CIPHER_SPEC, &[1]),
        ]
        .concat()
    }

    fn flight() -> Vec<u8> {
        [40, 800, 100, 53]
            .map(|len| record(CT_APPLICATION_DATA, &vec![0; len]))
            .concat()
    }

    async fn read_len(stream: &mut DuplexStream, len: usize) -> Vec<u8> {
        let mut got = vec![0; len];
        let read = tokio::time::timeout(Duration::from_secs(60), stream.read_exact(&mut got));
        read.await.expect("nothing came").unwrap();
        got
    }

    async fn rest(stream: &mut DuplexStream) -> Vec<u8> {
        let mut got = Vec::new();
        let read = tokio::time::timeout(Duration::from_secs(60), stream.read_to_end(&mut got));
        read.await.expect("left open").unwrap();
        got
    }

    async fn ended(
        serve: JoinHandle<io::Result<ServeOutcome<Tls13Stream>>>,
    ) -> io::Result<ServeOutcome<Tls13Stream>> {
        let ended = tokio::time::timeout(Duration::from_secs(60), serve).await;
        ended.expect("serve went on").unwrap()
    }

    /// `reality.go:461-466`: dest answers the client's end with bytes, which the client never hears.
    #[tokio::test(start_paused = true)]
    async fn a_client_that_ends_mid_hello_is_closed_with_dest_unheard() {
        let Served {
            serve,
            mut client,
            mut dest,
            hello,
        } = served();
        client.write_all(&hello[..100]).await.unwrap();
        client.shutdown().await.unwrap();
        read_len(&mut dest, 100).await;
        tokio::time::sleep(Duration::from_millis(1)).await;
        let _ = dest.write_all(b"bye").await;
        assert!(ended(serve).await.is_err());
        assert_eq!(rest(&mut client).await, b"");
        assert_eq!(rest(&mut dest).await, b"");
    }

    #[tokio::test(start_paused = true)]
    async fn a_dest_that_ends_before_its_first_byte_closes_the_client() {
        let Served {
            serve,
            mut client,
            dest,
            hello,
        } = served();
        drop(dest);
        client.write_all(&hello).await.unwrap();
        assert!(ended(serve).await.is_err());
        assert_eq!(rest(&mut client).await, b"");
    }

    #[tokio::test(start_paused = true)]
    async fn a_dest_that_speaks_first_is_relayed_while_the_hello_goes_on_to_it() {
        let Served {
            serve,
            mut client,
            mut dest,
            hello,
        } = served();
        dest.write_all(b"banner").await.unwrap();
        assert_eq!(read_len(&mut client, 6).await, b"banner");
        client.write_all(&hello).await.unwrap();
        assert_eq!(read_len(&mut dest, hello.len()).await, hello);
        client.write_all(b"after").await.unwrap();
        assert_eq!(read_len(&mut dest, 5).await, b"after");
        dest.write_all(b"answer").await.unwrap();
        assert_eq!(read_len(&mut client, 6).await, b"answer");
        drop(dest);
        drop(client);
        assert!(matches!(ended(serve).await, Ok(ServeOutcome::Relayed)));
    }

    /// `reality.go:562-572`: before a ServerHello is taken, the client gets what dest sent.
    #[tokio::test(start_paused = true)]
    async fn a_dest_refused_before_its_server_hello_is_fallen_back_to_with_what_it_sent() {
        let Served {
            serve: _serve,
            mut client,
            mut dest,
            hello,
        } = served();
        client.write_all(&hello).await.unwrap();
        read_len(&mut dest, hello.len()).await;
        let refused = b"HTTP/1.1 400 Bad Request\r\n";
        dest.write_all(refused).await.unwrap();
        assert_eq!(read_len(&mut client, refused.len()).await, refused);
        client.write_all(b"more").await.unwrap();
        assert_eq!(read_len(&mut dest, 4).await, b"more");
    }

    /// mihomo checks the client's time against `ntp.Now` (`listener/reality/reality.go:42`),
    /// so a hello stamped by a clock an hour behind the engine's goes to dest.
    #[tokio::test]
    async fn the_clients_time_is_checked_against_the_engines_clock() {
        let clock = ClockOffset::default();
        clock.set(3_600_000_000_000);
        let Served {
            serve: _serve,
            mut client,
            mut dest,
            hello,
        } = served_by(Duration::from_secs(60), clock);
        client.write_all(&hello).await.unwrap();
        read_len(&mut dest, hello.len()).await;
        let opening = opening();
        dest.write_all(&opening).await.unwrap();
        assert_eq!(read_len(&mut client, opening.len()).await, opening);
    }

    /// `reality.go:562`: once dest's ServerHello is taken, a bad answer ends the connection.
    #[tokio::test(start_paused = true)]
    async fn a_dest_refused_after_its_server_hello_closes_both_without_a_fallback() {
        let Served {
            serve,
            mut client,
            mut dest,
            hello,
        } = served();
        client.write_all(&hello).await.unwrap();
        read_len(&mut dest, hello.len()).await;
        let bad = [
            record(
                CT_HANDSHAKE,
                &server_hello(0x1301, GROUP_X25519, X25519_KEY, true),
            ),
            record(CT_CHANGE_CIPHER_SPEC, &[1, 1]),
        ]
        .concat();
        dest.write_all(&bad).await.unwrap();
        assert!(ended(serve).await.is_err());
        assert_eq!(rest(&mut client).await, b"");
        assert_eq!(rest(&mut dest).await, b"");
    }

    /// `reality.go:577-586`: a refused Finished closes the client after its alert, and dest.
    #[tokio::test(start_paused = true)]
    async fn a_refused_finished_closes_the_client_and_dest() {
        let Served {
            serve,
            mut client,
            mut dest,
            hello,
        } = served();
        client.write_all(&hello).await.unwrap();
        read_len(&mut dest, hello.len()).await;
        dest.write_all(&[opening(), flight()].concat())
            .await
            .unwrap();
        client
            .write_all(&record(CT_APPLICATION_DATA, &[0; 40]))
            .await
            .unwrap();
        assert!(ended(serve).await.is_err());
        let heard = rest(&mut client).await;
        let alert = heard
            .len()
            .checked_sub(24)
            .and_then(|at| heard.get(at..at + 5));
        assert_eq!(alert, Some(&[CT_APPLICATION_DATA, 3, 3, 0, 19][..]));
        assert_eq!(rest(&mut dest).await, b"");
    }

    #[tokio::test(start_paused = true)]
    async fn a_dest_that_closes_first_ends_the_handshake() {
        use crate::tls13::flight::ServerFlight;
        let flight = ServerFlight::new(Suite::Aes128Gcm, &[5; 32], b"hello", b"server");
        let client_key = flight.client_key().unwrap();
        let cert = super::super::testing::reality_cert();
        let (_, awaiting) = flight
            .messages(&[], &cert.for_client(&[3; 32]), &cert)
            .unwrap();
        let due = FinishedDue {
            client_key,
            server_key: awaiting.server_application_key().unwrap(),
            awaiting,
        };
        let (mut client, _far_client) = tokio::io::duplex(1 << 16);
        let (mut dest, far_dest) = tokio::io::duplex(1 << 16);
        drop(far_dest);
        let start = tokio::time::Instant::now();
        let err = client_finished(&mut client, Vec::new(), &mut dest, 0, due)
            .await
            .err()
            .unwrap();
        assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);
        assert!(start.elapsed() < FINISHED_TIMEOUT);
    }

    #[tokio::test(start_paused = true)]
    async fn what_dest_still_owed_is_read_before_dest_is_judged() {
        use crate::tls13::flight::ServerFlight;
        let flight = ServerFlight::new(Suite::Aes128Gcm, &[5; 32], b"hello", b"server");
        let client_key = flight.client_key().unwrap();
        let cert = super::super::testing::reality_cert();
        let (_, awaiting) = flight
            .messages(&[], &cert.for_client(&[3; 32]), &cert)
            .unwrap();
        let due = FinishedDue {
            client_key,
            server_key: awaiting.server_application_key().unwrap(),
            awaiting,
        };
        let (mut client, _far_client) = tokio::io::duplex(1 << 16);
        let (mut dest, mut far_dest) = tokio::io::duplex(1 << 16);
        far_dest.write_all(b"owed!").await.unwrap();
        drop(far_dest);
        let err = client_finished(&mut client, Vec::new(), &mut dest, 5, due)
            .await
            .err()
            .unwrap();
        assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);
    }

    #[tokio::test(start_paused = true)]
    async fn a_reality_client_has_fifteen_seconds_for_its_finished() {
        use crate::tls13::flight::ServerFlight;

        let flight = ServerFlight::new(Suite::Aes128Gcm, &[5; 32], b"hello", b"server");
        let client_key = flight.client_key().unwrap();
        let cert = super::super::testing::reality_cert();
        let (_, awaiting) = flight
            .messages(&[], &cert.for_client(&[3; 32]), &cert)
            .unwrap();
        let due = FinishedDue {
            client_key,
            server_key: awaiting.server_application_key().unwrap(),
            awaiting,
        };
        let (mut client, _far_client) = tokio::io::duplex(1 << 16);
        let (mut dest, _far_dest) = tokio::io::duplex(1 << 16);
        let mut fut = tokio::spawn(async move {
            client_finished(&mut client, Vec::new(), &mut dest, 0, due).await
        });
        tokio::task::yield_now().await;
        let start = tokio::time::Instant::now();

        tokio::time::advance(FINISHED_TIMEOUT - Duration::from_secs(1)).await;
        tokio::task::yield_now().await;
        assert!(!fut.is_finished(), "must not time out before 15 s");

        let err = tokio::time::timeout(Duration::from_secs(2), &mut fut)
            .await
            .expect("must time out at 15 s")
            .unwrap()
            .err()
            .expect("expected TimedOut");
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        assert_eq!(start.elapsed(), FINISHED_TIMEOUT);
    }

    #[tokio::test(start_paused = true)]
    async fn mirror_flush_error_aborts_serve_on_both_handoff_paths() {
        use std::pin::Pin;
        use std::task::{Context, Poll};

        struct FailFirstFlushStream {
            inner: DuplexStream,
            failed: bool,
        }

        impl AsyncRead for FailFirstFlushStream {
            fn poll_read(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
                buf: &mut tokio::io::ReadBuf<'_>,
            ) -> Poll<io::Result<()>> {
                Pin::new(&mut self.inner).poll_read(cx, buf)
            }
        }

        impl AsyncWrite for FailFirstFlushStream {
            fn poll_write(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
                buf: &[u8],
            ) -> Poll<io::Result<usize>> {
                Pin::new(&mut self.inner).poll_write(cx, buf)
            }

            fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                if !self.failed {
                    self.failed = true;
                    return Poll::Ready(Err(io::ErrorKind::ConnectionReset.into()));
                }
                Pin::new(&mut self.inner).poll_flush(cx)
            }

            fn poll_shutdown(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
            ) -> Poll<io::Result<()>> {
                Pin::new(&mut self.inner).poll_shutdown(cx)
            }
        }

        impl concord_common::Stream for FailFirstFlushStream {
            concord_common::stream_policy!(
                default: read_requirements, write_requirements, poll_read_buffer,
                    poll_write_buffer, tcp, peer_addr, needs_handshake, direct, into_tcp,
                    into_split
            );
        }

        for dest_speaks_first in [false, true] {
            let mut key = [0; 32];
            aws_lc_rs::rand::fill(&mut key).unwrap();
            let public = agreement::PrivateKey::from_private_key(&X25519, &key)
                .unwrap()
                .compute_public_key()
                .unwrap()
                .as_ref()
                .try_into()
                .unwrap();
            let auth = RealityAuth::new(
                &key,
                HashSet::from([NAME.to_owned()]),
                HashSet::from([SHORT_ID]),
                Duration::ZERO,
                Arc::default(),
            )
            .unwrap();
            let server = RealityServer {
                auth,
                cert: reality_cert(),
                upload: FallbackLimit::default(),
                download: FallbackLimit::default(),
                clock: Arc::new(ClockOffset::default()),
            };
            let (near_client, mut client) = duplex(1 << 16);
            let (near_dest, mut dest) = duplex(1 << 16);
            let wrapped_dest = FailFirstFlushStream {
                inner: near_dest,
                failed: false,
            };
            let handle = tokio::spawn(async move {
                serve(
                    Box::new(near_client),
                    Box::new(wrapped_dest),
                    &server,
                    oneshot::channel().0,
                )
                .await
            });
            let hello = record(
                CT_HANDSHAKE,
                &sealed_hello(
                    public,
                    [7; 32],
                    NAME,
                    SHORT_ID,
                    unix(&ClockOffset::default()).as_secs(),
                ),
            );
            if dest_speaks_first {
                dest.write_all(b"banner").await.unwrap();
                assert_eq!(read_len(&mut client, 6).await, b"banner");
            }
            client.write_all(&hello).await.unwrap();
            let err = ended(handle)
                .await
                .err()
                .expect("serve must reject after mirror flush error");
            assert_eq!(
                err.kind(),
                io::ErrorKind::UnexpectedEof,
                "dest_speaks_first={dest_speaks_first}: expected dest_gone, got {err}"
            );
        }
    }
}
