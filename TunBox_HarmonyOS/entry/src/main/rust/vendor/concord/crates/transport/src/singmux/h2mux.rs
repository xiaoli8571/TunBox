use std::io;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use concord_common::sync::lock;
use concord_common::{BoxStream, Tasks};
use futures_util::future::BoxFuture;
use http::{Method, Request, Uri};
use tokio::time::Instant;

use super::MuxSession;
use crate::h2io::{
    Activity, H2Body, INITIAL_MAX_SEND_STREAMS, Incoming, STREAM_WINDOW, SafeSender, StreamGuard,
    by_deadline, h2_io_error, open_timed_out, reserve_stream, spawn_handshake,
};
use crate::server;

const IDLE_TIMEOUT: Duration = Duration::from_secs(30);
/// x/net/http2's server `prefaceTimeout`, which sing-mux's h2mux server runs on.
const PREFACE: Duration = Duration::from_secs(10);
// sing-mux sets the h2mux transport's `MaxReadFrameSize` to sing's buffer size; the
// connection window is the Go HTTP/2 client's default.
const MAX_FRAME_SIZE: u32 = super::SING_BUFFER;
const CONN_WINDOW: u32 = 65_535 + (1 << 30);

pub(super) fn client_builder_within(
    limit: Option<concord_common::H2WindowLimit>,
) -> h2::client::Builder {
    let (stream, connection) = crate::h2io::windows_within(STREAM_WINDOW, CONN_WINDOW, limit);
    let mut builder = h2::client::Builder::new();
    builder
        .initial_window_size(stream)
        .initial_connection_window_size(connection)
        .initial_max_send_streams(INITIAL_MAX_SEND_STREAMS)
        .max_frame_size(MAX_FRAME_SIZE)
        .enable_push(false);
    builder
}

/// sing-mux's h2mux server (`h2mux.go:35-65`): every request is a stream, answered 200 at
/// once. It ends once no stream has been open for its 30 s `IdleTimeout`, which is the
/// gun server's too.
pub(super) async fn serve(io: BoxStream, on_stream: &(dyn Fn(BoxStream) + Send + Sync)) {
    let mut builder = server::server_builder();
    builder.max_frame_size(MAX_FRAME_SIZE);
    let deadline = server::H2Deadline::Preface(Instant::now() + PREFACE);
    server::serve_h2_streams(builder, io, deadline, |request, mut respond, count| {
        let Ok(send) = respond.send_response(http::Response::new(()), false) else {
            return;
        };
        let body = H2Body::new(send, Incoming::Body(request.into_body()))
            .holding(server::count_stream(count));
        on_stream(Box::new(body));
    })
    .await;
}

pub(super) struct H2MuxSession {
    sender: Mutex<SafeSender>,
    activity: Arc<Activity>,
    streams: Arc<AtomicUsize>,
    tasks: Tasks,
    open_timeout: Duration,
}

impl H2MuxSession {
    /// `open_timeout` bounds each stream's open, from asking for it to its response, as
    /// sing-mux's `TCPTimeout` does (`h2mux.go:215-223`).
    pub async fn new(
        io: BoxStream,
        tasks: &Tasks,
        open_timeout: Duration,
        streams: Arc<AtomicUsize>,
        windows: Option<concord_common::H2WindowLimit>,
    ) -> io::Result<Self> {
        let builder = client_builder_within(windows);
        let (sender, activity) = spawn_handshake(&builder, io, tasks, Some(IDLE_TIMEOUT)).await?;
        Ok(H2MuxSession {
            sender: Mutex::new(SafeSender::new(sender)),
            activity,
            streams,
            tasks: tasks.clone(),
            open_timeout,
        })
    }
}

impl MuxSession for H2MuxSession {
    fn open_reserved(&self, guard: StreamGuard) -> BoxFuture<'_, io::Result<BoxStream>> {
        Box::pin(async move {
            let deadline = Instant::now() + self.open_timeout;
            let sender = lock(&self.sender)
                .clone_sender()
                .ok_or_else(|| io::Error::from(io::ErrorKind::BrokenPipe))?;
            let uri: Uri = "localhost"
                .parse()
                .map_err(|err| io::Error::new(io::ErrorKind::InvalidInput, err))?;
            let request = Request::builder()
                .method(Method::CONNECT)
                .uri(uri)
                .body(())
                .map_err(|err| io::Error::new(io::ErrorKind::InvalidInput, err))?;
            let mut sender = by_deadline(deadline, sender.ready())
                .await
                .ok_or_else(|| open_timed_out("stream"))?
                .map_err(h2_io_error)?;
            let (response, send) = sender.send_request(request, false).map_err(h2_io_error)?;
            let activity = self.activity.clone();
            let unanswered = move || activity.ping_for_reset();
            let (body, owner) =
                H2Body::opening(send, response, deadline, Box::new(only_ok), unanswered);
            drop(self.tasks.spawn(owner));
            Ok(Box::new(body.holding(guard)) as BoxStream)
        })
    }

    fn reserve(&self) -> StreamGuard {
        reserve_stream(&self.streams)
    }

    fn streams(&self) -> usize {
        self.streams.load(Ordering::Relaxed)
    }

    fn is_closed(&self) -> bool {
        !self.activity.running() || lock(&self.sender).max_streams().is_none()
    }

    fn close(&self) {
        self.activity.close();
    }

    fn reset_unanswered(&self) -> bool {
        self.activity.reset_unanswered()
    }

    fn can_take_new_request(&self) -> bool {
        self.activity.running()
            && lock(&self.sender)
                .max_streams()
                .is_some_and(|limit| self.streams() < limit)
    }
}

/// sing-mux takes a stream only on exactly 200 (`h2mux.go:229-232`).
fn only_ok(head: &http::response::Parts) -> io::Result<()> {
    if head.status == http::StatusCode::OK {
        return Ok(());
    }
    Err(io::Error::other(format!(
        "unexpected status: {}",
        head.status
    )))
}

#[cfg(test)]
mod tests {
    use bytes::Bytes;
    use concord_common::serve::HANDSHAKE_TIMEOUT;
    use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream, duplex};
    use tokio::sync::oneshot;
    use tokio::time::timeout;

    use super::*;

    const MAGIC: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
    const SETTINGS: &[u8] = &[0, 0, 6, 4, 0, 0, 0, 0, 0, 0, 3, 0, 0, 0, 8];
    const CONNECT: &[u8] = b"\x00\x00\x14\x01\x04\x00\x00\x00\x01\x02\x07CONNECT\x01\x09localhost";

    async fn waiting_server(
        capacity: usize,
    ) -> (
        DuplexStream,
        tokio::sync::mpsc::Receiver<BoxStream>,
        tokio::task::JoinHandle<()>,
    ) {
        let (mut client, io) = duplex(capacity);
        let (tx, rx) = tokio::sync::mpsc::channel(1);
        let task = tokio::spawn(async move {
            serve(Box::new(io), &|stream| tx.try_send(stream).unwrap()).await;
        });
        // A client may wait for the server's SETTINGS before sending even the magic.
        let mut header = [0; 9];
        client.read_exact(&mut header).await.unwrap();
        let [a, b, c, kind, flags, d, e, f, g] = header;
        assert_eq!([kind, flags, d, e, f, g], [4, 0, 0, 0, 0, 0]);
        let len = u32::from_be_bytes([0, a, b, c]) as usize;
        client.read_exact(&mut vec![0; len]).await.unwrap();
        (client, rx, task)
    }

    #[tokio::test(start_paused = true)]
    async fn the_last_byte_of_the_preface_is_due_in_ten_seconds() {
        let (mut client, _, task) = waiting_server(2048).await;
        let start = Instant::now();
        client.write_all(&MAGIC[..23]).await.unwrap();
        timeout(Duration::from_millis(10_100), task)
            .await
            .unwrap()
            .unwrap();
        assert!(start.elapsed() >= Duration::from_secs(10));
    }

    #[tokio::test(start_paused = true)]
    async fn first_settings_must_finish_within_two_seconds_of_the_magic() {
        for n in [0, 8, 9, SETTINGS.len() - 1] {
            // Leave the server's connection WINDOW_UPDATE blocked on the return path.
            let (mut client, mut streams, task) = waiting_server(8).await;
            client.write_all(MAGIC).await.unwrap();
            let start = Instant::now();
            tokio::time::sleep(Duration::from_millis(1500)).await;
            client.write_all(&SETTINGS[..n]).await.unwrap();
            timeout(Duration::from_millis(600), task)
                .await
                .expect("a partial SETTINGS extended the deadline")
                .unwrap();
            assert!(start.elapsed() >= Duration::from_secs(2));
            assert!(streams.recv().await.is_none());
        }
    }

    #[tokio::test(start_paused = true)]
    async fn first_settings_gets_its_own_deadline_which_does_not_cover_the_request() {
        let (mut client, mut streams, task) = waiting_server(2048).await;
        client.write_all(&MAGIC[..23]).await.unwrap();
        tokio::time::sleep(Duration::from_millis(9500)).await;
        client
            .write_all(&[&MAGIC[23..], &SETTINGS[..5]].concat())
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_secs(1)).await;
        client.write_all(&SETTINGS[5..12]).await.unwrap();
        tokio::time::sleep(Duration::from_millis(900)).await;
        client.write_all(&SETTINGS[12..]).await.unwrap();
        tokio::time::sleep(Duration::from_secs(3)).await;
        client.write_all(CONNECT).await.unwrap();
        assert!(streams.recv().await.is_some());
        drop(client);
        task.await.unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn first_settings_rejects_a_bad_header_or_payload_before_any_stream() {
        for frame in [
            CONNECT,
            &[0, 0, 0, 4, 0, 0, 0, 0, 1],  // nonzero stream
            &[0, 0, 1, 4, 0, 0, 0, 0, 0],  // truncated setting
            &[0, 0, 6, 4, 1, 0, 0, 0, 0],  // ACK with a payload
            &[0, 2, 94, 4, 0, 0, 0, 0, 0], // 101 settings, body withheld
            &[0, 0, 6, 4, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0, 2], // ENABLE_PUSH
            &[0, 0, 6, 4, 0, 0, 0, 0, 0, 0, 9, 0, 0, 0, 2], // NO_RFC7540_PRIORITIES
            &[
                0, 0, 12, 4, 0, 0, 0, 0, 0, 0, 3, 0, 0, 0, 1, 0, 3, 0, 0, 0, 2,
            ],
        ] {
            let (mut client, mut streams, task) = waiting_server(2048).await;
            client.write_all(&[MAGIC, frame].concat()).await.unwrap();
            timeout(Duration::from_secs(1), task)
                .await
                .unwrap_or_else(|_| panic!("accepted or waited for {frame:?}"))
                .unwrap();
            assert!(streams.recv().await.is_none());
        }
    }

    #[tokio::test(start_paused = true)]
    async fn first_settings_allows_an_empty_ack_or_a_hundred_distinct_entries_with_a_request() {
        let mut full = vec![0, 2, 88, 4, 0, 0, 0, 0, 0];
        for id in 100..200 {
            full.extend([0, id, 0, 0, 0, 0]);
        }
        for frame in [&[0, 0, 0, 4, 1, 0, 0, 0, 0][..], &full] {
            let (mut client, mut streams, task) = waiting_server(2048).await;
            client
                .write_all(&[MAGIC, frame, CONNECT].concat())
                .await
                .unwrap();
            assert!(streams.recv().await.is_some());
            drop(client);
            task.await.unwrap();
        }
    }

    enum Answer {
        Status(u16),
        /// 200 and a byte once `go` fires, then `sent`.
        OkWhen {
            go: oneshot::Receiver<()>,
            sent: oneshot::Sender<()>,
        },
        Nothing,
        ReportReset(oneshot::Sender<h2::Reason>),
    }

    /// Answers every request as told and keeps each stream open.
    async fn peer(io: DuplexStream, answer: Answer) {
        let Ok(mut conn) = h2::server::handshake(io).await else {
            return;
        };
        let mut answer = Some(answer);
        let (mut sending, mut silent) = (Vec::new(), Vec::new());
        while let Some(Ok((_request, mut respond))) = conn.accept().await {
            match answer.take().expect("one stream") {
                Answer::Status(status) => {
                    let response = http::Response::builder().status(status).body(()).unwrap();
                    let mut send = respond.send_response(response, false).unwrap();
                    let _ = send.send_data(Bytes::from_static(b"x"), false);
                    sending.push(send);
                }
                Answer::OkWhen { go, sent } => {
                    tokio::spawn(async move {
                        let _ = go.await;
                        let response = http::Response::builder().status(200).body(()).unwrap();
                        if let Ok(mut send) = respond.send_response(response, false) {
                            let _ = send.send_data(Bytes::from_static(b"x"), false);
                            let _ = sent.send(());
                            std::future::pending::<()>().await;
                        }
                    });
                }
                Answer::Nothing => silent.push(respond),
                Answer::ReportReset(report) => {
                    tokio::spawn(async move {
                        let reset = std::future::poll_fn(|cx| respond.poll_reset(cx)).await;
                        let _ = report.send(reset.unwrap());
                    });
                }
            }
        }
    }

    async fn session(answer: Answer) -> H2MuxSession {
        let (near, far) = duplex(1 << 16);
        tokio::spawn(peer(far, answer));
        let tasks = Tasks::new(
            Default::default(),
            Default::default(),
            tokio::runtime::Handle::current(),
        );
        H2MuxSession::new(
            Box::new(near),
            &tasks,
            Duration::from_secs(5),
            Arc::default(),
            None,
        )
        .await
        .unwrap()
    }

    #[tokio::test(start_paused = true)]
    async fn closing_the_session_ends_a_stream_it_handed_out() {
        let session = session(Answer::Status(200)).await;
        let mut stream = session.open().await.unwrap();
        let mut byte = [0u8; 1];
        stream.read_exact(&mut byte).await.unwrap();
        session.close();
        let read = timeout(Duration::from_secs(1), stream.read(&mut byte)).await;
        assert!(matches!(read, Ok(Err(_))), "{read:?}");
        assert!(session.activity.ended());
    }

    #[tokio::test(start_paused = true)]
    async fn a_stream_answered_other_than_200_fails() {
        let session = session(Answer::Status(204)).await;
        let mut stream = session.open().await.unwrap();
        let read = timeout(Duration::from_secs(1), stream.read(&mut [0u8; 1])).await;
        assert!(matches!(read, Ok(Err(_))), "{read:?}");
    }

    #[tokio::test(start_paused = true)]
    async fn a_stream_never_answered_fails_at_the_open_timeout() {
        let session = session(Answer::Nothing).await;
        let mut stream = session.open().await.unwrap();
        let read = timeout(Duration::from_secs(10), stream.read(&mut [0u8; 1])).await;
        let err = read
            .expect("the read outlived the open timeout")
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
    }

    #[tokio::test(start_paused = true)]
    async fn a_stream_its_owner_drops_frees_its_slot_at_once() {
        for answer in [Answer::Status(200), Answer::Nothing] {
            let answered = matches!(answer, Answer::Status(_));
            let session = session(answer).await;
            let mut stream = session.open().await.unwrap();
            if answered {
                stream.read_exact(&mut [0u8; 1]).await.unwrap();
            }
            assert_eq!(session.streams(), 1);
            drop(stream);
            assert_eq!(session.streams(), 0);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_late_read_takes_a_response_that_came_in_time() {
        let (go, go_rx) = oneshot::channel();
        let (sent_tx, sent) = oneshot::channel();
        let answer = Answer::OkWhen {
            go: go_rx,
            sent: sent_tx,
        };
        let session = session(answer).await;
        let mut stream = session.open().await.unwrap();
        go.send(()).unwrap();
        sent.await.unwrap();
        tokio::time::sleep(Duration::from_secs(10)).await;
        let mut byte = [0u8; 1];
        stream.read_exact(&mut byte).await.unwrap();
        assert_eq!(&byte, b"x");
    }

    #[tokio::test(start_paused = true)]
    async fn a_late_read_fails_on_a_response_that_came_after_the_open_timeout() {
        let (go, go_rx) = oneshot::channel();
        let (sent_tx, _sent) = oneshot::channel();
        let answer = Answer::OkWhen {
            go: go_rx,
            sent: sent_tx,
        };
        let session = session(answer).await;
        let mut stream = session.open().await.unwrap();
        tokio::time::sleep(Duration::from_secs(10)).await;
        go.send(()).unwrap();
        let err = stream.read(&mut [0u8; 1]).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
    }

    #[tokio::test(start_paused = true)]
    async fn a_stream_dropped_while_it_opens_is_cancelled_at_once() {
        let (reset_tx, reset_rx) = oneshot::channel();
        let session = session(Answer::ReportReset(reset_tx)).await;
        let mut stream = session.open().await.unwrap();
        stream.write_all(b"early").await.unwrap();
        drop(stream);
        let reset = timeout(Duration::from_secs(1), reset_rx).await;
        assert_eq!(reset.expect("no reset").unwrap(), h2::Reason::CANCEL);
    }

    /// The peer sees the CANCEL on a stream kept but no longer polled, whether or not its write
    /// half was shut down first.
    #[tokio::test(start_paused = true)]
    async fn a_stream_left_unpolled_is_reset_at_the_open_timeout() {
        for shut_down in [false, true] {
            let (reset_tx, reset_rx) = oneshot::channel();
            let session = session(Answer::ReportReset(reset_tx)).await;
            let mut stream = session.open().await.unwrap();
            stream.write_all(b"early").await.unwrap();
            if shut_down {
                stream.shutdown().await.unwrap();
            }
            let reset = timeout(Duration::from_secs(10), reset_rx).await;
            assert_eq!(reset.expect("no reset").unwrap(), h2::Reason::CANCEL);
            let read = stream.read(&mut [0u8; 1]).await.unwrap_err();
            assert_eq!(read.kind(), io::ErrorKind::TimedOut);
            let err = stream.write_all(b"late").await.unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        }
    }

    /// A client that opens a stream and then reads nothing is dropped once the server's
    /// writes have stalled for `HANDSHAKE_TIMEOUT`.
    #[tokio::test(start_paused = true)]
    async fn a_server_whose_writes_stall_closes_the_connection() {
        let (mut client, io) = duplex(256);
        let streams = Mutex::new(Vec::new());
        let writer = async move {
            let mut head = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".to_vec();
            head.extend_from_slice(&[0, 0, 0, 4, 0, 0, 0, 0, 0]);
            head.extend_from_slice(&[0, 0, 20, 1, 4, 0, 0, 0, 1]);
            head.extend_from_slice(b"\x02\x07CONNECT\x01\x09localhost");
            let ping = [0, 0, 8, 6, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
            head.extend(ping.repeat(64));
            let _ = client.write_all(&head).await;
            std::future::pending::<()>().await;
        };
        let keep = |stream| lock(&streams).push(stream);
        let served = timeout(HANDSHAKE_TIMEOUT * 2, serve(Box::new(io), &keep));
        tokio::select! {
            served = served => served.expect("the stalled connection stayed open"),
            () = writer => unreachable!(),
        }
        assert_eq!(lock(&streams).len(), 1);
    }
}
