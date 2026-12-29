use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, ready};
use std::time::Duration;

use bytes::Bytes;
use tokio::io::AsyncWrite;
use tokio_util::sync::ReusableBoxFuture;

use super::h3_io_error;
use crate::ended::Ended;

pub type SendStream = h3::client::RequestStream<h3_quinn::SendStream<Bytes>, Bytes>;

/// Whatever must outlive a stream half, such as the connection it runs on.
pub type Keep = Arc<dyn Send + Sync>;

enum FlightState<S> {
    Idle(S),
    Sending,
    Finishing,
    Finished,
    Deferred(io::Error),
    Closed,
}

enum ReadySender<S> {
    Idle(S),
    Empty,
    Finished,
}

/// Shared progress owner for async frame senders (`H3Writer` and MASQUE `Write`).
/// Drains any prior in-flight send before copying new caller bytes, delivers a send failure's
/// original `io::Error` once, and then stays terminally closed with `BrokenPipe`.
pub struct SendFlight<S> {
    state: FlightState<S>,
    pending: ReusableBoxFuture<'static, (S, io::Result<()>)>,
}

impl<S: Send + 'static> SendFlight<S> {
    pub fn new(sender: S) -> Self {
        Self {
            state: FlightState::Idle(sender),
            pending: ReusableBoxFuture::new(std::future::pending()),
        }
    }

    fn poll_advance(
        &mut self,
        cx: &mut Context<'_>,
        on_idle: impl FnOnce(S) -> (FlightState<S>, ReadySender<S>),
    ) -> Poll<io::Result<ReadySender<S>>> {
        match std::mem::replace(&mut self.state, FlightState::Closed) {
            FlightState::Idle(sender) => {
                let (next, out) = on_idle(sender);
                self.state = next;
                Poll::Ready(Ok(out))
            }
            FlightState::Finished => {
                self.state = FlightState::Finished;
                Poll::Ready(Ok(ReadySender::Finished))
            }
            FlightState::Closed => Poll::Ready(Err(io::ErrorKind::BrokenPipe.into())),
            FlightState::Deferred(err) => Poll::Ready(Err(err)),
            state @ (FlightState::Sending | FlightState::Finishing) => {
                match self.pending.poll(cx) {
                    Poll::Pending => {
                        self.state = state;
                        Poll::Pending
                    }
                    Poll::Ready((_, Err(err))) => Poll::Ready(Err(err)),
                    Poll::Ready((sender, Ok(()))) => {
                        if matches!(state, FlightState::Finishing) {
                            self.state = FlightState::Finished;
                            Poll::Ready(Ok(ReadySender::Finished))
                        } else {
                            let (next, out) = on_idle(sender);
                            self.state = next;
                            Poll::Ready(Ok(out))
                        }
                    }
                }
            }
        }
    }

    pub fn poll_drain(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.poll_advance(cx, |s| (FlightState::Idle(s), ReadySender::Finished)))?;
        Poll::Ready(Ok(()))
    }

    pub fn poll_write<F>(
        &mut self,
        cx: &mut Context<'_>,
        data: &[u8],
        start: impl FnOnce(S, Bytes) -> F,
    ) -> Poll<io::Result<usize>>
    where
        F: Future<Output = (S, io::Result<()>)> + Send + 'static,
    {
        let sender = match ready!(self.poll_advance(cx, |sender| {
            if data.is_empty() {
                (FlightState::Idle(sender), ReadySender::Empty)
            } else {
                (FlightState::Sending, ReadySender::Idle(sender))
            }
        }))? {
            ReadySender::Idle(sender) => sender,
            ReadySender::Empty => return Poll::Ready(Ok(0)),
            ReadySender::Finished => return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into())),
        };
        let body = Bytes::copy_from_slice(data);
        self.pending.set(start(sender, body));
        if let Poll::Ready(Err(err)) = self.poll_drain(cx) {
            self.state = FlightState::Deferred(err);
        }
        Poll::Ready(Ok(data.len()))
    }

    pub fn poll_shutdown<F>(
        &mut self,
        cx: &mut Context<'_>,
        start: impl FnOnce(S) -> F,
    ) -> Poll<io::Result<()>>
    where
        F: Future<Output = (S, io::Result<()>)> + Send + 'static,
    {
        if let ReadySender::Idle(sender) =
            ready!(self.poll_advance(cx, |s| (FlightState::Finishing, ReadySender::Idle(s))))?
        {
            self.pending.set(start(sender));
            ready!(self.poll_drain(cx))?;
        }
        Poll::Ready(Ok(()))
    }

    /// Takes an in-flight DATA send future so a dropping writer can let it finish in a task.
    pub fn take_sending(&mut self) -> Option<ReusableBoxFuture<'static, (S, io::Result<()>)>> {
        if matches!(self.state, FlightState::Sending) {
            self.state = FlightState::Closed;
            Some(std::mem::replace(
                &mut self.pending,
                ReusableBoxFuture::new(std::future::pending()),
            ))
        } else {
            None
        }
    }
}

/// The request side of a stream; one that is dropped unfinished is cancelled.
pub struct H3Upload {
    stream: SendStream,
    finished: bool,
}

impl H3Upload {
    pub fn new(stream: SendStream) -> Self {
        Self {
            stream,
            finished: false,
        }
    }

    pub async fn send(&mut self, body: Bytes) -> io::Result<()> {
        self.stream.send_data(body).await.map_err(h3_io_error)
    }

    pub async fn finish(&mut self) -> io::Result<()> {
        self.stream.finish().await.map_err(h3_io_error)?;
        self.finished = true;
        Ok(())
    }

    /// Cancels the stream as Chromium does, with RESET_STREAM H3_REQUEST_CANCELLED and no FIN,
    /// once every byte written is acknowledged or `limit` has passed: quinn's reset abandons
    /// unacknowledged bytes.
    async fn cancel_when_acked(&mut self, limit: Duration) {
        let acked = std::future::poll_fn(|cx| self.stream.poll_acked(cx));
        let _ = tokio::time::timeout(limit, acked).await;
        self.stream
            .stop_stream(h3::error::Code::H3_REQUEST_CANCELLED);
        self.finished = true;
    }
}

impl Drop for H3Upload {
    fn drop(&mut self) {
        if !self.finished {
            self.stream
                .stop_stream(h3::error::Code::H3_REQUEST_CANCELLED);
        }
    }
}

enum EndMode {
    Finish,
    Reset(Arc<Ended>),
}

/// The request side as a byte stream: writes become DATA frames and shutdown finishes the
/// stream, or, with `end`, cancels it and takes the reader down with it.
pub struct H3Writer {
    flight: SendFlight<H3Upload>,
    end: EndMode,
    _keep: Keep,
}

impl H3Writer {
    pub fn new(send: SendStream, keep: Keep) -> Self {
        Self {
            flight: SendFlight::new(H3Upload::new(send)),
            end: EndMode::Finish,
            _keep: keep,
        }
    }

    pub(super) fn ending(mut self, end: Arc<Ended>) -> Self {
        self.end = EndMode::Reset(end);
        self
    }
}

impl AsyncWrite for H3Writer {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.get_mut()
            .flight
            .poll_write(cx, data, |mut send, body| async move {
                let result = send.send(body).await;
                (send, result)
            })
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.get_mut().flight.poll_drain(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let reset = matches!(this.end, EndMode::Reset(_));
        ready!(this.flight.poll_shutdown(cx, |mut send| async move {
            if reset {
                send.cancel_when_acked(crate::RESET_DRAIN).await;
                return (send, Ok(()));
            }
            let result = send.finish().await;
            (send, result)
        }))?;
        if let EndMode::Reset(end) = &this.end {
            end.end();
        }
        Poll::Ready(Ok(()))
    }
}

#[cfg(test)]
mod tests {
    use std::error::Error;
    use std::fmt;
    use std::sync::Mutex;
    use std::task::Waker;

    use concord_common::sync::lock;
    use tokio::sync::Notify;

    use super::*;

    #[derive(Debug, PartialEq, Eq)]
    struct RootCause(&'static str);

    impl fmt::Display for RootCause {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str(self.0)
        }
    }

    impl Error for RootCause {}

    #[derive(Debug)]
    struct MarkerError(&'static str, RootCause);

    impl fmt::Display for MarkerError {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str(self.0)
        }
    }

    impl Error for MarkerError {
        fn source(&self) -> Option<&(dyn Error + 'static)> {
            Some(&self.1)
        }
    }

    struct GateState {
        open: bool,
        fail: Option<(io::ErrorKind, &'static str)>,
        sent: Vec<Vec<u8>>,
        finished: bool,
        gate: Arc<Notify>,
    }

    struct GateUpload(Arc<Mutex<GateState>>);

    impl GateUpload {
        fn step(&self, body: &Bytes) -> Option<io::Result<()>> {
            let mut g = lock(&self.0);
            if let Some((kind, tag)) = g.fail {
                return Some(Err(io::Error::new(
                    kind,
                    MarkerError(tag, RootCause("inner-cause")),
                )));
            }
            if g.open {
                g.sent.push(body.to_vec());
                return Some(Ok(()));
            }
            None
        }

        async fn send(&mut self, body: Bytes) -> io::Result<()> {
            if let Some(res) = self.step(&body) {
                return res;
            }
            let gate = lock(&self.0).gate.clone();
            gate.notified().await;
            self.step(&body).unwrap_or(Ok(()))
        }

        async fn finish(&mut self) -> io::Result<()> {
            lock(&self.0).finished = true;
            Ok(())
        }
    }

    fn new_gate(open: bool) -> (Arc<Notify>, Arc<Mutex<GateState>>, SendFlight<GateUpload>) {
        let gate = Arc::new(Notify::new());
        let state = Arc::new(Mutex::new(GateState {
            open,
            fail: None,
            sent: Vec::new(),
            finished: false,
            gate: gate.clone(),
        }));
        (gate, state.clone(), SendFlight::new(GateUpload(state)))
    }

    fn write(
        flight: &mut SendFlight<GateUpload>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        flight.poll_write(cx, data, |mut send, body| async move {
            let res = send.send(body).await;
            (send, res)
        })
    }

    fn shutdown(flight: &mut SendFlight<GateUpload>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        flight.poll_shutdown(cx, |mut send| async move {
            let res = send.finish().await;
            (send, res)
        })
    }

    fn assert_error_once_then_closed(
        flight: &mut SendFlight<GateUpload>,
        cx: &mut Context<'_>,
        kind: io::ErrorKind,
        tag: &'static str,
    ) {
        let Poll::Ready(Err(err)) = shutdown(flight, cx) else {
            panic!("expected Err({tag}) on first shutdown");
        };
        assert_eq!(err.kind(), kind);
        let marker = err
            .get_ref()
            .and_then(|s| s.downcast_ref::<MarkerError>())
            .expect("original MarkerError must be preserved");
        assert_eq!(marker.0, tag);
        assert_eq!(
            marker.source().and_then(|s| s.downcast_ref::<RootCause>()),
            Some(&RootCause("inner-cause"))
        );
        for res in [
            shutdown(flight, cx),
            flight.poll_drain(cx),
            write(flight, cx, b"MORE").map_ok(|_| ()),
        ] {
            assert!(matches!(
                res,
                Poll::Ready(Err(ref e)) if e.kind() == io::ErrorKind::BrokenPipe
            ));
        }
    }

    #[test]
    fn send_flight_cancelled_replacement_with_equal_len_and_full_prefix_delivers_all() {
        let (gate, state, mut flight) = new_gate(false);
        let mut cx = Context::from_waker(Waker::noop());

        // Equal-length replacement succeeds after `AAAA` completes.
        assert!(matches!(
            write(&mut flight, &mut cx, b"AAAA"),
            Poll::Ready(Ok(4))
        ));
        assert!(write(&mut flight, &mut cx, b"BBBB").is_pending());
        lock(&state).open = true;
        gate.notify_waiters();
        assert!(matches!(
            write(&mut flight, &mut cx, b"BBBB"),
            Poll::Ready(Ok(4))
        ));

        // Full-prefix replacement (`BBBB-EXT` starts with all of `BBBB`) also succeeds.
        lock(&state).open = false;
        assert!(matches!(
            write(&mut flight, &mut cx, b"CCCC"),
            Poll::Ready(Ok(4))
        ));
        assert!(write(&mut flight, &mut cx, b"CCCC-EXT").is_pending());
        lock(&state).open = true;
        gate.notify_waiters();
        assert!(matches!(
            write(&mut flight, &mut cx, b"CCCC-EXT"),
            Poll::Ready(Ok(8))
        ));
        assert!(matches!(
            shutdown(&mut flight, &mut cx),
            Poll::Ready(Ok(()))
        ));
        assert!(matches!(
            write(&mut flight, &mut cx, &[]),
            Poll::Ready(Err(ref e)) if e.kind() == io::ErrorKind::BrokenPipe
        ));
        assert_eq!(
            lock(&state).sent,
            vec![
                b"AAAA".to_vec(),
                b"BBBB".to_vec(),
                b"CCCC".to_vec(),
                b"CCCC-EXT".to_vec()
            ]
        );
        assert!(lock(&state).finished);
    }

    #[test]
    fn send_flight_immediate_and_delayed_failures_preserve_source_once_then_close() {
        let mut cx = Context::from_waker(Waker::noop());

        let (_gate, state, mut immediate) = new_gate(true);
        lock(&state).fail = Some((io::ErrorKind::ConnectionReset, "immediate-reset"));
        assert!(matches!(
            write(&mut immediate, &mut cx, b"ONCE"),
            Poll::Ready(Ok(4))
        ));
        assert_error_once_then_closed(
            &mut immediate,
            &mut cx,
            io::ErrorKind::ConnectionReset,
            "immediate-reset",
        );
        assert!(!lock(&state).finished);

        let (gate, state, mut delayed) = new_gate(false);
        assert!(matches!(
            write(&mut delayed, &mut cx, b"LATE"),
            Poll::Ready(Ok(4))
        ));
        assert!(delayed.poll_drain(&mut cx).is_pending());
        lock(&state).fail = Some((io::ErrorKind::ConnectionAborted, "delayed-abort"));
        gate.notify_waiters();
        assert_error_once_then_closed(
            &mut delayed,
            &mut cx,
            io::ErrorKind::ConnectionAborted,
            "delayed-abort",
        );
    }

    #[test]
    fn send_flight_take_sending_only_hands_off_in_flight_data() {
        let (_gate, _state, mut flight) = new_gate(false);
        let mut cx = Context::from_waker(Waker::noop());

        assert!(flight.take_sending().is_none());
        assert!(matches!(
            write(&mut flight, &mut cx, b"DATA"),
            Poll::Ready(Ok(4))
        ));
        assert!(flight.take_sending().is_some());
        assert!(flight.take_sending().is_none());
    }
}
