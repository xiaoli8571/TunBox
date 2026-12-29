use crate::codec::{CodecRead, FrameSink, SplitRead, UserError};
use crate::frame::{Reason, StreamId};
use crate::{client, server};

use crate::frame::DEFAULT_INITIAL_WINDOW_SIZE;
use crate::proto::*;

use bytes::Bytes;
use futures_core::Stream;
use std::io;
use std::marker::PhantomData;
use std::ops::{Deref, DerefMut};
use std::pin::Pin;
use std::sync::{Arc, MutexGuard};
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::AsyncRead;

/// An H2 connection
#[derive(Debug)]
pub(crate) struct Connection<T, P, B: Buf = Bytes>
where
    P: Peer,
{
    /// Read / write frame values
    codec: Codec<T, Prioritized<B>>,

    inner: ConnectionInner<P, B>,
}

// Extracted part of `Connection` which does not depend on `T`. Reduces the amount of duplicated
// method instantiations.
#[derive(Debug)]
pub(crate) struct ConnectionInner<P, B: Buf = Bytes>
where
    P: Peer,
{
    /// Tracks the connection level state transitions.
    state: State,

    /// An error to report back once complete.
    ///
    /// This exists separately from State in order to support
    /// graceful shutdown.
    error: Option<frame::GoAway>,

    /// Pending GOAWAY frames to write.
    go_away: GoAway,

    /// A refused stream to reset before receiving another frame.
    pending_refusal: Option<StreamId>,

    /// Ping/pong handler
    ping_pong: PingPong,

    /// Connection settings
    settings: Settings,

    /// Stream state handler
    streams: Streams<B, P>,

    /// A `tracing` span tracking the lifetime of the connection.
    span: tracing::Span,

    /// Client or server
    _phantom: PhantomData<P>,
}

struct DynConnection<'a, B: Buf = Bytes> {
    state: &'a mut State,

    go_away: &'a mut GoAway,

    streams: DynStreams<'a, B>,

    error: &'a mut Option<frame::GoAway>,

    ping_pong: &'a mut PingPong,
}

#[derive(Debug, Clone)]
pub(crate) struct Config {
    pub next_stream_id: StreamId,
    pub initial_max_send_streams: usize,
    pub max_send_buffer_size: usize,
    pub reset_stream_duration: Duration,
    pub reset_stream_max: usize,
    pub remote_reset_stream_max: usize,
    pub local_error_reset_streams_max: Option<usize>,
    pub settings: frame::Settings,
    pub data_frame_budget: DataFrameBudget,
}

#[derive(Clone, Copy, Debug)]
pub(crate) enum DataFrameBudget {
    Auto,
    Configured(usize),
}

impl DataFrameBudget {
    pub(crate) fn resolve(self, connection_window: Option<WindowSize>) -> usize {
        match self {
            Self::Configured(budget) => budget,
            Self::Auto => {
                let window = connection_window.unwrap_or(DEFAULT_INITIAL_WINDOW_SIZE);
                let budget = window as usize / 2;

                budget.max(DEFAULT_DATA_FRAME_BUDGET)
            }
        }
    }

    pub(crate) fn is_auto(self) -> bool {
        matches!(self, Self::Auto)
    }
}

#[derive(Debug)]
enum State {
    /// Currently open in a sane state
    Open,

    /// The codec must be flushed
    Closing(Reason, Initiator),

    /// In a closed state
    Closed(Reason, Initiator),
}

impl<T, P, B> Connection<T, P, B>
where
    T: AsyncRead + AsyncWrite + Unpin,
    P: Peer,
    B: Buf,
{
    pub fn new(codec: Codec<T, Prioritized<B>>, config: Config) -> Connection<T, P, B> {
        let streams = Streams::new(streams_config(&config));
        let span = tracing::debug_span!(parent: None, "Connection", peer = %P::NAME);
        span.follows_from(tracing::Span::current());
        Connection {
            codec,
            inner: ConnectionInner::new(config.settings, streams, span),
        }
    }

    /// Send a new SETTINGS frame with extended CONNECT protocol enabled.
    pub(crate) fn set_enable_connect_protocol(&mut self) -> Result<(), UserError> {
        let mut settings = frame::Settings::default();
        settings.set_enable_connect_protocol(Some(1));
        self.inner.settings.send_settings(settings)
    }

    #[cfg(feature = "unstable")]
    pub fn num_wired_streams(&self) -> usize {
        self.inner.streams.num_wired_streams()
    }

    /// Returns `Ready` when the connection is ready to receive a frame.
    ///
    /// Returns `Error` as this may raise errors that are caused by delayed
    /// processing of received frames.
    fn poll_ready(&mut self, cx: &mut Context) -> Poll<Result<(), Error>> {
        let span = self.inner.span.clone();
        let _e = span.enter();
        let span = tracing::trace_span!("poll_ready");
        let _e = span.enter();
        self.inner.poll_send_control(cx, &mut self.codec)
    }

    /// Send any pending GOAWAY frames.
    ///
    /// This will return `Some(reason)` if the connection should be closed
    /// afterwards. If this is a graceful shutdown, this returns `None`.
    fn poll_go_away(&mut self, cx: &mut Context) -> Poll<Option<io::Result<Reason>>> {
        self.inner.go_away.send_pending_go_away(cx, &mut self.codec)
    }

    pub fn go_away_from_user(&mut self, e: Reason) {
        self.inner.as_dyn().go_away_from_user(e)
    }

    /// Checks if there are any streams
    pub fn has_streams(&self) -> bool {
        self.inner.streams.has_streams()
    }

    /// Advances the internal state of the connection.
    pub fn poll(&mut self, cx: &mut Context) -> Poll<Result<(), Error>> {
        // XXX(eliza): cloning the span is unfortunately necessary here in
        // order to placate the borrow checker — `self` is mutably borrowed by
        // `poll2`, which means that we can't borrow `self.span` to enter it.
        // The clone is just an atomic ref bump.
        let span = self.inner.span.clone();
        let _e = span.enter();
        let span = tracing::trace_span!("poll");
        let _e = span.enter();

        loop {
            tracing::trace!(connection.state = ?self.inner.state);
            // TODO: probably clean up this glob of code
            match self.inner.state {
                // When open, continue to poll a frame
                State::Open => {
                    let result = match self.poll2(cx) {
                        Poll::Ready(result) => result,
                        // The connection is not ready to make progress
                        Poll::Pending => {
                            // Ensure all window updates have been sent.
                            //
                            // This will also handle flushing `self.codec`
                            ready!(self.inner.streams.poll_complete(cx, &mut self.codec))?;

                            if self.inner.go_away_if_idle() {
                                continue;
                            }

                            return Poll::Pending;
                        }
                    };

                    self.inner.as_dyn().handle_poll2_result(result)?
                }
                State::Closing(reason, initiator) => {
                    tracing::trace!("connection closing after flush");
                    // Flush/shutdown the codec
                    ready!(self.codec.shutdown(cx))?;

                    // Transition the state to error
                    self.inner.state = State::Closed(reason, initiator);
                }
                State::Closed(reason, initiator) => {
                    return Poll::Ready(self.inner.take_error(reason, initiator));
                }
            }
        }
    }

    fn poll2(&mut self, cx: &mut Context) -> Poll<Result<(), Error>> {
        // This happens outside of the loop to prevent needing to do a clock
        // check and then comparison of the queue possibly multiple times a
        // second (and thus, the clock wouldn't have changed enough to matter).
        self.clear_expired_reset_streams();

        loop {
            // First, ensure that the `Connection` is able to receive a frame
            //
            // The order here matters:
            // - poll_go_away may buffer a graceful shutdown GOAWAY frame
            // - If it has, we've also added a PING to be sent in poll_ready
            if let Some(reason) = ready!(self.poll_go_away(cx)?) {
                if let Some(outcome) = self.inner.close_after_go_away(reason) {
                    return Poll::Ready(outcome);
                }
            }
            ready!(self.poll_ready(cx))?;

            let frame = ready!(Pin::new(&mut self.codec).poll_next(cx)?);
            if self.inner.handle_received(frame, &mut self.codec)? {
                return Poll::Ready(Ok(()));
            }
        }
    }

    fn clear_expired_reset_streams(&mut self) {
        self.inner.streams.clear_expired_reset_streams();
    }
}

fn streams_config(config: &Config) -> streams::Config {
    streams::Config {
        initial_max_send_streams: config.initial_max_send_streams,
        local_max_buffer_size: config.max_send_buffer_size,
        local_next_stream_id: config.next_stream_id,
        local_push_enabled: config.settings.is_push_enabled().unwrap_or(true),
        extended_connect_protocol_enabled: config
            .settings
            .is_extended_connect_protocol_enabled()
            .unwrap_or(false),
        local_reset_duration: config.reset_stream_duration,
        local_reset_max: config.reset_stream_max,
        remote_reset_max: config.remote_reset_stream_max,
        remote_init_window_sz: DEFAULT_INITIAL_WINDOW_SIZE,
        remote_max_initiated: config
            .settings
            .max_concurrent_streams()
            .map(|max| max as usize),
        local_max_error_reset_streams: config.local_error_reset_streams_max,
        data_frame_budget: config.data_frame_budget,
    }
}

impl<P, B> ConnectionInner<P, B>
where
    P: Peer,
    B: Buf,
{
    fn new(settings: frame::Settings, streams: Streams<B, P>, span: tracing::Span) -> Self {
        ConnectionInner {
            state: State::Open,
            error: None,
            go_away: GoAway::new(),
            pending_refusal: None,
            ping_pong: PingPong::new(),
            settings: Settings::new(settings),
            streams,
            span,
            _phantom: PhantomData,
        }
    }

    /// Buffers the pending PING, PONG, SETTINGS and refusal frames into `dst`.
    fn poll_send_control<D>(&mut self, cx: &mut Context, dst: &mut D) -> Poll<Result<(), Error>>
    where
        D: CodecWrite<Prioritized<B>> + ?Sized,
    {
        // The order of these calls don't really matter too much
        ready!(self.ping_pong.send_pending_pong(cx, dst))?;
        ready!(self.ping_pong.send_pending_ping(cx, dst))?;
        ready!(self.settings.poll_send(cx, dst, &mut self.streams))?;
        if let Some(id) = self.pending_refusal {
            // Keep the refusal pending if making room requires socket progress.
            ready!(dst.poll_ready(cx))?;
            self.streams.count_pending_refusal()?;
            dst.buffer(frame::Reset::new(id, Reason::REFUSED_STREAM).into())
                .expect("invalid RST_STREAM frame");
            self.pending_refusal = None;
        }
        Poll::Ready(Ok(()))
    }

    /// The connection's outcome if the GOAWAY just buffered closes it at once.
    fn close_after_go_away(&self, reason: Reason) -> Option<Result<(), Error>> {
        if !self.go_away.should_close_now() {
            // Only NO_ERROR should be waiting for idle
            debug_assert_eq!(
                reason,
                Reason::NO_ERROR,
                "graceful GOAWAY should be NO_ERROR"
            );
            return None;
        }
        // A user initiated abrupt shutdown shouldn't return the same error back to the user.
        Some(if self.go_away.is_user_initiated() {
            Ok(())
        } else {
            Err(Error::library_go_away(reason))
        })
    }

    /// Sends GOAWAY if the connection waits only for its streams to end and none is left.
    fn go_away_if_idle(&mut self) -> bool {
        let idle = (self.error.is_some() || self.go_away.should_close_on_idle())
            && !self.streams.has_streams();
        if idle {
            self.as_dyn().go_away_now(Reason::NO_ERROR);
        }
        idle
    }

    /// connection flow control
    pub(crate) fn set_target_window_size(&mut self, size: WindowSize) {
        let _res = self.streams.set_target_connection_window_size(size);
        // TODO: proper error handling
        debug_assert!(_res.is_ok());
    }

    /// Send a new SETTINGS frame with an updated initial window size.
    pub(crate) fn set_initial_window_size(&mut self, size: WindowSize) -> Result<(), UserError> {
        let mut settings = frame::Settings::default();
        settings.set_initial_window_size(Some(size));
        self.settings.send_settings(settings)
    }

    /// Returns the maximum number of concurrent streams that may be initiated
    /// by this peer.
    pub(crate) fn max_send_streams(&self) -> usize {
        self.streams.max_send_streams()
    }

    /// Returns the maximum number of concurrent streams that may be initiated
    /// by the remote peer.
    pub(crate) fn max_recv_streams(&self) -> usize {
        self.streams.max_recv_streams()
    }

    /// Closes the connection by transitioning to a GOAWAY state
    /// iff there are no streams or references
    pub(crate) fn maybe_close_connection_if_no_streams(&mut self) {
        // If we poll() and realize that there are no streams or references
        // then we can close the connection by transitioning to GOAWAY
        if !self.streams.has_streams_or_other_references() {
            self.as_dyn().go_away_now(Reason::NO_ERROR);
        }
    }

    /// Checks if there are any streams or references left
    pub(crate) fn has_streams_or_other_references(&self) -> bool {
        self.streams.has_streams_or_other_references()
    }

    pub(crate) fn take_user_pings(&mut self) -> Option<UserPings> {
        self.ping_pong.take_user_pings()
    }

    fn take_error(&mut self, ours: Reason, initiator: Initiator) -> Result<(), Error> {
        let (debug_data, theirs) = self
            .error
            .take()
            .as_ref()
            .map_or((Bytes::new(), Reason::NO_ERROR), |frame| {
                (frame.debug_data().clone(), frame.reason())
            });

        match (ours, theirs) {
            (Reason::NO_ERROR, Reason::NO_ERROR) => Ok(()),
            (ours, Reason::NO_ERROR) => Err(Error::GoAway(Bytes::new(), ours, initiator)),
            // If both sides reported an error, give their
            // error back to th user. We assume our error
            // was a consequence of their error, and less
            // important.
            (_, theirs) => Err(Error::remote_go_away(debug_data, theirs)),
        }
    }

    /// Handles a frame read from the peer; `true` when the connection is done.
    fn handle_received<R>(&mut self, frame: Option<Frame>, codec: &mut R) -> Result<bool, Error>
    where
        R: CodecRead + ?Sized,
    {
        match self.as_dyn().recv_frame(frame)? {
            ReceivedFrame::Settings(frame) => {
                self.settings
                    .recv_settings(frame, codec, &mut self.streams)?;
            }
            ReceivedFrame::Refused(id) => {
                debug_assert!(self.pending_refusal.is_none());
                self.pending_refusal = Some(id);
            }
            ReceivedFrame::Continue => (),
            ReceivedFrame::Done => return Ok(true),
        }
        Ok(false)
    }

    fn as_dyn(&mut self) -> DynConnection<'_, B> {
        let ConnectionInner {
            state,
            go_away,
            streams,
            error,
            ping_pong,
            ..
        } = self;
        let streams = streams.as_dyn();
        DynConnection {
            state,
            go_away,
            streams,
            error,
            ping_pong,
        }
    }
}

impl<B> DynConnection<'_, B>
where
    B: Buf,
{
    fn go_away(&mut self, id: StreamId, e: Reason) {
        let frame = frame::GoAway::new(id, e);
        self.streams.send_go_away(id);
        self.go_away.go_away(frame);
    }

    fn go_away_now(&mut self, e: Reason) {
        let last_processed_id = self.streams.last_processed_id();
        let frame = frame::GoAway::new(last_processed_id, e);
        self.go_away.go_away_now(frame);
    }

    fn go_away_now_data(&mut self, e: Reason, data: Bytes) {
        let last_processed_id = self.streams.last_processed_id();
        let frame = frame::GoAway::with_debug_data(last_processed_id, e, data);
        self.go_away.go_away_now(frame);
    }

    fn go_away_from_user(&mut self, e: Reason) {
        let last_processed_id = self.streams.last_processed_id();
        let frame = frame::GoAway::new(last_processed_id, e);
        self.go_away.go_away_from_user(frame);

        // Notify all streams of reason we're abruptly closing.
        self.streams.handle_error(Error::user_go_away(e));
    }

    fn handle_poll2_result(&mut self, result: Result<(), Error>) -> Result<(), Error> {
        match result {
            // The connection has shutdown normally
            Ok(()) => {
                *self.state = State::Closing(Reason::NO_ERROR, Initiator::Library);
                Ok(())
            }
            // Attempting to read a frame resulted in a connection level
            // error. This is handled by setting a GOAWAY frame followed by
            // terminating the connection.
            Err(Error::GoAway(debug_data, reason, initiator)) => {
                self.handle_go_away(reason, debug_data, initiator);
                Ok(())
            }
            // Attempting to read a frame resulted in a stream level error.
            // Locally detected stream errors are reported to the peer with
            // RST_STREAM. Remotely initiated resets have already been applied
            // by the streams state machine and must not be echoed back.
            Err(Error::Reset(id, reason, initiator)) => {
                if initiator == Initiator::Remote {
                    tracing::trace!(?id, ?reason, ?initiator, "stream reset");
                    return Ok(());
                }

                debug_assert_eq!(initiator, Initiator::Library);
                tracing::trace!(?id, ?reason, ?initiator, "stream error");
                match self.streams.send_reset(id, reason) {
                    Ok(()) => (),
                    Err(crate::proto::error::GoAway { debug_data, reason }) => {
                        self.handle_go_away(reason, debug_data, Initiator::Library);
                    }
                }
                Ok(())
            }
            // Attempting to read a frame resulted in an I/O error. All
            // active streams must be reset.
            //
            // TODO: Are I/O errors recoverable?
            Err(Error::Io(kind, inner)) => {
                tracing::debug!(error = ?kind, "Connection::poll; IO error");
                // Reset all active streams
                self.streams.handle_error(Error::Io(kind, inner.clone()));
                self.end_after_io_error(kind, inner)
            }
        }
    }

    /// [`Self::handle_poll2_result`] for an error the streams already have.
    // Concord: the split connection records its write errors before it releases the writer.
    fn handle_published_error(&mut self, error: Error) -> Result<(), Error> {
        match error {
            Error::GoAway(debug_data, reason, initiator) => {
                self.close_with_go_away(reason, debug_data, initiator);
                Ok(())
            }
            Error::Io(kind, inner) => self.end_after_io_error(kind, inner),
            reset => self.handle_poll2_result(Err(reset)),
        }
    }

    fn end_after_io_error(
        &mut self,
        kind: io::ErrorKind,
        inner: Option<String>,
    ) -> Result<(), Error> {
        // Some client implementations drop the connections without notifying its peer
        // Attempting to read after the client dropped the connection results in UnexpectedEof
        // If as a server, we don't have anything more to send, just close the connection
        // without error
        //
        // See https://github.com/hyperium/hyper/issues/3427
        if self.streams.is_buffer_empty()
            && matches!(kind, io::ErrorKind::UnexpectedEof)
            && (self.streams.is_server()
                || self.error.as_ref().map(|f| f.reason() == Reason::NO_ERROR) == Some(true))
        {
            *self.state = State::Closed(Reason::NO_ERROR, Initiator::Library);
            return Ok(());
        }

        // Return the error
        Err(Error::Io(kind, inner))
    }

    fn handle_go_away(&mut self, reason: Reason, debug_data: Bytes, initiator: Initiator) {
        let e = Error::GoAway(debug_data.clone(), reason, initiator);
        tracing::debug!(error = ?e, "Connection::poll; connection error");
        if !self.is_going_away_for(reason) {
            // Reset all active streams
            self.streams.handle_error(e);
        }
        self.close_with_go_away(reason, debug_data, initiator);
    }

    fn is_going_away_for(&self, reason: Reason) -> bool {
        self.go_away
            .going_away()
            .map_or(false, |frame| frame.reason() == reason)
    }

    fn close_with_go_away(&mut self, reason: Reason, debug_data: Bytes, initiator: Initiator) {
        // We may have already sent a GOAWAY for this error,
        // if so, don't send another, just flush and close up.
        if self.is_going_away_for(reason) {
            tracing::trace!("    -> already going away");
            *self.state = State::Closing(reason, initiator);
            return;
        }
        self.go_away_now_data(reason, debug_data);
    }

    fn recv_frame(&mut self, frame: Option<Frame>) -> Result<ReceivedFrame, Error> {
        use crate::frame::Frame::*;
        match frame {
            Some(Headers(frame)) => {
                tracing::trace!(?frame, "recv HEADERS");
                match self.streams.recv_headers(frame)? {
                    streams::RecvOutcome::Processed => (),
                    streams::RecvOutcome::Refused(id) => return Ok(ReceivedFrame::Refused(id)),
                }
            }
            Some(Data(frame)) => {
                tracing::trace!(?frame, "recv DATA");
                self.streams.recv_data(frame)?;
            }
            Some(Reset(frame)) => {
                tracing::trace!(?frame, "recv RST_STREAM");
                self.streams.recv_reset(frame)?;
            }
            Some(PushPromise(frame)) => {
                tracing::trace!(?frame, "recv PUSH_PROMISE");
                match self.streams.recv_push_promise(frame)? {
                    streams::RecvOutcome::Processed => (),
                    streams::RecvOutcome::Refused(id) => return Ok(ReceivedFrame::Refused(id)),
                }
            }
            Some(Settings(frame)) => {
                tracing::trace!(?frame, "recv SETTINGS");
                return Ok(ReceivedFrame::Settings(frame));
            }
            Some(GoAway(frame)) => {
                tracing::trace!(?frame, "recv GOAWAY");
                // This should prevent starting new streams,
                // but should allow continuing to process current streams
                // until they are all EOS. Once they are, State should
                // transition to GoAway.
                self.streams.recv_go_away(&frame)?;
                *self.error = Some(frame);
            }
            Some(Ping(frame)) => {
                tracing::trace!(?frame, "recv PING");
                let status = self.ping_pong.recv_ping(frame);
                if status.is_shutdown() {
                    assert!(
                        self.go_away.is_going_away(),
                        "received unexpected shutdown ping"
                    );

                    let last_processed_id = self.streams.last_processed_id();
                    self.go_away(last_processed_id, Reason::NO_ERROR);
                }
            }
            Some(WindowUpdate(frame)) => {
                tracing::trace!(?frame, "recv WINDOW_UPDATE");
                self.streams.recv_window_update(frame)?;
            }
            Some(Priority(frame)) => {
                tracing::trace!(?frame, "recv PRIORITY");
                // TODO: handle
            }
            None => {
                tracing::trace!("codec closed");
                self.streams.recv_eof(false).expect("mutex poisoned");
                return Ok(ReceivedFrame::Done);
            }
        }
        Ok(ReceivedFrame::Continue)
    }
}

enum ReceivedFrame {
    Refused(StreamId),
    Settings(frame::Settings),
    Continue,
    Done,
}

impl<B: Buf> ConnectionInner<client::Peer, B> {
    pub(crate) fn streams(&self) -> &Streams<B, client::Peer> {
        &self.streams
    }
}

impl<T, P: Peer, B: Buf> Deref for Connection<T, P, B> {
    type Target = ConnectionInner<P, B>;

    fn deref(&self) -> &Self::Target {
        &self.inner
    }
}

impl<T, P: Peer, B: Buf> DerefMut for Connection<T, P, B> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.inner
    }
}

impl<T, B> Connection<T, server::Peer, B>
where
    T: AsyncRead + AsyncWrite + Unpin,
    B: Buf,
{
    pub fn next_incoming(&mut self) -> Option<StreamRef<B>> {
        self.inner.streams.next_incoming()
    }

    // Graceful shutdown only makes sense for server peers.
    pub fn go_away_gracefully(&mut self) {
        if self.inner.go_away.is_going_away() {
            // No reason to start a new one.
            return;
        }

        // According to http://httpwg.org/specs/rfc7540.html#GOAWAY:
        //
        // > A server that is attempting to gracefully shut down a connection
        // > SHOULD send an initial GOAWAY frame with the last stream
        // > identifier set to 2^31-1 and a NO_ERROR code. This signals to the
        // > client that a shutdown is imminent and that initiating further
        // > requests is prohibited. After allowing time for any in-flight
        // > stream creation (at least one round-trip time), the server can
        // > send another GOAWAY frame with an updated last stream identifier.
        // > This ensures that a connection can be cleanly shut down without
        // > losing requests.
        self.inner.as_dyn().go_away(StreamId::MAX, Reason::NO_ERROR);

        // We take the advice of waiting 1 RTT literally, and wait
        // for a pong before proceeding.
        self.inner.ping_pong.ping_shutdown();
    }
}

impl<T, P, B> Drop for Connection<T, P, B>
where
    P: Peer,
    B: Buf,
{
    fn drop(&mut self) {
        // Ignore errors as this indicates that the mutex is poisoned.
        let _ = self.inner.streams.recv_eof(true);
    }
}

// Concord: opt-in split-I/O client connection. `FramedRead<R>` stays exclusively on
// the connection task (so inbound WINDOW_UPDATE/DATA/control frames are never blocked
// by outbound backpressure), while outbound frames share `DirectWriter<B>` with
// direct-writing client `SendStream`s.
#[derive(Debug)]
pub(crate) struct SplitConnection<R, B: Buf = Bytes> {
    read: SplitRead<R>,
    writer: Arc<DirectWriter<B>>,
    inner: ConnectionInner<client::Peer, B>,
}

impl<R, B> SplitConnection<R, B>
where
    R: AsyncRead + Unpin,
    B: Buf,
{
    pub(crate) fn new(
        read: SplitRead<R>,
        sink: Box<dyn FrameSink<Prioritized<B>>>,
        config: Config,
    ) -> SplitConnection<R, B> {
        let (streams, writer) = Streams::new_split(streams_config(&config), sink);
        let span =
            tracing::debug_span!(parent: None, "SplitConnection", peer = %client::Peer::NAME);
        span.follows_from(tracing::Span::current());
        SplitConnection {
            read,
            writer,
            inner: ConnectionInner::new(config.settings, streams, span),
        }
    }

    pub(crate) fn writer(&self) -> &DirectWriter<B> {
        &self.writer
    }

    fn has_pending_control(&self) -> bool {
        self.inner.go_away.has_pending()
            || self.inner.ping_pong.has_pending()
            || self.inner.settings.has_pending()
            || self.inner.pending_refusal.is_some()
    }

    /// Finish any residual frame buffered in `sink` without blocking inbound reads.
    fn poll_finish_in_flight(&mut self, cx: &mut Context) -> Poll<Result<(), Error>> {
        let state = self.writer.lock();
        if !state.needs_flush() {
            return Poll::Ready(Ok(()));
        }
        finish_split(state, &self.inner.streams, cx).map_ok(|_| ())
    }

    fn poll_control_frames(&mut self, cx: &mut Context) -> Poll<Result<Option<()>, Error>> {
        let mut state = ready!(acquire_writer(&self.writer, &mut self.inner.streams, cx))?;

        let go_away_res = match state.poll_with_sink(cx, |io_cx, sink| {
            self.inner.go_away.send_pending_go_away(io_cx, sink)
        }) {
            Ok(poll) => poll,
            Err(io_err) => Poll::Ready(Some(Err(io_err))),
        };
        let go_away_res = match go_away_res {
            Poll::Pending => {
                DirectWriterState::unlock_pending(state);
                return Poll::Pending;
            }
            Poll::Ready(Some(Err(io_err))) => {
                return Poll::Ready(Err(fail_split_io(state, &self.inner.streams, io_err)));
            }
            Poll::Ready(Some(Ok(reason))) => Some(reason),
            Poll::Ready(None) => None,
        };

        if let Some(reason) = go_away_res {
            if let Some(outcome) = self.inner.close_after_go_away(reason) {
                // Flush the buffered GOAWAY frame before transitioning to Closing/Closed.
                ready!(finish_split(state, &self.inner.streams, cx))?;
                return Poll::Ready(outcome.map(Some));
            }
        }

        let ready_res: Poll<Result<(), Error>> = match state
            .poll_with_sink(cx, |io_cx, sink| self.inner.poll_send_control(io_cx, sink))
        {
            Ok(poll) => poll,
            Err(io_err) => Poll::Ready(Err(io_err.into())),
        };

        match ready_res {
            Poll::Pending => {
                DirectWriterState::unlock_pending(state);
                return Poll::Pending;
            }
            Poll::Ready(Err(err)) => {
                // Concord: record connection error under writer -> streams lock order before
                // waking waiters so woken direct writers observe the protocol/IO error instead
                // of BrokenPipe.
                self.inner.streams.as_dyn().handle_error(err.clone());
                if matches!(err, Error::Io(..)) {
                    DirectWriterState::drop_sink(state);
                } else {
                    // Concord: protocol errors keep the sink so already-buffered control
                    // frames, GOAWAY, and shutdown can still flush before closing.
                    DirectWriterState::shut_out_streams(state);
                }
                return Poll::Ready(Err(err));
            }
            Poll::Ready(Ok(())) => {}
        }

        ready!(finish_split(state, &self.inner.streams, cx))?;
        Poll::Ready(Ok(None))
    }

    fn poll_streams_complete(&mut self, cx: &mut Context) -> Poll<Result<(), Error>> {
        loop {
            if self.inner.streams.register_conn_task_if_idle(cx) {
                return Poll::Ready(Ok(()));
            }
            let mut state = ready!(acquire_writer(&self.writer, &mut self.inner.streams, cx))?;

            let codec_full = match state
                .sink_mut()
                .and_then(|sink| self.inner.streams.buffer_pending_for_split(cx, sink))
            {
                Ok(codec_full) => codec_full,
                Err(io_err) => {
                    return Poll::Ready(Err(fail_split_io(state, &self.inner.streams, io_err)));
                }
            };

            let reclaimed = ready!(finish_split(state, &self.inner.streams, cx))?;

            if codec_full || reclaimed {
                continue;
            }
            return Poll::Ready(Ok(()));
        }
    }

    fn poll2(&mut self, cx: &mut Context) -> Poll<Result<(), Failure>> {
        self.inner.streams.clear_expired_reset_streams();

        loop {
            self.inner.ping_pong.register_user_ping_waker(cx);
            if self.has_pending_control() {
                let closed = ready!(self.poll_control_frames(cx)).map_err(Failure::Published)?;
                if closed.is_some() {
                    return Poll::Ready(Ok(()));
                }
            }

            let frame = ready!(Pin::new(&mut self.read)
                .poll_next(cx)
                .map_err(Failure::Read)?);
            let received = self.inner.handle_received(frame, &mut self.read);
            if received.map_err(Failure::Read)? {
                return Poll::Ready(Ok(()));
            }
        }
    }

    pub(crate) fn poll(&mut self, cx: &mut Context) -> Poll<Result<(), Error>> {
        let result = ready!(self.poll_state(cx));
        // Every outcome ends the connection, so the write half closes with it.
        DirectWriterState::drop_sink(self.writer.lock());
        Poll::Ready(result)
    }

    fn poll_state(&mut self, cx: &mut Context) -> Poll<Result<(), Error>> {
        let span = self.inner.span.clone();
        let _e = span.enter();

        loop {
            match self.inner.state {
                State::Open => {
                    // Propagate fatal write I/O errors observed on a direct-writing stream.
                    if let Some(err @ Error::Io(_, _)) = self.inner.streams.conn_error() {
                        return Poll::Ready(Err(err));
                    }

                    // Progress any in-flight frame in `sink` (whether started by a stream or
                    // the connection) without blocking inbound reads if no control frame is pending.
                    let flush_res = self.poll_finish_in_flight(cx);
                    if let Poll::Ready(Err(err)) = flush_res {
                        self.inner.as_dyn().handle_published_error(err)?;
                        continue;
                    }

                    let result = match self.poll2(cx) {
                        Poll::Ready(result) => result,
                        Poll::Pending => {
                            if flush_res.is_pending() || self.has_pending_control() {
                                return Poll::Pending;
                            }
                            match self.poll_streams_complete(cx) {
                                Poll::Pending => return Poll::Pending,
                                Poll::Ready(Err(err)) => {
                                    self.inner.as_dyn().handle_published_error(err)?;
                                    continue;
                                }
                                Poll::Ready(Ok(())) => {}
                            }

                            if self.inner.go_away_if_idle() {
                                continue;
                            }

                            // Concord: re-check after registering `actions.task` so a direct
                            // writer that buffered a frame or hit a fatal I/O error concurrently
                            // cannot leave `SplitConnection` parked.
                            if matches!(self.inner.streams.conn_error(), Some(Error::Io(_, _)))
                                || self.writer.needs_flush()
                            {
                                continue;
                            }

                            return Poll::Pending;
                        }
                    };

                    let mut conn = self.inner.as_dyn();
                    match result {
                        Ok(()) => conn.handle_poll2_result(Ok(()))?,
                        Err(Failure::Read(err)) => conn.handle_poll2_result(Err(err))?,
                        Err(Failure::Published(err)) => conn.handle_published_error(err)?,
                    }
                }
                State::Closing(reason, initiator) => {
                    let mut state = self.writer.lock();
                    // Concord: reject new direct writes while finishing any already-buffered
                    // frame (such as an EOS in `poll_shutdown`) so `flush_seq` advances before
                    // the streams are shut out and `sink.shutdown` runs.
                    state.begin_closing();
                    let (mut state, flushed) = flush_split(state, &self.inner.streams, cx)?;
                    if flushed.is_pending() {
                        let wakers = state.drain_write_waiters();
                        drop(state);
                        crate::proto::direct_writer::wake_all(wakers);
                        return Poll::Pending;
                    }
                    let shutdown_res = match state.sink_mut() {
                        Ok(sink) => sink.shutdown(cx),
                        Err(_) => Poll::Ready(Ok(())),
                    };
                    match shutdown_res {
                        Poll::Pending => {
                            DirectWriterState::shut_out_streams(state);
                            return Poll::Pending;
                        }
                        Poll::Ready(Err(io_err)) => {
                            return Poll::Ready(Err(fail_split_io(
                                state,
                                &self.inner.streams,
                                io_err,
                            )));
                        }
                        // `poll` drops the writer and wakes whoever still waits on it.
                        Poll::Ready(Ok(())) => drop(state),
                    }
                    self.inner.state = State::Closed(reason, initiator);
                }
                State::Closed(reason, initiator) => {
                    return Poll::Ready(self.inner.take_error(reason, initiator));
                }
            }
        }
    }
}

/// What ends a split connection's receive step: a read error, or one the streams already have.
enum Failure {
    Read(Error),
    Published(Error),
}

/// Records an outbound I/O error under `writer -> streams` lock order and fails the writer.
fn fail_split_io<B: Buf>(
    state: MutexGuard<'_, DirectWriterState<B>>,
    streams: &Streams<B, client::Peer>,
    io_err: io::Error,
) -> Error {
    let err = Error::Io(io_err.kind(), Some(io_err.to_string()));
    streams.as_dyn().handle_error(err);
    DirectWriterState::drop_sink(state);
    io_err.into()
}

/// Flushes what `sink` still buffers for the connection task, handing the writer back with whether
/// a stream's frame was reclaimed. A write error fails the connection here.
fn flush_split<'a, B: Buf>(
    mut state: MutexGuard<'a, DirectWriterState<B>>,
    streams: &Streams<B, client::Peer>,
    cx: &mut Context,
) -> Result<(MutexGuard<'a, DirectWriterState<B>>, Poll<bool>), Error> {
    let mut reclaimed = false;
    match state.poll_flush_sink_for_conn(cx, |sink| {
        reclaimed = streams.reclaim_written_frame_for_split(sink);
    }) {
        Poll::Pending => Ok((state, Poll::Pending)),
        Poll::Ready(Ok(())) => Ok((state, Poll::Ready(reclaimed))),
        Poll::Ready(Err(io_err)) => Err(fail_split_io(state, streams, io_err)),
    }
}

/// [`flush_split`] for a connection that keeps running: hands the writer on to the streams.
fn finish_split<B: Buf>(
    state: MutexGuard<'_, DirectWriterState<B>>,
    streams: &Streams<B, client::Peer>,
    cx: &mut Context,
) -> Poll<Result<bool, Error>> {
    let (state, flushed) = flush_split(state, streams, cx)?;
    let Poll::Ready(reclaimed) = flushed else {
        DirectWriterState::unlock_pending(state);
        return Poll::Pending;
    };
    DirectWriterState::release(state);
    Poll::Ready(Ok(reclaimed))
}

/// Takes the shared writer for the split connection's own frames, finishing any residual frame
/// buffered in `sink` first.
fn acquire_writer<'a, B: Buf>(
    writer: &'a DirectWriter<B>,
    streams: &mut Streams<B, client::Peer>,
    cx: &mut Context,
) -> Poll<Result<MutexGuard<'a, DirectWriterState<B>>, Error>> {
    let mut state = writer.lock();
    let acquired = state.poll_acquire_for_connection(cx, |sink| {
        streams.reclaim_written_frame_for_split(sink);
    });
    match acquired {
        Poll::Pending => {
            DirectWriterState::unlock_pending(state);
            Poll::Pending
        }
        Poll::Ready(Ok(())) => Poll::Ready(Ok(state)),
        Poll::Ready(Err(io_err)) => Poll::Ready(Err(fail_split_io(state, streams, io_err))),
    }
}

impl<R, B: Buf> Deref for SplitConnection<R, B> {
    type Target = ConnectionInner<client::Peer, B>;

    fn deref(&self) -> &Self::Target {
        &self.inner
    }
}

impl<R, B: Buf> DerefMut for SplitConnection<R, B> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.inner
    }
}

impl<R, B> Drop for SplitConnection<R, B>
where
    B: Buf,
{
    fn drop(&mut self) {
        // Concord: drop the write half before recv_eof so woken
        // direct writers immediately take the lost_writer_error fast path.
        DirectWriterState::drop_sink(self.writer.lock());
        let _ = self.inner.streams.recv_eof(true);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn auto_data_frame_budget_scales_with_connection_window() {
        assert_eq!(
            DataFrameBudget::Auto.resolve(None),
            DEFAULT_INITIAL_WINDOW_SIZE as usize / 2
        );
        assert_eq!(
            DataFrameBudget::Auto.resolve(Some(DEFAULT_INITIAL_WINDOW_SIZE)),
            DEFAULT_INITIAL_WINDOW_SIZE as usize / 2
        );
        assert_eq!(DataFrameBudget::Auto.resolve(Some(1024 * 1024)), 512 * 1024);
    }

    #[test]
    fn auto_data_frame_budget_has_minimum() {
        assert_eq!(
            DataFrameBudget::Auto.resolve(Some(1)),
            DEFAULT_DATA_FRAME_BUDGET
        );
        assert_eq!(
            DataFrameBudget::Auto.resolve(Some(MAX_WINDOW_SIZE)),
            MAX_WINDOW_SIZE as usize / 2
        );
    }

    #[test]
    fn configured_data_frame_budget_is_unchanged() {
        assert_eq!(
            DataFrameBudget::Configured(123).resolve(Some(MAX_WINDOW_SIZE)),
            123
        );
    }
}
