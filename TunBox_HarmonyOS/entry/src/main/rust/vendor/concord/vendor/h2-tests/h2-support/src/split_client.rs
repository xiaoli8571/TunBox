//! Parameterizes upstream `h2-tests` client handshakes over `client::Builder::handshake_split`.

use bytes::{Buf, Bytes};
use std::future::Future;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, ReadHalf};

pub use h2::client::{
    PushPromise, PushPromises, PushedResponseFuture, ReadySendRequest, ResponseFuture, SendRequest,
};

pub type Connection<T, B = Bytes> = h2::client::SplitConnection<ReadHalf<T>, B>;

pub fn handshake<T>(
    io: T,
) -> impl Future<Output = Result<(SendRequest<Bytes>, Connection<T, Bytes>), h2::Error>>
where
    T: AsyncRead + AsyncWrite + Send + Unpin + 'static,
{
    Builder::new().handshake(io)
}

#[derive(Clone, Debug, Default)]
pub struct Builder(h2::client::Builder);

impl Builder {
    pub fn new() -> Self {
        Builder(h2::client::Builder::new())
    }

    pub fn initial_window_size(&mut self, size: u32) -> &mut Self {
        self.0.initial_window_size(size);
        self
    }

    pub fn initial_connection_window_size(&mut self, size: u32) -> &mut Self {
        self.0.initial_connection_window_size(size);
        self
    }

    pub fn max_frame_size(&mut self, max: u32) -> &mut Self {
        self.0.max_frame_size(max);
        self
    }

    pub fn max_header_list_size(&mut self, max: u32) -> &mut Self {
        self.0.max_header_list_size(max);
        self
    }

    pub fn max_concurrent_streams(&mut self, max: u32) -> &mut Self {
        self.0.max_concurrent_streams(max);
        self
    }

    pub fn initial_max_send_streams(&mut self, initial: usize) -> &mut Self {
        self.0.initial_max_send_streams(initial);
        self
    }

    pub fn max_concurrent_reset_streams(&mut self, max: usize) -> &mut Self {
        self.0.max_concurrent_reset_streams(max);
        self
    }

    pub fn reset_stream_duration(&mut self, dur: Duration) -> &mut Self {
        self.0.reset_stream_duration(dur);
        self
    }

    pub fn max_local_error_reset_streams(&mut self, max: Option<usize>) -> &mut Self {
        self.0.max_local_error_reset_streams(max);
        self
    }

    pub fn max_pending_accept_reset_streams(&mut self, max: usize) -> &mut Self {
        self.0.max_pending_accept_reset_streams(max);
        self
    }

    pub fn max_send_buffer_size(&mut self, max: usize) -> &mut Self {
        self.0.max_send_buffer_size(max);
        self
    }

    pub fn enable_push(&mut self, enabled: bool) -> &mut Self {
        self.0.enable_push(enabled);
        self
    }

    pub fn header_table_size(&mut self, size: u32) -> &mut Self {
        self.0.header_table_size(size);
        self
    }

    pub fn initial_stream_id(&mut self, stream_id: u32) -> &mut Self {
        self.0.initial_stream_id(stream_id);
        self
    }

    pub fn handshake<T, B>(
        &self,
        io: T,
    ) -> impl Future<Output = Result<(SendRequest<B>, Connection<T, B>), h2::Error>>
    where
        T: AsyncRead + AsyncWrite + Send + Unpin + 'static,
        B: Buf + Send + 'static,
    {
        let (read, write) = tokio::io::split(io);
        self.0.handshake_split(read, write)
    }
}
