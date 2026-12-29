use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use concord_common::{BoxRead, BoxWrite, Stream};
use concord_quic::io_error;
use concord_transport::h3io::{H3Reader, SendFlight};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use super::h3;

pub(super) type Sent = (h3::Send, io::Result<()>);

pub(super) struct Read {
    stream: H3Reader,
    _client: Arc<h3::Client>,
}

impl AsyncRead for Read {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        self.get_mut().stream.poll_read(cx, out).map_err(io_error)
    }
}

pub(super) struct Write {
    flight: SendFlight<h3::Send>,
    _client: Arc<h3::Client>,
}

impl Drop for Write {
    fn drop(&mut self) {
        if let Some(sending) = self.flight.take_sending() {
            // Finish an already-started DATA frame before Quinn's implicit FIN.
            super::tunnel::finish_write(sending, self._client.clone());
        }
    }
}

impl AsyncWrite for Write {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.get_mut()
            .flight
            .poll_write(cx, data, |mut stream, bytes| async move {
                let result = stream.send_data(bytes).await.map_err(io_error);
                (stream, result)
            })
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.get_mut().flight.poll_drain(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.get_mut()
            .flight
            .poll_shutdown(cx, |mut stream| async move {
                let result = stream.finish().await.map_err(io_error);
                (stream, result)
            })
    }
}

pub(super) struct Body {
    read: Read,
    write: Write,
}

impl Body {
    pub(super) fn new(stream: h3::RequestStream, client: Arc<h3::Client>) -> Self {
        let (send, recv) = stream.split();
        Self {
            read: Read {
                stream: H3Reader::new(recv),
                _client: client.clone(),
            },
            write: Write {
                flight: SendFlight::new(send),
                _client: client,
            },
        }
    }
}

impl AsyncRead for Body {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().read).poll_read(cx, out)
    }
}

impl AsyncWrite for Body {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().write).poll_write(cx, data)
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().write).poll_flush(cx)
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().write).poll_shutdown(cx)
    }
}

impl Stream for Body {
    concord_common::stream_policy!(
        default: read_requirements, write_requirements, poll_read_buffer, poll_write_buffer,
            tcp, peer_addr, needs_handshake, into_tcp, direct;
        own: into_split);
    fn into_split(self: Box<Self>) -> (BoxRead, BoxWrite) {
        (Box::new(self.read), Box::new(self.write))
    }
}
