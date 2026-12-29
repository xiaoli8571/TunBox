use std::future::Future;
use std::io;

/// One message arriving from the peer.
#[derive(Debug, PartialEq, Eq)]
pub enum Incoming {
    Message(Vec<u8>),
    /// A message above the limit. The transport has already skipped its body, so
    /// the connection stays in step and the server can answer `payload_too_large`.
    Oversized {
        len: u64,
    },
}

#[derive(Debug)]
pub enum SendError {
    /// Nothing of the message reached the peer; the connection is still usable.
    Dropped(io::Error),
    /// Part of a message was written and the rest could not be, so the stream is
    /// no longer in step.
    Broken(io::Error),
}

pub trait MessageReader: Send + 'static {
    /// `None` is a clean close by the peer.
    fn recv(&mut self) -> impl Future<Output = io::Result<Option<Incoming>>> + Send;
}

pub trait MessageWriter: Send + 'static {
    fn send(&mut self, message: Vec<u8>) -> impl Future<Output = Result<(), SendError>> + Send;
}

/// All the RPC layer knows of a transport: a message in, a message out, and the end.
pub trait MessageChannel: Send + 'static {
    type Reader: MessageReader;
    type Writer: MessageWriter;

    fn split(self) -> (Self::Reader, Self::Writer);
}
