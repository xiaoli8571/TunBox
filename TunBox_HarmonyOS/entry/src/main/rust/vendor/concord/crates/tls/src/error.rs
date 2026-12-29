use std::borrow::Cow;
use std::io;

#[derive(Debug, thiserror::Error)]
pub enum TlsError {
    #[error("{0}")]
    Config(String),
    #[error("{0}")]
    Certificate(String),
    #[error("{0}")]
    Handshake(String),
}

impl From<TlsError> for io::Error {
    fn from(err: TlsError) -> Self {
        let kind = match err {
            TlsError::Config(_) => io::ErrorKind::InvalidInput,
            TlsError::Certificate(_) => io::ErrorKind::InvalidData,
            TlsError::Handshake(_) => io::ErrorKind::InvalidData,
        };
        io::Error::new(kind, err)
    }
}

/// A refusal from the TLS 1.3 handshake code REALITY shares with the JLS and decoy clients.
/// It reads as REALITY's until one of those names it as its own with [`relabel`].
#[derive(Debug, thiserror::Error)]
#[error("REALITY: {0}")]
pub(crate) struct Refusal(pub(crate) Cow<'static, str>);

pub(crate) fn relabel(err: io::Error, protocol: &str) -> io::Error {
    match err.get_ref().and_then(|e| e.downcast_ref::<Refusal>()) {
        Some(Refusal(message)) => io::Error::new(err.kind(), format!("{protocol}: {message}")),
        None => err,
    }
}

pub(crate) fn refused(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, Refusal(message.into()))
}

pub(crate) fn invalid_data(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.into())
}
