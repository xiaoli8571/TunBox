use std::error::Error;
use std::sync::Arc;
use std::{fmt, io};

/// Failures a caller reacts to rather than just reports. They travel inside an
/// `io::Error`, so the layers of `connect` keep one error type.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum CoreError {
    #[error("reject loopback connection to {0}")]
    Loopback(String),
    #[error("dialer proxy loop through {0}")]
    DialerLoop(String),
    /// The dial was told to keep off the node. Nothing was sent, and it says nothing about
    /// the node or the groups on the way.
    #[error("this connection may not go through {0}")]
    BarredNode(String),
    #[error("proxy {0} not found")]
    UnknownNode(String),
    #[error("proxy {0} is not supported by this core")]
    QuarantinedNode(String),
    #[error("the process is out of file descriptors")]
    FdPressure,
    #[error("no IP found for {0}")]
    IpNotFound(String),
    #[error("IPv6 is disabled")]
    Ipv6Disabled,
    #[error("connection rejected by {0}")]
    Rejected(String),
    #[error("{0} does not support UDP")]
    UdpUnsupported(String),
    /// The node answered, and its answer says the target refused or could not be reached.
    #[error("{0}")]
    TargetRefused(String),
}

impl CoreError {
    pub fn of(err: &io::Error) -> Option<&CoreError> {
        err.get_ref()?.downcast_ref()
    }

    /// The first `CoreError` down the causes, as Go's `errors.As` finds one. A [`Joined`] has no
    /// one cause, so the search ends there: one attempt kept off a node says nothing of the others
    /// that failed.
    pub fn find(err: &io::Error) -> Option<&CoreError> {
        let mut next: Option<&(dyn Error + 'static)> = err.get_ref().map(|inner| inner as _);
        while let Some(current) = next {
            if let Some(core) = current.downcast_ref::<CoreError>() {
                return Some(core);
            }
            next = match current.downcast_ref::<io::Error>() {
                Some(io) => io.get_ref().map(|inner| inner as _),
                None => current.source(),
            };
        }
        None
    }
}

impl From<CoreError> for io::Error {
    fn from(err: CoreError) -> Self {
        let kind = match err {
            CoreError::Rejected(_) | CoreError::Loopback(_) => io::ErrorKind::ConnectionRefused,
            CoreError::UdpUnsupported(_) => io::ErrorKind::Unsupported,
            _ => io::ErrorKind::Other,
        };
        io::Error::new(kind, err)
    }
}

pub fn io_error(message: impl Into<String>) -> io::Error {
    io::Error::other(message.into())
}

/// These come from the target, not from the path to it, so a retry cannot help.
pub fn no_retry(err: &io::Error) -> bool {
    matches!(
        CoreError::of(err),
        Some(
            CoreError::Loopback(_)
                | CoreError::IpNotFound(_)
                | CoreError::Ipv6Disabled
                | CoreError::Rejected(_)
                | CoreError::QuarantinedNode(_)
                | CoreError::DialerLoop(_)
                | CoreError::BarredNode(_)
                | CoreError::UnknownNode(_)
                | CoreError::UdpUnsupported(_)
        )
    )
}

/// Failures of several attempts kept as one error, as Go's `errors.Join` keeps them.
#[derive(Debug)]
pub struct Joined(pub Vec<io::Error>);

impl fmt::Display for Joined {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (index, err) in self.0.iter().enumerate() {
            if index > 0 {
                f.write_str("; ")?;
            }
            fmt::Display::fmt(err, f)?;
        }
        Ok(())
    }
}

impl Error for Joined {}

/// One failure handed to every caller that waited on it. `source` yields the original itself: an
/// `Arc` as the payload would skip to the original's own causes and hide what the original carries.
#[derive(Debug)]
struct Shared(Arc<io::Error>);

impl fmt::Display for Shared {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

impl Error for Shared {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        Some(self.0.as_ref())
    }
}

/// `err` for one more of the callers that share it, with its kind and causes. A [`CoreError`] it
/// carries directly comes back as its own, so [`CoreError::of`] still reads it.
pub fn shared(err: &Arc<io::Error>) -> io::Error {
    match CoreError::of(err) {
        Some(core) => core.clone().into(),
        None => io::Error::new(err.kind(), Shared(Arc::clone(err))),
    }
}

/// An error with what was being done in front of it, as Go's `fmt.Errorf("...: %w", err)` makes:
/// the kind is the cause's, and the cause stays reachable, so [`is_refused`] still sees what it
/// carries.
#[derive(Debug)]
struct Context {
    what: String,
    cause: io::Error,
}

impl fmt::Display for Context {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.what, self.cause)
    }
}

impl Error for Context {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        Some(&self.cause)
    }
}

pub fn context(err: io::Error, what: impl Into<String>) -> io::Error {
    io::Error::new(
        err.kind(),
        Context {
            what: what.into(),
            cause: err,
        },
    )
}

/// Whether a peer refused the connection, judged by the innermost `io::Error` down the causes, any
/// one of a [`Joined`] counting. A [`CoreError`] anywhere on the way decides no: a refusal Concord
/// made itself, or one a node reports for its target ([`CoreError::TargetRefused`]), which counts
/// as an ordinary failure.
pub fn is_refused(err: &io::Error) -> bool {
    verdict(err).unwrap_or(false)
}

fn verdict(err: &(dyn Error + 'static)) -> Option<bool> {
    if err.is::<CoreError>() {
        return Some(false);
    }
    if let Some(Joined(errors)) = err.downcast_ref::<Joined>() {
        return Some(errors.iter().any(is_refused));
    }
    if let Some(io) = err.downcast_ref::<io::Error>() {
        let own = io.kind() == io::ErrorKind::ConnectionRefused;
        return Some(io.get_ref().and_then(|inner| verdict(inner)).unwrap_or(own));
    }
    err.source().and_then(verdict)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_core_error_survives_the_io_error() {
        let err: io::Error = CoreError::Loopback("1.1.1.1:80".into()).into();
        assert_eq!(err.kind(), io::ErrorKind::ConnectionRefused);
        assert!(no_retry(&err));
        assert!(!no_retry(&io::Error::from(io::ErrorKind::TimedOut)));
    }

    #[test]
    fn a_target_refusal_keeps_its_text_and_may_be_retried() {
        let err: io::Error = CoreError::TargetRefused("remote said no".into()).into();
        assert_eq!(err.kind(), io::ErrorKind::Other);
        assert_eq!(err.to_string(), "remote said no");
        assert!(matches!(
            CoreError::of(&err),
            Some(CoreError::TargetRefused(_))
        ));
        assert!(!no_retry(&err));
    }

    #[test]
    fn a_refusal_is_found_under_wrappers_and_in_any_joined_attempt() {
        let refused = || io::Error::from(io::ErrorKind::ConnectionRefused);
        assert!(is_refused(&refused()));
        assert!(is_refused(&io::Error::other(refused())));
        let joined = io::Error::new(
            io::ErrorKind::NetworkUnreachable,
            Joined(vec![
                io::Error::from(io::ErrorKind::NetworkUnreachable),
                refused(),
            ]),
        );
        assert!(is_refused(&joined), "{joined}");
        assert_eq!(
            joined.to_string(),
            "network unreachable; connection refused"
        );
        let timed_out = io::Error::new(
            io::ErrorKind::TimedOut,
            Joined(vec![io::Error::from(io::ErrorKind::TimedOut)]),
        );
        assert!(!is_refused(&timed_out));
    }

    #[test]
    fn a_refusal_concord_decided_is_not_a_peer_refusing() {
        let rejected: io::Error = CoreError::Rejected("REJECT".into()).into();
        assert_eq!(rejected.kind(), io::ErrorKind::ConnectionRefused);
        assert!(!is_refused(&rejected));
        let wrapped = io::Error::new(
            rejected.kind(),
            io::Error::other(CoreError::Rejected("REJECT".into())),
        );
        assert!(!is_refused(&wrapped));
        let in_context = io::Error::new(
            io::ErrorKind::ConnectionRefused,
            Layer(CoreError::Rejected("REJECT".into())),
        );
        assert!(!is_refused(&in_context));
        let reported: io::Error =
            CoreError::TargetRefused("HTTP/1.1 502 connection refused".into()).into();
        assert!(!is_refused(&io::Error::new(
            io::ErrorKind::ConnectionRefused,
            reported
        )));
    }

    #[derive(Debug, thiserror::Error)]
    #[error("dialing through a layer")]
    struct Layer(#[source] CoreError);

    #[test]
    fn find_reaches_a_core_error_under_wrappers_but_not_into_joined_attempts() {
        let barred = || io::Error::from(CoreError::BarredNode("ts".into()));
        assert!(matches!(
            CoreError::find(&context(barred(), "dial")),
            Some(CoreError::BarredNode(_))
        ));
        assert!(matches!(
            CoreError::find(&shared(&Arc::new(context(barred(), "dial")))),
            Some(CoreError::BarredNode(_))
        ));
        let layered = io::Error::new(
            io::ErrorKind::ConnectionRefused,
            Layer(CoreError::Rejected("REJECT".into())),
        );
        assert!(matches!(
            CoreError::find(&layered),
            Some(CoreError::Rejected(_))
        ));
        let joined = io::Error::new(
            io::ErrorKind::TimedOut,
            Joined(vec![io::Error::from(io::ErrorKind::TimedOut), barred()]),
        );
        assert_eq!(CoreError::find(&joined), None);
        assert_eq!(CoreError::find(&io::Error::other("plain")), None);
    }

    #[test]
    fn a_shared_failure_keeps_its_kind_causes_and_direct_core_error() {
        let direct = shared(&Arc::new(CoreError::Rejected("REJECT".into()).into()));
        assert!(matches!(
            CoreError::of(&direct),
            Some(CoreError::Rejected(_))
        ));
        assert!(!is_refused(&direct));
        let refused = shared(&Arc::new(context(
            io::Error::from(io::ErrorKind::ConnectionRefused),
            "realm connect",
        )));
        assert_eq!(refused.kind(), io::ErrorKind::ConnectionRefused);
        assert_eq!(refused.to_string(), "realm connect: connection refused");
        assert!(is_refused(&refused));
    }

    #[test]
    fn a_context_keeps_its_cause_for_the_refusal_check() {
        let local = context(
            CoreError::Rejected("REJECT".into()).into(),
            "can't resolve ip",
        );
        assert_eq!(local.kind(), io::ErrorKind::ConnectionRefused);
        assert_eq!(
            local.to_string(),
            "can't resolve ip: connection rejected by REJECT"
        );
        assert!(!is_refused(&local));
        let peer = context(
            io::Error::from(io::ErrorKind::ConnectionRefused),
            "realm connect",
        );
        assert!(is_refused(&peer), "{peer}");
    }
}
