use std::num::NonZeroU32;

/// Ceilings on the flow-control windows of a QUIC connection a host's core dials. They bound a
/// protocol's defaults and what a node configures alike. A window of zero lets no data through,
/// so neither can be one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct QuicWindowLimit {
    pub stream: NonZeroU32,
    pub connection: NonZeroU32,
}

/// As [`QuicWindowLimit`], for an HTTP/2 connection. It holds only windows HTTP/2 can keep a peer
/// to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct H2WindowLimit {
    stream: u32,
    connection: u32,
}

impl H2WindowLimit {
    /// `None` for a stream window of zero, a connection window under the 65,535 bytes a peer may
    /// send before any frame of ours reaches it (RFC 9113 §6.9.2), or either above 2^31 - 1
    /// (§6.9.1).
    pub fn new(stream: u32, connection: u32) -> Option<Self> {
        let valid =
            (1..=0x7fff_ffff).contains(&stream) && (65_535..=0x7fff_ffff).contains(&connection);
        valid.then_some(H2WindowLimit { stream, connection })
    }

    pub fn stream(self) -> u32 {
        self.stream
    }

    pub fn connection(self) -> u32 {
        self.connection
    }
}

#[cfg(test)]
mod tests {
    use super::H2WindowLimit;

    #[test]
    fn an_h2_limit_holds_only_windows_a_peer_can_be_kept_to() {
        let most = (1u32 << 31) - 1;
        for (stream, connection) in [(1, 65_535), (most, most), (512 << 10, 4 << 20)] {
            let limit = H2WindowLimit::new(stream, connection).unwrap();
            assert_eq!((limit.stream(), limit.connection()), (stream, connection));
        }
        for (stream, connection) in [
            (0, 4 << 20),
            (1, 0),
            (1, 32_768),
            (1, 65_534),
            (most + 1, 4 << 20),
            (1, most + 1),
        ] {
            assert_eq!(H2WindowLimit::new(stream, connection), None);
        }
    }
}
