use std::time::Duration;

pub(super) const UDP_IDLE: Duration = Duration::from_secs(300);
pub(super) const QUERY_IDLE: Duration = Duration::from_secs(10);
pub(super) const QUIC_IDLE: Duration = Duration::from_secs(30);

/// The DTLS check runs on every flow, where sing-box runs it only under a `sniff` action.
pub(crate) fn idle_for(port: u16, first: &[u8]) -> Duration {
    if is_dtls_record(first) {
        return QUIC_IDLE;
    }
    match port {
        53 | 123 | 3478 => QUERY_IDLE,
        443 => QUIC_IDLE,
        _ => UDP_IDLE,
    }
}

fn is_dtls_record(datagram: &[u8]) -> bool {
    datagram.len() >= 13
        && matches!(datagram[0], 20 | 21 | 22 | 23 | 25)
        && datagram[1] == 0xfe
        && matches!(datagram[2], 0xfd | 0xff)
}

/// In sweep ticks, which are seconds.
pub(super) fn ticks(idle: Duration) -> u32 {
    u32::try_from(idle.as_secs()).unwrap_or(u32::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;

    const DTLS_HELLO: [u8; 13] = [22, 0xfe, 0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];

    #[test]
    fn a_flow_idles_by_the_port_it_goes_to() {
        for port in [53, 123, 3478] {
            assert_eq!(idle_for(port, b"q"), Duration::from_secs(10), "port {port}");
        }
        assert_eq!(idle_for(443, b"q"), Duration::from_secs(30));
        for port in [80, 500, 4500, 5353, 27015] {
            assert_eq!(
                idle_for(port, b"q"),
                Duration::from_secs(300),
                "port {port}"
            );
        }
    }

    #[test]
    fn a_dtls_record_idles_as_dtls_on_any_port() {
        assert_eq!(idle_for(5004, &DTLS_HELLO), Duration::from_secs(30));
        assert_eq!(idle_for(53, &DTLS_HELLO), Duration::from_secs(30));
        let dtls_1_0 = [23, 0xfe, 0xff, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        assert_eq!(idle_for(5004, &dtls_1_0), Duration::from_secs(30));
    }

    #[test]
    fn only_a_whole_dtls_record_header_counts() {
        let short = &DTLS_HELLO[..12];
        let tls = [22, 0x03, 0x03, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        let mut unknown_type = DTLS_HELLO;
        unknown_type[0] = 24;
        let mut unknown_version = DTLS_HELLO;
        unknown_version[2] = 0xfe;
        for datagram in [short, &tls, &unknown_type, &unknown_version] {
            assert_eq!(idle_for(5004, datagram), UDP_IDLE, "{datagram:?}");
        }
    }
}
