use concord_netstack::{TcpBufferCeilings, TcpConfig};

use super::StackConfig;

pub(super) fn tcp_config(config: &StackConfig, buffers: Option<TcpBufferCeilings>) -> TcpConfig {
    TcpConfig {
        mtu: config.mtu,
        ..TcpConfig::default()
    }
    .within(buffers)
}

#[cfg(test)]
mod tests {
    use std::num::NonZeroU32;

    use super::*;

    #[test]
    fn a_stack_is_built_within_its_buffer_ceilings() {
        let config = |receive: u32, send: u32| {
            let config = StackConfig {
                addrs: Vec::new(),
                mtu: 1400,
                gso: false,
            };
            let ceilings = NonZeroU32::new(receive)
                .zip(NonZeroU32::new(send))
                .map(|(receive, send)| TcpBufferCeilings { receive, send });
            tcp_config(&config, ceilings)
        };
        let default = config(0, 0);
        assert_eq!(default.recv_buffer, 64 << 10);
        assert_eq!(default.recv_buffer_max, 4 << 20);
        assert_eq!(default.send_buffer_max, 2 << 20);
        let small = config(256 << 10, 192 << 10);
        assert_eq!(small.recv_buffer, 64 << 10);
        assert_eq!(small.recv_buffer_max, 256 << 10);
        assert_eq!(small.send_buffer_max, 192 << 10);
        let below_the_initial = config(32 << 10, 1);
        assert_eq!(below_the_initial.recv_buffer, 32 << 10);
        assert_eq!(below_the_initial.recv_buffer_max, 32 << 10);
        assert_eq!(below_the_initial.send_buffer_max, 1);
        let wide = config(u32::MAX, 2 << 20);
        assert_eq!(wide.recv_buffer_max, 4 << 20);
    }
}
