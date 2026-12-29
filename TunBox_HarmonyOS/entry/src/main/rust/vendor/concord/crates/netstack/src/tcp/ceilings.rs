use std::num::NonZeroU32;

use super::TcpConfig;

/// Ceilings on what one connection of a stack buffers. Neither can be zero: a connection with no
/// room in a direction never moves data that way.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TcpBufferCeilings {
    pub receive: NonZeroU32,
    pub send: NonZeroU32,
}

impl TcpConfig {
    /// The buffers of a stack whose host set `ceilings`. A connection starts within its receive
    /// ceiling, and the ceiling only lowers the default, which sizes fixed arrays here.
    pub fn within(self, ceilings: Option<TcpBufferCeilings>) -> TcpConfig {
        let Some(ceilings) = ceilings else {
            return self;
        };
        let recv_buffer_max = self.recv_buffer_max.min(ceilings.receive.get() as usize);
        TcpConfig {
            recv_buffer: self.recv_buffer.min(recv_buffer_max),
            recv_buffer_max,
            send_buffer_max: ceilings.send.get() as usize,
            ..self
        }
    }
}
