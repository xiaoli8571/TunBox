use std::io;
use std::ops::Range;

use concord_common::{Address, PacketBuf};

mod relay;
mod stream;

pub(crate) use self::relay::{UdpRelay, Watch};
pub(crate) use self::stream::{StreamOutbox, StreamSession};

pub(crate) enum Decoded {
    NeedMore,
    Skip(usize),
    Packet {
        /// `None` is the session's fixed remote.
        addr: Option<Address>,
        payload: Range<usize>,
        consumed: usize,
    },
}

/// Frames one datagram in front of its payload, in place.
pub(crate) trait Encoder: Send + 'static {
    fn headroom(&self) -> usize;
    fn encode(&self, pkt: &mut PacketBuf, dst: &Address) -> io::Result<()>;

    /// Writes into `head` what goes in front of a payload that leaves unchanged, and returns
    /// its length. `None` when framing rewrites the payload.
    fn prefix(&self, _dst: &Address, _head: &mut [u8]) -> Option<io::Result<usize>> {
        None
    }

    /// Appends the framed datagram to `out`; a protocol that splits one overrides this.
    fn encode_into(&self, pkt: &mut PacketBuf, dst: &Address, out: &mut Vec<u8>) -> io::Result<()> {
        self.encode(pkt, dst)?;
        out.extend_from_slice(pkt.as_slice());
        Ok(())
    }
}

pub(crate) trait Decoder: Send + 'static {
    fn decode(&mut self, input: &mut [u8]) -> io::Result<Decoded>;
}

/// Reads the header in front of a payload that arrives unchanged: its length, and where the
/// packet came from.
pub(crate) type ReadHeader = fn(&[u8]) -> io::Result<(usize, Address)>;

/// Unframes one whole datagram from a datagram carrier.
pub(crate) trait Opener: Send + Sync + 'static {
    /// Strips the framing and returns where the packet came from.
    fn open(&self, pkt: &mut PacketBuf) -> io::Result<Address>;

    /// `None` when opening rewrites the payload.
    fn header_reader(&self) -> Option<ReadHeader> {
        None
    }
}
