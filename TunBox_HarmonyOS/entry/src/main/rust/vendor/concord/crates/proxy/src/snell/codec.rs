use std::io;

use bytes::BytesMut;
use concord_common::stream_buffer::BufferRequirements;

use super::frame::{Chunk, Opener, Sealer};

pub(crate) trait Encode: Send + Unpin + 'static {
    fn seal_stream(&mut self, out: &mut Vec<u8>, data: &[u8]) -> io::Result<()>;
    fn seal_chunk(&mut self, out: &mut Vec<u8>, data: &[u8]) -> io::Result<()>;
    fn seal_zero(&mut self, out: &mut Vec<u8>) -> io::Result<()>;
    fn write_requirements(&self) -> BufferRequirements;
}

pub(crate) trait Decode: Send + Unpin + 'static {
    fn open(&mut self, input: &mut BytesMut, plain: &mut BytesMut) -> io::Result<Option<Chunk>>;
    fn at_chunk_boundary(&self) -> bool;
    #[cfg(feature = "server")]
    fn salt(&self) -> Option<[u8; 16]>;
    /// Exact bytes still needed from the wire to complete the current step (salt, frame
    /// header, or frame body) without over-reading past an unauthenticated first frame.
    #[cfg(feature = "server")]
    fn wanted(&self, buffered: usize) -> usize;
}

impl Encode for Sealer {
    fn seal_stream(&mut self, out: &mut Vec<u8>, data: &[u8]) -> io::Result<()> {
        self.seal_stream(out, data)
    }
    fn seal_chunk(&mut self, out: &mut Vec<u8>, data: &[u8]) -> io::Result<()> {
        self.seal_chunk(out, data)
    }
    fn seal_zero(&mut self, out: &mut Vec<u8>) -> io::Result<()> {
        self.seal_zero(out)
    }
    fn write_requirements(&self) -> BufferRequirements {
        self.write_requirements()
    }
}

impl Decode for Opener {
    fn open(&mut self, input: &mut BytesMut, plain: &mut BytesMut) -> io::Result<Option<Chunk>> {
        self.open(input, plain)
    }
    fn at_chunk_boundary(&self) -> bool {
        self.at_chunk_boundary()
    }
    #[cfg(feature = "server")]
    fn salt(&self) -> Option<[u8; 16]> {
        self.salt()
    }
    #[cfg(feature = "server")]
    fn wanted(&self, buffered: usize) -> usize {
        self.wanted(buffered)
    }
}
