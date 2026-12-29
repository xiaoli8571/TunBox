use concord_tls::{TlsRead, TlsWrite};
use tokio::io::{AsyncRead, AsyncWrite};

use super::encryption::{EncryptedRead, EncryptedWrite};

pub(crate) trait VisionRead: AsyncRead + Send + Unpin + 'static {
    type Raw: AsyncRead + Send + Unpin + ?Sized;
    fn raw_read(&mut self) -> &mut Self::Raw;
    fn has_pending_plaintext(&mut self) -> bool;
    fn drain_plaintext(&mut self, out: &mut Vec<u8>);
    fn at_record_boundary(&self) -> bool;
}

pub(crate) trait VisionWrite: AsyncWrite + Send + Unpin + 'static {
    fn raw_write(&mut self) -> &mut (dyn AsyncWrite + Send + Unpin);
}

impl VisionRead for TlsRead {
    type Raw = dyn AsyncRead + Send + Unpin;
    fn raw_read(&mut self) -> &mut Self::Raw {
        self.raw_mut()
    }
    fn has_pending_plaintext(&mut self) -> bool {
        TlsRead::has_pending_plaintext(self)
    }
    fn drain_plaintext(&mut self, out: &mut Vec<u8>) {
        self.drain_plaintext(out);
    }
    fn at_record_boundary(&self) -> bool {
        self.at_record_boundary()
    }
}

impl VisionWrite for TlsWrite {
    fn raw_write(&mut self) -> &mut (dyn AsyncWrite + Send + Unpin) {
        self.raw_mut()
    }
}

impl VisionRead for EncryptedRead {
    type Raw = dyn AsyncRead + Send + Unpin;
    fn raw_read(&mut self) -> &mut Self::Raw {
        self.raw_mut()
    }
    fn has_pending_plaintext(&mut self) -> bool {
        EncryptedRead::has_pending_plaintext(self)
    }
    fn drain_plaintext(&mut self, out: &mut Vec<u8>) {
        self.drain_plaintext(out);
    }
    fn at_record_boundary(&self) -> bool {
        self.at_record_boundary()
    }
}

impl VisionWrite for EncryptedWrite {
    fn raw_write(&mut self) -> &mut (dyn AsyncWrite + Send + Unpin) {
        self.raw_mut()
    }
}
