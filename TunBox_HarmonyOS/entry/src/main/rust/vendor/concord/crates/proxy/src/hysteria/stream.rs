use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, ready};

use concord_common::CoreError;
use concord_common::layered::{HeadRead, ReadLayer};
use tokio::io::{AsyncRead, ReadBuf};

use super::wire::{RESPONSE_LEN, parse_response_head};

enum Phase {
    Head {
        buf: [u8; RESPONSE_LEN],
        filled: usize,
    },
    Message {
        ok: bool,
        buf: Vec<u8>,
        filled: usize,
    },
    Open,
}

/// With `fast-open` the request leaves before the server has answered; the
/// answer is read, and a refusal reported, on the first read.
pub(super) struct FastOpenHead {
    phase: Phase,
}

pub(super) fn fast_open<S>(inner: S) -> HeadRead<S, FastOpenHead> {
    HeadRead::new(
        inner,
        FastOpenHead {
            phase: Phase::Head {
                buf: [0; RESPONSE_LEN],
                filled: 0,
            },
        },
    )
}

fn refused(message: &[u8]) -> io::Error {
    CoreError::TargetRefused(format!(
        "connection rejected: {}",
        String::from_utf8_lossy(message)
    ))
    .into()
}

fn fill<S: AsyncRead + Unpin + ?Sized>(
    inner: &mut S,
    cx: &mut Context<'_>,
    buf: &mut [u8],
    filled: &mut usize,
) -> Poll<io::Result<()>> {
    while *filled < buf.len() {
        let Some(rest) = buf.get_mut(*filled..) else {
            break;
        };
        let mut read = ReadBuf::new(rest);
        ready!(Pin::new(&mut *inner).poll_read(cx, &mut read))?;
        let got = read.filled().len();
        if got == 0 {
            return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
        }
        *filled += got;
    }
    Poll::Ready(Ok(()))
}

impl ReadLayer for FastOpenHead {
    fn poll_read<R: AsyncRead + Unpin + ?Sized>(
        &mut self,
        inner: &mut R,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        loop {
            match &mut self.phase {
                Phase::Open => return Pin::new(&mut *inner).poll_read(cx, out),
                Phase::Head { buf, filled } => {
                    ready!(fill(inner, cx, buf, filled))?;
                    let (response, message_len) = parse_response_head(buf);
                    if message_len == 0 {
                        if !response.ok {
                            return Poll::Ready(Err(refused(b"")));
                        }
                        self.phase = Phase::Open;
                    } else {
                        self.phase = Phase::Message {
                            ok: response.ok,
                            buf: vec![0; message_len],
                            filled: 0,
                        };
                    }
                }
                Phase::Message { ok, buf, filled } => {
                    ready!(fill(inner, cx, buf, filled))?;
                    if !*ok {
                        return Poll::Ready(Err(refused(buf)));
                    }
                    self.phase = Phase::Open;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};

    use super::*;

    #[tokio::test]
    async fn data_behind_the_response_is_kept() {
        let (near, mut far) = duplex(4096);
        let mut stream = fast_open(near);
        far.write_all(&[1, 0, 0, 0, 0, 0, 2, b'o', b'k', b'h', b'i'])
            .await
            .unwrap();
        let mut got = [0u8; 2];
        stream.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"hi");
    }

    #[tokio::test]
    async fn the_halves_work_at_once_and_shutdown_keeps_reading() {
        let (near, mut far) = duplex(4096);
        let stream: concord_common::BoxStream = Box::new(fast_open(near));
        let (mut read, mut write) = stream.into_split();
        let reader = tokio::spawn(async move {
            let mut got = Vec::new();
            read.read_to_end(&mut got).await.unwrap();
            got
        });
        far.write_all(&[1, 0, 0, 0, 0, 0, 0, b'd', b'n'])
            .await
            .unwrap();
        write.write_all(b"up").await.unwrap();
        write.shutdown().await.unwrap();
        let mut sent = Vec::new();
        let mut buf = [0u8; 8];
        while sent.len() < 2 {
            let n = far.read(&mut buf).await.unwrap();
            sent.extend_from_slice(&buf[..n]);
        }
        assert_eq!(sent, b"up");
        far.write_all(b"!").await.unwrap();
        far.shutdown().await.unwrap();
        assert_eq!(reader.await.unwrap(), b"dn!");
    }

    #[tokio::test]
    async fn a_refusal_surfaces_on_the_first_read() {
        let (near, mut far) = duplex(4096);
        let mut stream = fast_open(near);
        far.write_all(&[0, 0, 0, 0, 0, 0, 3, b'n', b'o', b'!'])
            .await
            .unwrap();
        let err = stream.read(&mut [0u8; 8]).await.unwrap_err();
        assert_eq!(err.to_string(), "connection rejected: no!");
        assert_eq!(err.kind(), io::ErrorKind::Other);
        assert!(matches!(
            CoreError::of(&err),
            Some(CoreError::TargetRefused(_))
        ));
    }

    #[tokio::test]
    async fn a_response_trickling_in_still_parses() {
        let (near, mut far) = duplex(4096);
        let mut stream = fast_open(near);
        let reader = tokio::spawn(async move {
            let mut got = [0u8; 3];
            stream.read_exact(&mut got).await.unwrap();
            got
        });
        far.write_all(&[1, 0, 0]).await.unwrap();
        tokio::task::yield_now().await;
        far.write_all(&[0, 0, 0, 0]).await.unwrap();
        tokio::task::yield_now().await;
        far.write_all(b"abc").await.unwrap();
        assert_eq!(&reader.await.unwrap(), b"abc");
    }

    #[tokio::test]
    async fn writes_go_through_before_the_answer() {
        let (near, mut far) = duplex(4096);
        let mut stream = fast_open(near);
        stream.write_all(b"early").await.unwrap();
        let mut got = [0u8; 5];
        far.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"early");
    }
}
