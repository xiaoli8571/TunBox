use std::borrow::Cow;
use std::future::poll_fn;
use std::io::{self, IoSlice};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Poll, ready};

use concord_common::BoxWrite;
use concord_common::stream_buffer::StreamBuffer;
use tokio::io::{AsyncWrite, AsyncWriteExt};
use tokio::sync::{mpsc, oneshot};
use tokio::time::Instant;

use super::frame::{
    CMD_FIN, CMD_PSH, CMD_SYN, Framer, HEADER, MAX_FRAME, data_frames, frame, header,
};
use super::owner::{FinRequest, SessionCloseGuard};
use super::session::{CONTROL_WRITE_TIMEOUT, ClientSession, Session};
use crate::util::lock;

pub(super) enum OwnedWrite {
    First,
    Continued,
}

pub(super) enum OwnedWriteTry {
    Done,
    Queue,
    Stale,
}

pub(super) enum ControlEnd {
    KeepOpen,
    CloseSession,
}

pub(super) struct ControlOut {
    bytes: Vec<u8>,
    deadline: Instant,
    done: oneshot::Sender<()>,
    end: ControlEnd,
}

pub(super) enum Payload {
    Open {
        sid: u32,
        head: Vec<u8>,
        client: ClientSession,
    },
    Data(Vec<u8>),
    OwnedFrame {
        frame: StreamBuffer,
        kind: OwnedWrite,
        /// The writer the frame began on, when part of it is already the connection's.
        writer: Option<FrameWriter>,
    },
}

pub(super) enum Out {
    Payload(Payload),
    Control(ControlOut),
}

pub(super) struct FrameWriter {
    pub(super) sink: BoxWrite,
    pub(super) framer: Framer,
}

async fn write_all_slices(sink: &mut BoxWrite, mut parts: [&[u8]; 3]) -> io::Result<()> {
    let mut start = 0;
    while start < parts.len() {
        let slices = [
            IoSlice::new(parts.get(start).copied().unwrap_or_default()),
            IoSlice::new(parts.get(start + 1).copied().unwrap_or_default()),
            IoSlice::new(parts.get(start + 2).copied().unwrap_or_default()),
        ];
        let count = parts.len() - start;
        let mut written = poll_fn(|cx| {
            Pin::new(&mut *sink).poll_write_vectored(cx, slices.get(..count).unwrap_or_default())
        })
        .await?;
        if written == 0 {
            return Err(io::ErrorKind::WriteZero.into());
        }
        while written > 0 && start < parts.len() {
            let part = parts.get_mut(start).ok_or(io::ErrorKind::InvalidInput)?;
            if written < part.len() {
                *part = part.get(written..).unwrap_or_default();
                break;
            }
            written -= part.len();
            start += 1;
        }
    }
    Ok(())
}

impl FrameWriter {
    async fn send_open(&mut self, sid: u32, head: Vec<u8>) -> io::Result<()> {
        let syn = header(CMD_SYN, sid, 0);
        if self.framer.buffering {
            self.framer.buffer.extend_from_slice(&syn);
            self.framer.buffering = false;
            if head.is_empty() {
                return Ok(());
            }
            let body = if head.len() <= MAX_FRAME {
                frame(CMD_PSH, sid, &head)
            } else {
                data_frames(sid, &head)
            };
            for write in self.framer.push(body) {
                self.sink.write_all(&write).await?;
            }
            return self.sink.flush().await;
        }
        if self.framer.passes_through() && head.len() <= MAX_FRAME {
            if head.is_empty() {
                self.sink.write_all(&syn).await?;
                return self.sink.flush().await;
            }
            let psh = header(CMD_PSH, sid, head.len());
            if self.sink.is_write_vectored() {
                write_all_slices(&mut self.sink, [&syn, &psh, &head]).await?;
            } else {
                let mut combined = Vec::with_capacity(2 * HEADER + head.len());
                combined.extend_from_slice(&syn);
                combined.extend_from_slice(&psh);
                combined.extend_from_slice(&head);
                self.sink.write_all(&combined).await?;
            }
            return self.sink.flush().await;
        }
        for write in self.framer.push(syn.to_vec()) {
            self.sink.write_all(&write).await?;
        }
        if !head.is_empty() {
            let body = if head.len() <= MAX_FRAME {
                frame(CMD_PSH, sid, &head)
            } else {
                data_frames(sid, &head)
            };
            for write in self.framer.push(body) {
                self.sink.write_all(&write).await?;
            }
        }
        self.sink.flush().await
    }

    async fn write_passthrough(&mut self, bytes: &[u8]) -> io::Result<()> {
        if !bytes.is_empty() {
            self.sink.write_all(bytes).await?;
        }
        self.sink.flush().await
    }

    async fn write_framed(&mut self, bytes: Vec<u8>) -> io::Result<()> {
        for write in self.framer.push(bytes) {
            self.sink.write_all(&write).await?;
        }
        if !self.framer.buffering {
            self.sink.flush().await?;
        }
        Ok(())
    }

    async fn write_data(&mut self, bytes: Cow<'_, [u8]>) -> io::Result<()> {
        if self.framer.passes_through() {
            self.write_passthrough(&bytes).await
        } else {
            self.write_framed(bytes.into_owned()).await
        }
    }

    pub(super) async fn send_payload(&mut self, payload: Payload) -> io::Result<()> {
        match payload {
            Payload::Open { sid, head, client } => {
                client.arm_synack_watch(sid);
                self.send_open(sid, head).await
            }
            Payload::OwnedFrame { frame, .. } => {
                self.write_data(Cow::Borrowed(frame.as_slice())).await
            }
            Payload::Data(bytes) => self.write_data(Cow::Owned(bytes)).await,
        }
    }
}

impl Session {
    pub(super) async fn send_control(
        self: &Arc<Self>,
        bytes: Vec<u8>,
        end: ControlEnd,
        deadline: Instant,
    ) -> bool {
        let guard = SessionCloseGuard::new(self.clone());
        let (done_tx, done_rx) = oneshot::channel();
        let out = Out::Control(ControlOut {
            bytes,
            deadline,
            done: done_tx,
            end,
        });
        let sent = tokio::time::timeout_at(deadline, async {
            let permit = tokio::select! {
                biased;
                () = self.die.cancelled() => return false,
                permit = self.out.reserve() => match permit {
                    Ok(permit) => permit,
                    Err(_) => return false,
                },
            };
            permit.send(out);
            done_rx.await.is_ok()
        })
        .await
        .unwrap_or(false);
        if sent {
            guard.disarm();
        }
        sent
    }
}

async fn write_control(writer: &mut FrameWriter, ctrl: ControlOut, session: &Session) -> bool {
    let ControlOut {
        bytes,
        deadline,
        done,
        end,
    } = ctrl;
    let ok = tokio::select! {
        biased;
        () = session.die.cancelled() => false,
        res = tokio::time::timeout_at(deadline, async {
            writer.framer.buffering = false;
            writer.write_data(Cow::Owned(bytes)).await?;
            if matches!(end, ControlEnd::CloseSession) {
                writer.sink.shutdown().await?;
            }
            io::Result::Ok(())
        }) => res.is_ok_and(|res| res.is_ok()),
    };
    if ok {
        let _ = done.send(());
        matches!(end, ControlEnd::KeepOpen)
    } else {
        false
    }
}

pub(super) async fn next_write(
    queue: &mut mpsc::Receiver<Out>,
    local: &mut Option<FrameWriter>,
    shared: &Mutex<Option<FrameWriter>>,
) -> Option<(Out, FrameWriter)> {
    if local.is_some() {
        let out = queue.recv().await?;
        return local.take().map(|writer| (out, writer));
    }
    poll_fn(|cx| {
        let mut slot = lock(shared);
        let Some(mut out) = ready!(queue.poll_recv(cx)) else {
            return Poll::Ready(None);
        };
        let carried = match &mut out {
            Out::Payload(Payload::OwnedFrame { writer, .. }) => writer.take(),
            _ => None,
        };
        Poll::Ready(carried.or_else(|| slot.take()).map(|writer| (out, writer)))
    })
    .await
}

pub(super) async fn run_fin_loop(session: Arc<Session>, mut fin_rx: mpsc::Receiver<FinRequest>) {
    loop {
        let next = tokio::select! {
            biased;
            () = session.die.cancelled() => None,
            next = fin_rx.recv() => next,
        };
        let Some((sid, deadline, end)) = next else {
            return;
        };
        let sent = session
            .send_control(frame(CMD_FIN, sid, &[]), end, deadline)
            .await;
        if !sent {
            return;
        }
    }
}

/// Takes the parked writer with the write loop, which may be dropped before it sees the close.
struct Unpark(Arc<Session>);

impl Drop for Unpark {
    fn drop(&mut self) {
        drop(lock(&self.0.writer).take());
    }
}

pub(super) async fn run_write_loop(
    session: Arc<Session>,
    mut queue: mpsc::Receiver<Out>,
    writer: FrameWriter,
    _guard: SessionCloseGuard,
) {
    let _unpark = Unpark(session.clone());
    let mut local = Some(writer);
    loop {
        let next = tokio::select! {
            biased;
            () = session.die.cancelled() => None,
            next = next_write(&mut queue, &mut local, &session.writer) => next,
        };
        let Some((out, mut writer)) = next else {
            // Between frames, so the peer can be told the connection ends.
            let idle = local.or_else(|| lock(&session.writer).take());
            if let Some(mut writer) = idle {
                let shutdown = writer.sink.shutdown();
                let _ = tokio::time::timeout(CONTROL_WRITE_TIMEOUT, shutdown).await;
            }
            return;
        };
        match out {
            Out::Control(ctrl) => {
                if !write_control(&mut writer, ctrl, &session).await {
                    return;
                }
                local = Some(writer);
            }
            Out::Payload(payload) => {
                let continued = matches!(
                    payload,
                    Payload::OwnedFrame {
                        kind: OwnedWrite::Continued,
                        ..
                    }
                );
                let sent = tokio::select! {
                    biased;
                    () = session.die.cancelled() => Err(io::ErrorKind::BrokenPipe.into()),
                    res = writer.send_payload(payload) => res,
                };
                if sent.is_err() {
                    return;
                }
                if continued && writer.framer.passes_through() {
                    let _table = lock(&session.streams);
                    match session.die.is_cancelled() {
                        true => local = Some(writer),
                        false => *lock(&session.writer) = Some(writer),
                    }
                } else {
                    local = Some(writer);
                }
            }
        }
    }
}
