use std::io;
use std::sync::Arc;

use concord_common::serve::HANDSHAKE_TIMEOUT;
use concord_common::{BoxStream, Tasks};
use futures_util::future::BoxFuture;
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::time::timeout;

use super::padding::padding_conn;
use super::smux::{SmuxSession, SmuxStream};
use super::wire::{MuxStreamRequest, read_stream_request, server_stream};
use super::yamux::YamuxSession;
use super::{MuxProtocol, h2mux};
use crate::http1::invalid;

pub type OnMuxStream =
    Arc<dyn Fn(MuxStreamRequest, BoxStream) -> BoxFuture<'static, ()> + Send + Sync>;

/// Serves one sing-mux session, as sing-mux's `Service.NewConnection` (`server.go:52-85`):
/// reads the client's session request, parses each stream's request header under
/// `HANDSHAKE_TIMEOUT`, and hands the claimed stream to `on_stream`, answering with the
/// success status before its first byte. `padding` refuses a client that does not pad.
/// Returns once the session ends.
pub async fn serve_session(
    mut conn: BoxStream,
    padding: bool,
    tasks: &Tasks,
    on_stream: OnMuxStream,
) -> io::Result<()> {
    let (protocol, padded) = read_request(&mut conn).await?;
    if padded {
        conn = padding_conn(conn);
    } else if padding {
        return Err(invalid("non-padded connection rejected"));
    }
    let session_stop = tasks.child_token();
    let _cancel = session_stop.clone().drop_guard();
    let session_tasks = tasks.with_stop(session_stop);
    match MuxProtocol::from_id(protocol) {
        Some(MuxProtocol::Smux) => {
            let (_session, mut accepted) = SmuxSession::server(conn, &session_tasks);
            while let Some(stream) = accepted.recv().await {
                claim_stream(stream, SmuxStream::claim, &session_tasks, &on_stream);
            }
        }
        Some(MuxProtocol::Yamux) => {
            let (session, mut accepted) = YamuxSession::server(conn, &session_tasks);
            while let Some(stream) = accepted.recv().await {
                claim_stream(stream, Some, &session_tasks, &on_stream);
            }
            drop(accepted);
            session.shutdown().await;
        }
        Some(MuxProtocol::H2Mux) => {
            h2mux::serve(conn, &|stream| {
                claim_stream(stream, Some, &session_tasks, &on_stream);
            })
            .await;
        }
        None => return Err(invalid(format!("unexpected protocol {protocol}"))),
    }
    Ok(())
}

fn claim_stream<S, F>(mut stream: S, finish: F, tasks: &Tasks, on_stream: &OnMuxStream)
where
    S: AsyncRead + Unpin + Send + 'static,
    F: FnOnce(S) -> Option<BoxStream> + Send + 'static,
{
    let on_stream = Arc::clone(on_stream);
    tasks.spawn(async move {
        let Ok(Ok(request)) = timeout(HANDSHAKE_TIMEOUT, read_stream_request(&mut stream)).await
        else {
            return;
        };
        let Some(stream) = finish(stream) else {
            return;
        };
        on_stream(request, server_stream(stream)).await;
    });
}

/// `ReadRequest` (`protocol.go:38-73`): the version, the protocol and, from version 1,
/// whether the client pads, with the padding it sent first.
async fn read_request(conn: &mut BoxStream) -> io::Result<(u8, bool)> {
    let version = conn.read_u8().await?;
    if version > 1 {
        return Err(invalid(format!("unsupported version: {version}")));
    }
    let protocol = conn.read_u8().await?;
    if version == 0 || conn.read_u8().await? == 0 {
        return Ok((protocol, false));
    }
    let skip = conn.read_u16().await?;
    let skipped = tokio::io::copy(
        &mut (&mut *conn).take(u64::from(skip)),
        &mut tokio::io::sink(),
    )
    .await?;
    if skipped < u64::from(skip) {
        return Err(io::ErrorKind::UnexpectedEof.into());
    }
    Ok((protocol, true))
}
