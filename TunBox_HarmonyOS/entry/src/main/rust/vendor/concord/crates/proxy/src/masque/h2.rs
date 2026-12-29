use std::io;
use std::time::Duration;

use concord_common::{BoxStream, DialCx};
use concord_quic::io_error;
use concord_transport::h2io::{H2Body, Incoming, client_builder_within, spawn_handshake};
use http::{Method, Request, Uri};

use super::config::Config;

const PING_INTERVAL: Duration = Duration::from_secs(30);

pub(super) async fn connect(config: &Config, cx: &DialCx<'_>) -> io::Result<BoxStream> {
    let io = config.link.egress.dial(cx, &config.link.server).await?;
    let tls = concord_tls::connect_config(&config.tls, &config.sni, io).await?;
    if tls.negotiated_alpn() != Some(b"h2") {
        return Err(io::Error::other("MASQUE server did not negotiate h2"));
    }
    let tasks = &config.link.tasks;
    connect_io(Box::new(tls), &config.uri, tasks, config.h2_windows).await
}

pub(super) async fn connect_io(
    io: BoxStream,
    uri: &Uri,
    tasks: &concord_common::Tasks,
    windows: Option<concord_common::H2WindowLimit>,
) -> io::Result<BoxStream> {
    let authority = uri
        .authority()
        .ok_or_else(|| io::Error::other("MASQUE URI has no authority"))?;
    let authority = if authority.port().is_some() {
        authority.to_string()
    } else {
        format!("{}:443", authority.as_str())
    };
    let uri = Uri::builder()
        .authority(authority)
        .build()
        .map_err(io_error)?;
    let request = Request::builder()
        .method(Method::CONNECT)
        .uri(uri)
        .header("cf-connect-proto", "cf-connect-ip")
        .header("pq-enabled", "false")
        .header("accept-encoding", "gzip")
        .body(())
        .map_err(io_error)?;
    let builder = client_builder_within(windows);
    let (sender, _) = spawn_handshake(&builder, io, tasks, Some(PING_INTERVAL)).await?;
    let mut sender = sender.ready().await.map_err(io_error)?;
    let (response, send) = sender.send_request(request, false).map_err(io_error)?;
    let response = response.await.map_err(io_error)?;
    if response.status() != http::StatusCode::OK {
        return Err(io::Error::other(format!(
            "MASQUE CONNECT rejected: {}",
            response.status()
        )));
    }
    Ok(Box::new(H2Body::new(
        send,
        Incoming::Body(response.into_body()),
    )))
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream, duplex};
    use tokio::time::{Instant, sleep};

    use super::*;

    const SETTINGS: [u8; 9] = [0, 0, 0, 4, 0, 0, 0, 0, 0];
    const STATUS_200: [u8; 10] = [0, 0, 1, 1, 4, 0, 0, 0, 1, 0x88];
    const WINDOW_UPDATE: [u8; 13] = [0, 0, 4, 8, 0, 0, 0, 0, 0, 0, 0, 0, 1];

    async fn frame(read: &mut (impl AsyncReadExt + Unpin)) -> io::Result<(u8, u8)> {
        let mut head = [0; 9];
        read.read_exact(&mut head).await?;
        let length = u32::from_be_bytes([0, head[0], head[1], head[2]]) as usize;
        read.read_exact(&mut vec![0; length]).await?;
        Ok((head[3], head[4]))
    }

    /// Returns the seconds until the client's first PING and until it closed the connection.
    async fn silent_after_a_window_update(mut far: DuplexStream) -> (u64, u64) {
        let start = Instant::now();
        far.write_all(&SETTINGS).await.unwrap();
        far.read_exact(&mut [0; 24]).await.unwrap();
        while frame(&mut far).await.unwrap().0 != 1 {}
        far.write_all(&STATUS_200).await.unwrap();
        let (mut read, mut write) = tokio::io::split(far);
        let writer = tokio::spawn(async move {
            sleep(Duration::from_secs(2)).await;
            write.write_all(&WINDOW_UPDATE).await.unwrap();
            std::future::pending::<()>().await;
        });
        let mut pinged = None;
        while let Ok(read) = frame(&mut read).await {
            if read == (6, 0) {
                pinged.get_or_insert(start.elapsed().as_secs());
            }
        }
        writer.abort();
        (
            pinged.expect("closed without a PING"),
            start.elapsed().as_secs(),
        )
    }

    #[tokio::test(start_paused = true)]
    async fn the_ping_interval_runs_from_the_last_frame_read() {
        let (near, far) = duplex(1 << 16);
        let peer = tokio::spawn(silent_after_a_window_update(far));
        let uri = Uri::from_static("https://example.com");
        let tasks = crate::testing::test_tasks();
        let _stream = connect_io(Box::new(near), &uri, &tasks, None)
            .await
            .unwrap();
        assert_eq!(peer.await.unwrap(), (32, 47));
    }
}
