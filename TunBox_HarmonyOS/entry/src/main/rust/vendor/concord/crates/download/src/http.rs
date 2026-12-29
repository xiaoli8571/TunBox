use std::sync::Arc;

use bytes::{Bytes, BytesMut};
use concord_common::budget::{BudgetExceeded, ByteBudget};
use concord_common::redirect::RedirectOrigin;
use concord_common::{Address, BoxStream, Tasks};
use concord_tls::{TlsConnector, TlsOptions, TrustStore};
use http::{HeaderMap, Method};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::client::conn::http1;
use hyper_util::rt::TokioIo;
use tokio_util::task::AbortOnDropHandle;

#[derive(Debug, thiserror::Error)]
pub enum HttpError {
    #[error("{0}")]
    Url(String),
    #[error("{0}")]
    Tls(String),
    #[error("{0}")]
    Protocol(String),
    #[error("{0}")]
    Budget(
        #[source]
        #[from]
        BudgetExceeded,
    ),
}

fn protocol(err: impl std::fmt::Display) -> HttpError {
    HttpError::Protocol(err.to_string())
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Target {
    pub tls: bool,
    pub host: String,
    pub port: u16,
    pub path: String,
}

impl Target {
    pub fn parse(text: &str) -> Result<Target, HttpError> {
        let url = url::Url::parse(text).map_err(|err| HttpError::Url(err.to_string()))?;
        Self::from_url(&url)
    }

    pub fn from_url(url: &url::Url) -> Result<Target, HttpError> {
        let tls = match url.scheme() {
            "https" => true,
            "http" => false,
            scheme => return Err(HttpError::Url(format!("{scheme} scheme not Support"))),
        };
        let host = url
            .host_str()
            .filter(|host| !host.is_empty())
            .ok_or_else(|| HttpError::Url("URL has no host".to_string()))?;
        let mut path = url.path().to_string();
        if let Some(query) = url.query() {
            path.push('?');
            path.push_str(query);
        }
        let port = url
            .port_or_known_default()
            .ok_or_else(|| HttpError::Url("URL has no port".to_string()))?;
        Ok(Target {
            tls,
            host: host.trim_matches(['[', ']']).to_string(),
            port,
            path,
        })
    }

    pub fn address(&self) -> Address {
        Address::new(&self.host, self.port)
    }

    /// Strict RFC 6454 origin for this target.
    pub fn origin(&self) -> RedirectOrigin {
        RedirectOrigin::new(
            if self.tls { "https" } else { "http" },
            &self.host,
            self.port,
        )
    }

    fn authority(&self) -> String {
        let host = if self.host.contains(':') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        let default = if self.tls { 443 } else { 80 };
        if self.port == default {
            host
        } else {
            format!("{host}:{}", self.port)
        }
    }
}

pub struct Response {
    pub status: u16,
    pub headers: HeaderMap,
    pub body: Bytes,
}

/// A response whose body is read as it arrives under a `u64` wire-byte budget.
pub struct Streaming {
    pub status: u16,
    pub headers: HeaderMap,
    body: Incoming,
    budget: ByteBudget,
    _driver: Arc<AbortOnDropHandle<()>>,
}

impl Streaming {
    /// The next piece of the body, `None` past its end. A body longer than the `u64` limit
    /// `open` was given is an error.
    pub async fn chunk(&mut self) -> Result<Option<Bytes>, HttpError> {
        while let Some(frame) = self.body.frame().await {
            if let Ok(data) = frame.map_err(protocol)?.into_data() {
                self.budget.charge_usize(data.len())?;
                return Ok(Some(data));
            }
        }
        Ok(None)
    }
}

/// HTTP/1.1 as mihomo's downloads and URL tests speak it: their `http.Transport` sets its own
/// dialer and TLS config and so never turns HTTP/2 on (metacubex/http v0.1.8 `transport.go:471`),
/// which leaves the hello without ALPN, and Go writes header names in canonical case.
pub struct Connection {
    sender: http1::SendRequest<Full<Bytes>>,
    target: Target,
    _driver: Arc<AbortOnDropHandle<()>>,
}

#[derive(Clone)]
pub struct TlsSettings {
    pub trust: Arc<TrustStore>,
    pub skip_cert_verify: bool,
}

/// Runs the TLS handshake when the target is `https`, then the HTTP one. The
/// connection driver ends once the connection and every body it opened are dropped.
pub async fn connect(
    io: BoxStream,
    target: &Target,
    tls: &TlsSettings,
    tasks: &Tasks,
) -> Result<Connection, HttpError> {
    if !target.tls {
        return handshake(io, target, tasks).await;
    }
    let connector = TlsConnector::new(
        TlsOptions {
            skip_cert_verify: tls.skip_cert_verify,
            ..TlsOptions::default()
        },
        tls.trust.clone(),
    )
    .map_err(|err| HttpError::Tls(err.to_string()))?;
    let stream = connector
        .connect(io, &target.host)
        .await
        .map_err(|err| HttpError::Tls(err.to_string()))?;
    handshake(Box::new(stream), target, tasks).await
}

async fn handshake(io: BoxStream, target: &Target, tasks: &Tasks) -> Result<Connection, HttpError> {
    let (sender, conn) = http1::Builder::new()
        .title_case_headers(true)
        .handshake(TokioIo::new(io))
        .await
        .map_err(protocol)?;
    let driver = Arc::new(AbortOnDropHandle::new(tasks.spawn(async move {
        let _ = conn.await;
    })));
    Ok(Connection {
        sender,
        target: target.clone(),
        _driver: driver,
    })
}

impl Connection {
    /// Redirects are not followed. A body longer than `limit` is an error.
    pub async fn send(
        &mut self,
        method: Method,
        headers: &[(String, String)],
        body: Bytes,
        limit: u64,
    ) -> Result<Response, HttpError> {
        let mut response = self.open(method, headers, body, limit).await?;
        let mut collected = BytesMut::new();
        while let Some(chunk) = response.chunk().await? {
            collected.extend_from_slice(&chunk);
        }
        Ok(Response {
            status: response.status,
            headers: response.headers,
            body: collected.freeze(),
        })
    }

    /// As [send](Self::send), handing the body over unread.
    pub async fn open(
        &mut self,
        method: Method,
        headers: &[(String, String)],
        body: Bytes,
        limit: u64,
    ) -> Result<Streaming, HttpError> {
        let mut builder = http::Request::builder()
            .method(method)
            .uri(self.target.path.as_str())
            .header(http::header::HOST, self.target.authority());
        for (name, value) in headers {
            if name.eq_ignore_ascii_case("host") {
                continue;
            }
            builder = builder.header(name.as_str(), value.as_str());
        }
        let request = builder.body(Full::new(body)).map_err(protocol)?;
        let response = self.sender.send_request(request).await.map_err(protocol)?;
        let (parts, body) = response.into_parts();
        Ok(Streaming {
            status: parts.status.as_u16(),
            headers: parts.headers,
            body,
            budget: ByteBudget::new(limit),
            _driver: Arc::clone(&self._driver),
        })
    }
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};

    use super::*;

    #[test]
    fn urls_read_like_the_url_test_wants() {
        let target = Target::parse("https://www.gstatic.com/generate_204?x=1").unwrap();
        assert_eq!(
            (target.tls, target.host.as_str(), target.port),
            (true, "www.gstatic.com", 443)
        );
        assert_eq!(target.path, "/generate_204?x=1");
        assert_eq!(
            Target::parse("http://[::1]:8080").unwrap().authority(),
            "[::1]:8080"
        );
        assert_eq!(Target::parse("http://a.b").unwrap().path, "/");
        assert_eq!(
            Target::parse("ftp://user:secret@a.b/c?token=t")
                .unwrap_err()
                .to_string(),
            "ftp scheme not Support"
        );
    }

    #[tokio::test]
    async fn two_head_requests_share_one_connection() {
        let (client, mut server) = duplex(4096);
        tokio::spawn(async move {
            let mut buf = vec![0u8; 1024];
            for _ in 0..2 {
                let mut seen = Vec::new();
                while !seen.windows(4).any(|w| w == b"\r\n\r\n") {
                    let n = server.read(&mut buf).await.unwrap();
                    seen.extend_from_slice(&buf[..n]);
                }
                assert!(seen.starts_with(b"HEAD /generate_204 HTTP/1.1\r\n"));
                server
                    .write_all(b"HTTP/1.1 204 No Content\r\n\r\n")
                    .await
                    .unwrap();
            }
        });
        let target = Target::parse("http://probe.test/generate_204").unwrap();
        let mut conn = handshake(
            Box::new(client),
            &target,
            &concord_common::Tasks::current(Default::default(), Default::default()),
        )
        .await
        .unwrap();
        for _ in 0..2 {
            let response = conn
                .send(Method::HEAD, &[], Bytes::new(), 1024)
                .await
                .unwrap();
            assert_eq!(response.status, 204);
        }
    }

    #[tokio::test]
    async fn a_request_goes_out_as_go_writes_it() {
        let (client, mut server) = duplex(4096);
        let seen = tokio::spawn(async move {
            let mut seen = Vec::new();
            let mut buf = vec![0u8; 1024];
            while !seen.windows(4).any(|w| w == b"\r\n\r\n") {
                let n = server.read(&mut buf).await.unwrap();
                seen.extend_from_slice(&buf[..n]);
            }
            server
                .write_all(b"HTTP/1.1 204 No Content\r\n\r\n")
                .await
                .unwrap();
            String::from_utf8(seen).unwrap()
        });
        let target = Target::parse("http://files.test:8080/list?a=1").unwrap();
        let mut conn = handshake(
            Box::new(client),
            &target,
            &concord_common::Tasks::current(Default::default(), Default::default()),
        )
        .await
        .unwrap();
        let headers = [("user-agent".to_string(), "probe".to_string())];
        conn.send(Method::GET, &headers, Bytes::new(), 16)
            .await
            .unwrap();
        assert_eq!(
            seen.await.unwrap(),
            "GET /list?a=1 HTTP/1.1\r\nHost: files.test:8080\r\nUser-Agent: probe\r\n\r\n"
        );
    }

    /// The extension types of the ClientHello in the first TLS record.
    fn hello_extensions(record: &[u8]) -> Vec<u16> {
        let u16_at = |at: usize| u16::from_be_bytes([record[at], record[at + 1]]);
        let mut at = 5 + 4 + 2 + 32;
        at += 1 + usize::from(record[at]);
        at += 2 + usize::from(u16_at(at));
        at += 1 + usize::from(record[at]);
        let end = at + 2 + usize::from(u16_at(at));
        at += 2;
        let mut types = Vec::new();
        while at < end {
            types.push(u16_at(at));
            at += 4 + usize::from(u16_at(at + 2));
        }
        types
    }

    #[tokio::test]
    async fn the_tls_hello_offers_no_alpn() {
        let (client, mut server) = duplex(1 << 16);
        let hello = tokio::spawn(async move {
            let mut record = vec![0u8; 5];
            server.read_exact(&mut record).await.unwrap();
            let len = usize::from(u16::from_be_bytes([record[3], record[4]]));
            record.resize(5 + len, 0);
            server.read_exact(&mut record[5..]).await.unwrap();
            record
        });
        let target = Target::parse("https://files.test/list").unwrap();
        let tls = TlsSettings {
            trust: TrustStore::new(b"", Vec::new()),
            skip_cert_verify: false,
        };
        let _ = connect(
            Box::new(client),
            &target,
            &tls,
            &concord_common::Tasks::current(Default::default(), Default::default()),
        )
        .await;
        let extensions = hello_extensions(&hello.await.unwrap());
        assert!(extensions.contains(&0), "{extensions:?} carries SNI");
        assert!(!extensions.contains(&16), "{extensions:?} has no ALPN");
    }

    #[tokio::test]
    async fn an_opened_body_is_read_in_pieces_up_to_the_limit() {
        let (client, mut server) = duplex(4096);
        tokio::spawn(async move {
            let mut buf = vec![0u8; 1024];
            for body in ["0123456789", "0123456789"] {
                let mut seen = Vec::new();
                while !seen.windows(4).any(|w| w == b"\r\n\r\n") {
                    let n = server.read(&mut buf).await.unwrap();
                    seen.extend_from_slice(&buf[..n]);
                }
                let head = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", body.len());
                server.write_all(head.as_bytes()).await.unwrap();
                server.write_all(body.as_bytes()).await.unwrap();
            }
        });
        let target = Target::parse("http://files.test/big").unwrap();
        let mut conn = handshake(
            Box::new(client),
            &target,
            &concord_common::Tasks::current(Default::default(), Default::default()),
        )
        .await
        .unwrap();
        let mut whole = conn.open(Method::GET, &[], Bytes::new(), 10).await.unwrap();
        let mut read = Vec::new();
        while let Some(chunk) = whole.chunk().await.unwrap() {
            read.extend_from_slice(&chunk);
        }
        assert_eq!(read, b"0123456789");
        let mut cut = conn.open(Method::GET, &[], Bytes::new(), 4).await.unwrap();
        let mut outcome = cut.chunk().await;
        while let Ok(Some(_)) = outcome {
            outcome = cut.chunk().await;
        }
        assert!(outcome.is_err());
        let err = outcome.err().unwrap();
        assert!(
            matches!(err, HttpError::Budget(BudgetExceeded { limit: 4, .. })),
            "{err}"
        );
    }

    #[test]
    fn target_origin_distinguishes_scheme_even_on_same_port() {
        let https = Target::parse("https://Example.Test:8443/a").unwrap();
        let http = Target::parse("http://example.test:8443/b").unwrap();
        assert_eq!(
            https.origin(),
            Target::parse("https://example.test:8443/c")
                .unwrap()
                .origin()
        );
        assert_ne!(https.origin(), http.origin());
        assert_ne!(
            Target::parse("https://example.test/a").unwrap().origin(),
            Target::parse("https://sub.example.test/a")
                .unwrap()
                .origin()
        );
    }

    #[tokio::test]
    async fn dropping_connection_aborts_driver_stuck_in_poll_shutdown() {
        use std::pin::Pin;
        use std::task::{Context, Poll};
        use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
        use tokio::sync::Notify;
        use tokio_util::sync::CancellationToken;
        use tokio_util::task::TaskTracker;

        struct StuckShutdown {
            inner: tokio::io::DuplexStream,
            dropped: Arc<Notify>,
        }
        impl Drop for StuckShutdown {
            fn drop(&mut self) {
                self.dropped.notify_one();
            }
        }
        impl AsyncRead for StuckShutdown {
            fn poll_read(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
                buf: &mut ReadBuf<'_>,
            ) -> Poll<std::io::Result<()>> {
                Pin::new(&mut self.inner).poll_read(cx, buf)
            }
        }
        impl AsyncWrite for StuckShutdown {
            fn poll_write(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
                buf: &[u8],
            ) -> Poll<std::io::Result<usize>> {
                Pin::new(&mut self.inner).poll_write(cx, buf)
            }
            fn poll_flush(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
            ) -> Poll<std::io::Result<()>> {
                Pin::new(&mut self.inner).poll_flush(cx)
            }
            fn poll_shutdown(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
            ) -> Poll<std::io::Result<()>> {
                Poll::Pending
            }
        }
        impl concord_common::Stream for StuckShutdown {}

        let tracker = TaskTracker::new();
        let stop = CancellationToken::new();
        let tasks = concord_common::Tasks::current(tracker.clone(), stop.clone());
        let target = Target::parse("http://probe.test/slow").unwrap();

        // 1. Timeout while waiting for response headers drops Connection and aborts driver.
        let (client, server) = duplex(4096);
        let dropped = Arc::new(Notify::new());
        let mut conn = handshake(
            Box::new(StuckShutdown {
                inner: client,
                dropped: dropped.clone(),
            }),
            &target,
            &tasks,
        )
        .await
        .unwrap();
        let wait_drop = dropped.notified();
        let timed_out = tokio::time::timeout(
            std::time::Duration::from_millis(20),
            conn.send(Method::GET, &[], Bytes::new(), 1024),
        )
        .await;
        assert!(timed_out.is_err());
        drop(conn);
        tokio::time::timeout(std::time::Duration::from_secs(1), wait_drop)
            .await
            .expect("driver should abort and drop stream even when poll_shutdown is Pending");
        drop(server);

        // 2. The body keeps the driver alive after the connection drops; dropping it aborts.
        let (client2, mut server2) = duplex(4096);
        let dropped2 = Arc::new(Notify::new());
        let (send_rest, rest) = tokio::sync::oneshot::channel::<()>();
        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            let _ = server2.read(&mut buf).await;
            let _ = server2
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\npart")
                .await;
            let _ = rest.await;
            let _ = server2.write_all(&[b'x'; 96]).await;
            std::future::pending::<()>().await;
        });
        let mut conn2 = handshake(
            Box::new(StuckShutdown {
                inner: client2,
                dropped: dropped2.clone(),
            }),
            &target,
            &tasks,
        )
        .await
        .unwrap();
        let mut streaming = conn2
            .open(Method::GET, &[], Bytes::new(), 1024)
            .await
            .unwrap();
        assert_eq!(
            streaming.chunk().await.unwrap().as_deref(),
            Some(&b"part"[..])
        );
        let wait_drop2 = dropped2.notified();
        drop(conn2);
        send_rest.send(()).unwrap();
        let after_drop = streaming.chunk().await.unwrap();
        assert!(after_drop.is_some_and(|c| !c.is_empty()));
        drop(streaming);
        tokio::time::timeout(std::time::Duration::from_secs(1), wait_drop2)
            .await
            .expect("mid-body drop should abort driver once Streaming drops");

        tracker.close();
        tokio::time::timeout(std::time::Duration::from_secs(1), tracker.wait())
            .await
            .expect("task tracker should drain without cancelling Tasks scope");
    }
}
