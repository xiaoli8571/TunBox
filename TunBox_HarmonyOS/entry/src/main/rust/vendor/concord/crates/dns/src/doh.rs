use std::io;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use bytes::Bytes;
use concord_common::BoxStream;
use concord_common::sync::lock;
use concord_tls::TlsConnector;
use hickory_proto::op::Message;
use http::{Request, StatusCode, header};
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::Incoming;
use hyper::client::conn::{http1, http2};
use hyper_util::rt::{TokioIo, TokioTimer};

use crate::client::{Client, Params, by_deadline, checked_with_id, decode, encode, host_port};
use crate::dialer::{Connector, Cx};
use crate::dot::tls_connector;
use crate::msg::MAX_MESSAGE_BYTES;
use crate::resets::{Resets, Ticket, overtaken};

const DIAL_TIMEOUT: Duration = Duration::from_secs(10);
const PING_INTERVAL: Duration = Duration::from_secs(30);
const PING_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_IDLE: usize = 2;

pub(crate) struct DohTarget {
    pub secure: bool,
    pub host: String,
    pub port: u16,
    pub path: String,
}

impl DohTarget {
    pub(crate) fn host_port(&self) -> String {
        host_port(&self.host, self.port)
    }

    fn authority(&self) -> String {
        let default = if self.secure { 443 } else { 80 };
        match (self.port == default, self.host.contains(':')) {
            (true, true) => format!("[{}]", self.host),
            (true, false) => self.host.clone(),
            (false, _) => self.host_port(),
        }
    }

    pub(crate) fn path(&self) -> &str {
        let path = self.path.split('?').next().unwrap_or_default();
        if path.is_empty() { "/" } else { path }
    }

    pub(crate) fn request(&self, query: &[u8], absolute: bool) -> io::Result<Request<Body>> {
        let path = format!("{}?dns={}", self.path(), URL_SAFE_NO_PAD.encode(query));
        let builder = Request::builder()
            .method(http::Method::GET)
            .header(header::ACCEPT, "application/dns-message");
        let builder = if absolute {
            builder.uri(format!("{}://{}{path}", self.scheme(), self.authority()))
        } else {
            builder.uri(path).header(header::HOST, self.authority())
        };
        builder
            .body(Full::new(Bytes::new()))
            .map_err(|err| io::Error::new(io::ErrorKind::InvalidInput, err))
    }

    pub(crate) fn scheme(&self) -> &'static str {
        if self.secure { "https" } else { "http" }
    }
}

pub(crate) type Body = Full<Bytes>;

type H2Sender = Arc<http2::SendRequest<Body>>;

/// `https://` and `http://` upstreams over HTTP/2, or HTTP/1.1 when the server
/// does not negotiate h2. The connection is dialed through the `Connector`, so
/// it is protected and can go through a proxy.
pub(crate) struct DohClient {
    target: DohTarget,
    connector: Arc<Connector>,
    tls: Option<TlsConnector>,
    pool: Mutex<SenderPool>,
}

struct SenderPool {
    h2: Option<H2Sender>,
    h1: Vec<http1::SendRequest<Body>>,
    resets: Resets,
}

impl SenderPool {
    fn live_h2(&mut self) -> &mut Option<H2Sender> {
        self.h2.take_if(|sender| sender.is_closed());
        &mut self.h2
    }

    /// One `&mut self` step: a checkout between the bump and the clearing would pair a new
    /// ticket with an old sender.
    fn reset(&mut self) {
        self.resets.bump();
        self.h2.take();
        self.h1.clear();
    }
}

enum Sender {
    H2(H2Sender),
    H1(http1::SendRequest<Body>),
}

enum Failure {
    /// No response began, as on a connection that died since its last use.
    Unanswered(io::Error),
    Final(io::Error),
}

impl Failure {
    fn into_error(self) -> io::Error {
        match self {
            Failure::Unanswered(err) | Failure::Final(err) => err,
        }
    }
}

impl DohClient {
    pub(crate) fn new(
        target: DohTarget,
        connector: Arc<Connector>,
        params: &Params<'_>,
    ) -> io::Result<Self> {
        let tls = if target.secure {
            Some(tls_connector(&connector, params, &["h2", "http/1.1"])?)
        } else {
            None
        };
        Ok(DohClient {
            target,
            connector,
            tls,
            pool: Mutex::new(SenderPool {
                h2: None,
                h1: Vec::new(),
                resets: Resets::new(),
            }),
        })
    }

    /// A sender from the pool, or what to dial one under.
    async fn pooled(&self) -> Result<(Sender, Ticket), (Resets, Ticket)> {
        loop {
            let (mut sender, ticket) = {
                let mut pool = lock(&self.pool);
                let ticket = pool.resets.ticket();
                if let Some(sender) = pool.h1.pop() {
                    (sender, ticket)
                } else if let Some(sender) = pool.live_h2() {
                    return Ok((Sender::H2(sender.clone()), ticket));
                } else {
                    return Err((pool.resets.clone(), ticket));
                }
            };
            if sender.ready().await.is_ok() {
                return Ok((Sender::H1(sender), ticket));
            }
        }
    }

    async fn dial_into_pool(&self, resets: Resets, ticket: Ticket, cx: Cx) -> io::Result<Sender> {
        Ok(match resets.dial(ticket, self.dial(cx)).await? {
            Sender::H2(sender) => {
                let mut pool = lock(&self.pool);
                if !pool.resets.none_since(ticket) {
                    return Err(overtaken());
                }
                Sender::H2(pool.live_h2().get_or_insert(sender).clone())
            }
            h1 => h1,
        })
    }

    async fn dial(&self, cx: Cx) -> io::Result<Sender> {
        let dial = async {
            let tcp = self
                .connector
                .tcp(&self.target.host, self.target.port, cx)
                .await?;
            let Some(tls) = &self.tls else {
                return Ok((tcp, false));
            };
            let stream = tls.connect_unaligned(tcp, &self.target.host).await?;
            let h2 = stream.negotiated_alpn() == Some(b"h2".as_slice());
            Ok::<_, io::Error>((Box::new(stream) as BoxStream, h2))
        };
        let (io, h2) = tokio::time::timeout(DIAL_TIMEOUT, dial)
            .await
            .map_err(|_| crate::client::timed_out())??;
        if h2 {
            let (sender, conn) = http2::Builder::new(self.connector.tasks().clone())
                .timer(TokioTimer::new())
                .keep_alive_interval(PING_INTERVAL)
                .keep_alive_timeout(PING_TIMEOUT)
                .handshake(TokioIo::new(io))
                .await
                .map_err(io::Error::other)?;
            self.connector.tasks().spawn(async move {
                let _ = conn.await;
            });
            Ok(Sender::H2(Arc::new(sender)))
        } else {
            let (sender, conn) = http1::handshake(TokioIo::new(io))
                .await
                .map_err(io::Error::other)?;
            self.connector.tasks().spawn(async move {
                let _ = conn.await;
            });
            Ok(Sender::H1(sender))
        }
    }

    /// One send over `sender`. Only an answer to `query` returns an HTTP/1 sender to the
    /// pool, and a failure takes an HTTP/2 sender out of it.
    async fn attempt(
        &self,
        sender: Sender,
        ticket: Ticket,
        query: &Message,
        bytes: &[u8],
    ) -> Result<Message, Failure> {
        match sender {
            Sender::H2(sender) => {
                let answer = async {
                    let request = self.target.request(bytes, true).map_err(Failure::Final)?;
                    let response = (*sender)
                        .clone()
                        .send_request(request)
                        .await
                        .map_err(|err| Failure::Unanswered(io::Error::other(err)))?;
                    self.read(response, query).await.map_err(Failure::Final)
                }
                .await;
                if answer.is_err() {
                    lock(&self.pool)
                        .h2
                        .take_if(|current| Arc::ptr_eq(current, &sender));
                }
                answer
            }
            Sender::H1(mut sender) => {
                let request = self.target.request(bytes, false).map_err(Failure::Final)?;
                let response = sender
                    .send_request(request)
                    .await
                    .map_err(|err| Failure::Unanswered(io::Error::other(err)))?;
                let answer = self.read(response, query).await.map_err(Failure::Final)?;
                let mut pool = lock(&self.pool);
                if !sender.is_closed() && pool.h1.len() < MAX_IDLE && pool.resets.none_since(ticket)
                {
                    pool.h1.push(sender);
                }
                Ok(answer)
            }
        }
    }

    async fn read(
        &self,
        response: http::Response<Incoming>,
        query: &Message,
    ) -> io::Result<Message> {
        let status = response.status();
        let body = Limited::new(response.into_body(), MAX_MESSAGE_BYTES)
            .collect()
            .await
            .map_err(|err| io::Error::other(err.to_string()))?
            .to_bytes();
        if status != StatusCode::OK {
            return Err(io::Error::other(format!(
                "expected status 200, got {} from {}",
                status.as_u16(),
                self.address()
            )));
        }
        checked_with_id(query, decode(&body)?)
    }
}

#[async_trait]
impl Client for DohClient {
    async fn exchange(&self, req: &Message, cx: Cx) -> io::Result<Message> {
        let original = req.metadata.id;
        let mut query = req.clone();
        query.metadata.id = 0;
        let bytes = encode(&query)?;
        let mut resp = by_deadline(cx, async {
            let mut found = self.pooled().await;
            // A pooled connection may have died since its last use, so a query it leaves
            // unanswered is sent once more. A response that began is the server's answer.
            if let Ok((sender, ticket)) = found {
                match self.attempt(sender, ticket, &query, &bytes).await {
                    Ok(resp) => return Ok(resp),
                    Err(Failure::Final(err)) => return Err(err),
                    Err(Failure::Unanswered(err)) => {
                        tracing::debug!("re-creating the DoH connection after {err}");
                    }
                }
                found = self.pooled().await;
            }
            let (sender, ticket) = match found {
                Ok(pooled) => pooled,
                Err((resets, ticket)) => (self.dial_into_pool(resets, ticket, cx).await?, ticket),
            };
            self.attempt(sender, ticket, &query, &bytes)
                .await
                .map_err(Failure::into_error)
        })
        .await?;
        resp.metadata.id = original;
        Ok(resp)
    }

    fn address(&self) -> String {
        format!(
            "{}://{}{}",
            self.target.scheme(),
            self.target.host_port(),
            self.target.path()
        )
    }

    fn reset(&self) {
        lock(&self.pool).reset();
    }
}

#[cfg(test)]
mod tests;
