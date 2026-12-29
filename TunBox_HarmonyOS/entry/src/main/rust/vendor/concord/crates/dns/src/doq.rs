use std::io;
use std::sync::Arc;

use async_trait::async_trait;
use concord_quic::TrackedRuntime;
use hickory_proto::op::Message;
use quinn::crypto::rustls::QuicClientConfig;

use crate::client::{Client, Params, by_deadline, checked, decode, encode, host_port};
use crate::dialer::{Connector, Cx};
use crate::dot::tls_options;
use crate::shared_dial::SharedDial;

const ALPN: &str = "doq";

type Session = (quinn::Endpoint, quinn::Connection);

/// `quic://`: one QUIC connection kept between queries, a stream per query.
pub(crate) struct DoqClient {
    host: String,
    port: u16,
    connector: Arc<Connector>,
    config: quinn::ClientConfig,
    session: SharedDial<Session>,
}

impl DoqClient {
    pub(crate) fn new(
        host: String,
        port: u16,
        connector: Arc<Connector>,
        params: &Params<'_>,
    ) -> io::Result<Self> {
        let tls = concord_tls::quic_client_config(
            &tls_options(params),
            Arc::clone(&connector.shared().trust),
            &[ALPN],
        )
        .map_err(io::Error::other)?;
        let crypto = QuicClientConfig::try_from(tls).map_err(io::Error::other)?;
        Ok(DoqClient {
            host,
            port,
            connector,
            config: quinn::ClientConfig::new(Arc::new(crypto)),
            session: SharedDial::new(),
        })
    }

    async fn dial(&self, cx: Cx) -> io::Result<Session> {
        let (socket, peer) = self
            .connector
            .quic_socket(&self.host, self.port, cx)
            .await?;
        let mut endpoint = quinn::Endpoint::new_with_abstract_socket(
            quinn::EndpointConfig::default(),
            None,
            socket,
            Arc::new(TrackedRuntime(self.connector.tasks().clone())),
        )?;
        endpoint.set_default_client_config(self.config.clone());
        let conn = endpoint
            .connect(peer, self.host.trim_matches(['[', ']']))
            .map_err(io::Error::other)?
            .await
            .map_err(io::Error::other)?;
        Ok((endpoint, conn))
    }

    async fn round_trip(conn: &quinn::Connection, query: &[u8]) -> io::Result<Message> {
        let (mut send, mut recv) = conn.open_bi().await.map_err(io::Error::other)?;
        let len = u16::try_from(query.len())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "dns query too large"))?;
        let mut frame = Vec::with_capacity(query.len() + 2);
        frame.extend_from_slice(&len.to_be_bytes());
        frame.extend_from_slice(query);
        send.write_all(&frame).await.map_err(io::Error::other)?;
        send.finish().map_err(io::Error::other)?;
        let mut head = [0u8; 2];
        recv.read_exact(&mut head).await.map_err(io::Error::other)?;
        let resp_len = usize::from(u16::from_be_bytes(head));
        if resp_len == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "empty DoQ response",
            ));
        }
        let mut payload = vec![0u8; resp_len];
        recv.read_exact(&mut payload)
            .await
            .map_err(io::Error::other)?;
        decode(&payload)
    }
}

#[async_trait]
impl Client for DoqClient {
    async fn exchange(&self, req: &Message, cx: Cx) -> io::Result<Message> {
        let original = req.metadata.id;
        let mut query = req.clone();
        query.metadata.id = 0;
        let bytes = encode(&query)?;
        let mut resp = by_deadline(
            cx,
            self.session.exchange(
                |(_, conn)| conn.close_reason().is_none(),
                || self.dial(cx),
                async |session| checked(&query, Self::round_trip(&session.1, &bytes).await?),
                close,
            ),
        )
        .await?;
        resp.metadata.id = original;
        Ok(resp)
    }

    fn address(&self) -> String {
        format!("quic://{}", host_port(&self.host, self.port))
    }

    fn reset(&self) {
        close(self.session.reset());
    }
}

fn close(session: Option<Arc<Session>>) {
    if let Some(session) = session {
        session.1.close(0u32.into(), b"");
    }
}
