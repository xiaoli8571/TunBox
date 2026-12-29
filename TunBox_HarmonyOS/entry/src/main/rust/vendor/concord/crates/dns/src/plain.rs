use std::io;
use std::sync::Arc;

use async_trait::async_trait;
use concord_common::Address;
use hickory_proto::op::Message;

use crate::client::{
    Client, by_deadline, decode, encode, exchange_framed, host_port, is_answer_to, with_random_id,
};
use crate::dialer::{Connector, Cx, Opened, UdpLink};

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Transport {
    Udp,
    Tcp,
}

/// `udp://` and `tcp://`: one socket per exchange, and a truncated UDP answer
/// is asked again over TCP.
pub(crate) struct PlainClient {
    transport: Transport,
    server: Address,
    connector: Arc<Connector>,
}

impl PlainClient {
    pub(crate) fn new(transport: Transport, server: Address, connector: Arc<Connector>) -> Self {
        PlainClient {
            transport,
            server,
            connector,
        }
    }

    async fn over_udp(&self, req: &Message, cx: Cx) -> io::Result<Message> {
        match self.connector.udp(&self.server, cx, req).await? {
            Opened::Link(link) => exchange_datagram(&link, req).await,
            Opened::Reply(resp) => Ok(resp),
        }
    }

    async fn over_tcp(&self, req: &Message, cx: Cx) -> io::Result<Message> {
        match self.connector.plain_tcp(&self.server, cx, req).await? {
            Opened::Link(mut stream) => exchange_framed(&mut stream, req).await,
            Opened::Reply(resp) => Ok(resp),
        }
    }
}

pub(crate) async fn exchange_datagram(link: &UdpLink, req: &Message) -> io::Result<Message> {
    link.send(&encode(req)?).await?;
    let mut buf = Vec::new();
    loop {
        link.recv(&mut buf).await?;
        if let Ok(resp) = decode(&buf)
            && resp.metadata.id == req.metadata.id
            && is_answer_to(req, &resp)
        {
            return Ok(resp);
        }
    }
}

#[async_trait]
impl Client for PlainClient {
    async fn exchange(&self, req: &Message, cx: Cx) -> io::Result<Message> {
        let original = req.metadata.id;
        let req = with_random_id(req);
        let mut resp = by_deadline(cx, async {
            if self.transport == Transport::Udp {
                let resp = self.over_udp(&req, cx).await?;
                if !resp.metadata.truncation {
                    return Ok(resp);
                }
            }
            self.over_tcp(&req, cx).await
        })
        .await?;
        resp.metadata.id = original;
        Ok(resp)
    }

    fn address(&self) -> String {
        let scheme = match self.transport {
            Transport::Udp => "udp",
            Transport::Tcp => "tcp",
        };
        let host = match &self.server {
            Address::Socket(addr) => addr.ip().to_string(),
            Address::Domain(host, _) => host.to_string(),
        };
        format!("{scheme}://{}", host_port(&host, self.server.port()))
    }
}
