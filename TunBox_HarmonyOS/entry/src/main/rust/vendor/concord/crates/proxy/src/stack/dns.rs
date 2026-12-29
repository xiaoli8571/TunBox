use std::io;
use std::net::IpAddr;

use hickory_proto::op::{Message, Query, ResponseCode};
use hickory_proto::rr::{Name, RData, RecordType};

pub fn query(host: &str, rtype: RecordType) -> io::Result<(u16, Vec<u8>)> {
    let mut text = host.to_string();
    if !text.ends_with('.') {
        text.push('.');
    }
    let name = Name::from_utf8(&text)
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidInput, err.to_string()))?;
    let mut message = Message::query();
    message.metadata.recursion_desired = true;
    message.add_query(Query::query(name, rtype));
    let id = message.metadata.id;
    let wire = message
        .to_vec()
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidInput, err.to_string()))?;
    Ok((id, wire))
}

pub struct Answer {
    pub ips: Vec<IpAddr>,
    pub nxdomain: bool,
    pub(crate) ttl: u32,
    pub(crate) truncated: bool,
}

pub fn parse(wire: &[u8], id: u16) -> Option<Answer> {
    let message = Message::from_vec(wire).ok()?;
    if message.metadata.id != id {
        return None;
    }
    let mut answer = Answer {
        ips: Vec::new(),
        nxdomain: message.metadata.response_code == ResponseCode::NXDomain,
        ttl: u32::MAX,
        truncated: message.metadata.truncation,
    };
    for record in &message.answers {
        let ip = match &record.data {
            RData::A(a) => IpAddr::V4(a.0),
            RData::AAAA(a) => IpAddr::V6(a.0),
            _ => continue,
        };
        answer.ips.push(ip);
        answer.ttl = answer.ttl.min(record.ttl);
    }
    Some(answer)
}
