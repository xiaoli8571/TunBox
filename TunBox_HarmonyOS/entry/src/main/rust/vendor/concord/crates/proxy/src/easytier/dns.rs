use std::io;

use hickory_proto::op::{Message, MessageType, ResponseCode};
use hickory_proto::rr::rdata::{A, PTR};
use hickory_proto::rr::{Name, RData, Record, RecordType};

use super::overlay::{self, OverlayNode};

/// mihomo's `easyTierDNSTTL`.
const TTL: u32 = 60;

/// mihomo's `easyTierDNSTransport.ExchangeContext`: A and PTR from the overlay, NXDOMAIN for a
/// name it does not hold, and an empty success for any other type.
pub(super) fn answer(query: &[u8], zone: &str, nodes: &[OverlayNode]) -> io::Result<Vec<u8>> {
    let invalid = |err: hickory_proto::ProtoError| io::Error::new(io::ErrorKind::InvalidData, err);
    let request =
        Message::from_vec(query).map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
    let Some(question) = request.queries.first().cloned() else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "should have one question at least",
        ));
    };
    let mut reply = request.clone();
    reply.metadata.message_type = MessageType::Response;
    reply.metadata.authoritative = true;
    reply.metadata.recursion_available = true;
    reply.answers.clear();
    reply.authorities.clear();
    reply.additionals.clear();
    let name = question.name().clone();
    let host = name.to_utf8();
    let data = match question.query_type() {
        RecordType::A => overlay::lookup(&host, zone, nodes).map(|ip| RData::A(A(ip))),
        RecordType::PTR => overlay::ptr_ipv4(&host)
            .and_then(|ip| overlay::reverse(ip, zone, nodes))
            .and_then(|target| Name::from_utf8(target).ok())
            .map(|target| RData::PTR(PTR(target))),
        _ => {
            reply.metadata.response_code = ResponseCode::NoError;
            return reply.to_vec().map_err(invalid);
        }
    };
    match data {
        Some(data) => {
            reply.metadata.response_code = ResponseCode::NoError;
            reply.answers.push(Record::from_rdata(name, TTL, data));
        }
        None => reply.metadata.response_code = ResponseCode::NXDomain,
    }
    reply.to_vec().map_err(invalid)
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use hickory_proto::op::Query;

    use super::*;

    fn ask(name: &str, rtype: RecordType) -> Message {
        let nodes = [OverlayNode {
            hostname: "alpha".into(),
            ipv4: Some(Ipv4Addr::new(10, 144, 0, 1)),
        }];
        let mut query = Message::query();
        query.add_query(Query::query(Name::from_utf8(name).unwrap(), rtype));
        let reply = answer(&query.to_vec().unwrap(), "et.net", &nodes).unwrap();
        Message::from_vec(&reply).unwrap()
    }

    #[test]
    fn a_and_ptr_come_from_the_overlay() {
        let reply = ask("alpha.et.net.", RecordType::A);
        assert!(reply.metadata.authoritative);
        assert!(
            matches!(&reply.answers[0].data, RData::A(a) if a.0 == Ipv4Addr::new(10, 144, 0, 1))
        );
        let reply = ask("1.0.144.10.in-addr.arpa.", RecordType::PTR);
        assert!(
            matches!(&reply.answers[0].data, RData::PTR(ptr) if ptr.0.to_utf8() == "alpha.et.net.")
        );
        assert_eq!(
            ask("beta.et.net.", RecordType::A).metadata.response_code,
            ResponseCode::NXDomain
        );
        let other = ask("alpha.et.net.", RecordType::AAAA);
        assert_eq!(other.metadata.response_code, ResponseCode::NoError);
        assert!(other.answers.is_empty());
    }
}
