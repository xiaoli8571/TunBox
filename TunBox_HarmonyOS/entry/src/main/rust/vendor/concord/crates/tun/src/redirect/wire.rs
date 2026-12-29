//! nfnetlink encoding of a [`Ruleset`]: the message and attribute numbers of Linux
//! `uapi/linux/netfilter/nf_tables.h` and `nfnetlink.h`.

use std::net::IpAddr;

use super::rules::{Chain, ChainType, Hook, Ruleset, Set, SetKind, TABLE, Term};
use crate::route::Family;

const NLM_F_REQUEST: u16 = 0x1;
const NLM_F_ACK: u16 = 0x4;
const NLM_F_DUMP: u16 = 0x300;
const NLM_F_CREATE: u16 = 0x400;
const NLM_F_APPEND: u16 = 0x800;
const NLA_F_NESTED: u16 = 0x8000;

const BATCH_BEGIN: u16 = 0x10;
const BATCH_END: u16 = 0x11;
const SUBSYSTEM: u16 = 10;

const NEWTABLE: u16 = 0;
const GETTABLE: u16 = 1;
const DELTABLE: u16 = 2;
const NEWCHAIN: u16 = 3;
const NEWRULE: u16 = 6;
const GETCHAIN: u16 = 4;
const DELCHAIN: u16 = 5;
const GETRULE: u16 = 7;
const DELRULE: u16 = 8;
const NEWSET: u16 = 9;
const NEWSETELEM: u16 = 12;
const DELSETELEM: u16 = 14;

const NFPROTO_INET: u8 = 1;
const NFPROTO_IPV4: u8 = 2;
const NFPROTO_IPV6: u8 = 10;

const TABLE_F_OWNER: u32 = 0x2;
const SET_F_CONSTANT: u32 = 0x2;
const SET_F_INTERVAL: u32 = 0x4;
const ELEM_INTERVAL_END: u32 = 0x1;

// nftables userspace's datatype numbers; the kernel stores them for `nft list`.
const TYPE_IPV4_ADDR: u32 = 7;
const TYPE_IPV6_ADDR: u32 = 8;
const TYPE_ETHER_ADDR: u32 = 9;
const TYPE_INET_PROTO: u32 = 12;

const REG: u32 = 1;
const REG_VERDICT: u32 = 0;
const VERDICT_DROP: u32 = 0;
const VERDICT_ACCEPT: u32 = 1;
const VERDICT_RETURN: u32 = -5_i32 as u32;

const META_MARK: u32 = 3;
const META_IIFTYPE: u32 = 8;
const META_IIFNAME: u32 = 6;
const META_OIFNAME: u32 = 7;
const META_SKUID: u32 = 10;
const META_NFPROTO: u32 = 15;
const META_L4PROTO: u32 = 16;
const CT_STATUS: u32 = 2;
const CT_MARK: u32 = 3;
const IPS_DST_NAT: u32 = 1 << 5;

const CMP_EQ: u32 = 0;
const CMP_NEQ: u32 = 1;
const CMP_LTE: u32 = 3;
const CMP_GTE: u32 = 5;

const BASE_LL_HEADER: u32 = 0;
const BASE_NETWORK: u32 = 1;
const BASE_TRANSPORT: u32 = 2;

const LOOKUP_F_INV: u32 = 1;
const BYTEORDER_HTON: u32 = 1;
const EXTHDR_F_PRESENT: u32 = 1;
const EXTHDR_OP_TCPOPT: u32 = 1;
const TCPOPT_MPTCP: u8 = 30;
const NAT_DNAT: u32 = 1;
const NAT_RANGE_PROTO_SPECIFIED: u32 = 2;
const REJECT_TCP_RST: u32 = 1;

const IFNAMSIZ: usize = 16;

/// An IPv6 range is two elements in one list attribute, whose length is 16 bits.
const RANGES_PER_MESSAGE: usize = 1023;

#[derive(Default)]
struct Attrs(Vec<u8>);

impl Attrs {
    fn bytes(&mut self, kind: u16, value: &[u8]) -> &mut Self {
        let length = (value.len() + 4) as u16;
        self.0.extend_from_slice(&length.to_ne_bytes());
        self.0.extend_from_slice(&kind.to_ne_bytes());
        self.0.extend_from_slice(value);
        self.0.resize(self.0.len().next_multiple_of(4), 0);
        self
    }

    fn u32(&mut self, kind: u16, value: u32) -> &mut Self {
        self.bytes(kind, &value.to_be_bytes())
    }

    fn string(&mut self, kind: u16, value: &str) -> &mut Self {
        let mut bytes = value.as_bytes().to_vec();
        bytes.push(0);
        self.bytes(kind, &bytes)
    }

    fn nested(&mut self, kind: u16, build: impl FnOnce(&mut Attrs)) -> &mut Self {
        let mut inner = Attrs::default();
        build(&mut inner);
        self.bytes(kind | NLA_F_NESTED, &inner.0)
    }

    fn data(&mut self, kind: u16, value: &[u8]) -> &mut Self {
        self.nested(kind, |data| {
            data.bytes(1, value);
        })
    }
}

/// Lists the IPv4 tables, which only a kernel with nf_tables answers.
pub(crate) fn table_query() -> Vec<u8> {
    dump_query(GETTABLE, NFPROTO_IPV4)
}

/// Lists the tables of every family.
pub(crate) fn tables_query() -> Vec<u8> {
    dump_query(GETTABLE, 0)
}

fn dump_query(operation: u16, family: u8) -> Vec<u8> {
    let mut out = 20_u32.to_ne_bytes().to_vec();
    out.extend_from_slice(&((SUBSYSTEM << 8) | operation).to_ne_bytes());
    out.extend_from_slice(&(NLM_F_REQUEST | NLM_F_DUMP).to_ne_bytes());
    out.extend_from_slice(&[0; 8]);
    out.extend_from_slice(&[family, 0, 0, 0]);
    out
}

/// The attribute `kind` of a message as a dump returns it: an `nfgenmsg` and its attributes.
fn attribute(message: &[u8], kind: u16) -> Option<&[u8]> {
    let mut rest = message.get(4..)?;
    while let Some(&[a, b, c, d]) = rest.first_chunk::<4>() {
        let length = usize::from(u16::from_ne_bytes([a, b]));
        let value = rest.get(4..length)?;
        if u16::from_ne_bytes([c, d]) & 0x3fff == kind {
            return Some(value);
        }
        rest = rest.get(length.next_multiple_of(4)..).unwrap_or_default();
    }
    None
}

fn names(message: &[u8], kind: u16, name: &str) -> bool {
    attribute(message, kind).is_some_and(|value| value.strip_suffix(&[0]) == Some(name.as_bytes()))
}

pub(crate) fn is_inet_table(message: &[u8], name: &str) -> bool {
    message.first() == Some(&NFPROTO_INET) && names(message, 1, name)
}

pub(crate) const NFNLGRP_NFTABLES: i32 = 7;
const DOCKER_TABLE: &str = "filter";
const DOCKER_CHAIN: &str = "DOCKER-USER";
/// libnftnl's `NFTNL_UDATA_RULE_COMMENT`, the type of a comment in a rule's user data.
const UDATA_COMMENT: u8 = 0;

fn family_of(family: Family) -> u8 {
    nfproto(family == Family::V4)
}

pub(crate) fn chains_query(family: Family) -> Vec<u8> {
    dump_query(GETCHAIN, family_of(family))
}

pub(crate) fn is_docker_chain(message: &[u8]) -> bool {
    names(message, 1, DOCKER_TABLE) && names(message, 3, DOCKER_CHAIN)
}

pub(crate) fn docker_rules_query(family: Family) -> Vec<u8> {
    dump_query(GETRULE, family_of(family))
}

/// A rule with a comment, as far as Concord reads one.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct FilterRule {
    pub handle: u64,
    pub comment: String,
}

pub(crate) fn docker_rule(message: &[u8]) -> Option<FilterRule> {
    if !(names(message, 1, DOCKER_TABLE) && names(message, 2, DOCKER_CHAIN)) {
        return None;
    }
    let handle = u64::from_be_bytes(attribute(message, 3)?.try_into().ok()?);
    let mut data = attribute(message, 7)?;
    while let [kind, length, rest @ ..] = data {
        let value = rest.get(..usize::from(*length))?;
        if *kind == UDATA_COMMENT {
            let text = value.strip_suffix(&[0]).unwrap_or(value);
            let comment = String::from_utf8(text.to_vec()).ok()?;
            return Some(FilterRule { handle, comment });
        }
        data = rest.get(usize::from(*length)..)?;
    }
    None
}

/// Whether a datagram of nftables notifications speaks of `DOCKER-USER` or of its table.
pub(crate) fn touches_docker(mut bytes: &[u8]) -> bool {
    while let Some(header) = bytes.first_chunk::<16>() {
        let [a, b, c, d, e, f, ..] = *header;
        let length = u32::from_ne_bytes([a, b, c, d]) as usize;
        let kind = u16::from_ne_bytes([e, f]);
        let Some(message) = bytes.get(16..length) else {
            return false;
        };
        let ip = matches!(message.first(), Some(&(NFPROTO_IPV4 | NFPROTO_IPV6)));
        if ip && kind >> 8 == SUBSYSTEM && names(message, 1, DOCKER_TABLE) {
            let relevant = match kind & 0xff {
                NEWTABLE | DELTABLE => true,
                NEWCHAIN | DELCHAIN => names(message, 3, DOCKER_CHAIN),
                NEWRULE | DELRULE => names(message, 2, DOCKER_CHAIN),
                _ => false,
            };
            if relevant {
                return true;
            }
        }
        bytes = bytes
            .get(length.next_multiple_of(4).max(16)..)
            .unwrap_or_default();
    }
    false
}

/// One nfnetlink batch: the kernel applies all of its messages or none.
pub(crate) struct Batch {
    bytes: Vec<u8>,
    messages: usize,
}

impl Batch {
    pub(crate) fn new() -> Self {
        let mut batch = Batch {
            bytes: Vec::new(),
            messages: 0,
        };
        batch.header(BATCH_BEGIN, NLM_F_REQUEST, 0, SUBSYSTEM, &[]);
        batch
    }

    fn header(&mut self, kind: u16, flags: u16, family: u8, resource: u16, attrs: &[u8]) {
        let length = (20 + attrs.len()) as u32;
        let sequence = self.messages as u32;
        self.bytes.extend_from_slice(&length.to_ne_bytes());
        self.bytes.extend_from_slice(&kind.to_ne_bytes());
        self.bytes.extend_from_slice(&flags.to_ne_bytes());
        self.bytes.extend_from_slice(&sequence.to_ne_bytes());
        self.bytes.extend_from_slice(&0_u32.to_ne_bytes());
        self.bytes.push(family);
        self.bytes.push(0);
        self.bytes.extend_from_slice(&resource.to_be_bytes());
        self.bytes.extend_from_slice(attrs);
    }

    fn message(&mut self, operation: u16, flags: u16, attrs: &Attrs) {
        self.message_in(NFPROTO_INET, operation, flags, attrs);
    }

    fn message_in(&mut self, family: u8, operation: u16, flags: u16, attrs: &Attrs) {
        self.messages += 1;
        self.header(
            (SUBSYSTEM << 8) | operation,
            NLM_F_REQUEST | NLM_F_ACK | flags,
            family,
            0,
            &attrs.0,
        );
    }

    /// An accept of what comes from, or goes to, `device`, ahead of the rules of `DOCKER-USER`.
    pub(crate) fn insert_docker_accept(
        &mut self,
        family: Family,
        device: &str,
        incoming: bool,
        comment: &str,
    ) {
        let mut text = comment.as_bytes().to_vec();
        text.truncate(usize::from(u8::MAX) - 1);
        text.push(0);
        let mut data = vec![UDATA_COMMENT, text.len() as u8];
        data.extend_from_slice(&text);
        let mut attrs = Attrs::default();
        attrs
            .string(1, DOCKER_TABLE)
            .string(2, DOCKER_CHAIN)
            .nested(4, |list| {
                let key = if incoming { META_IIFNAME } else { META_OIFNAME };
                Exprs(list)
                    .name(key, CMP_EQ, device)
                    .expr("counter", |_| {})
                    .verdict(VERDICT_ACCEPT);
            })
            .bytes(7, &data);
        self.message_in(family_of(family), NEWRULE, NLM_F_CREATE, &attrs);
    }

    pub(crate) fn delete_docker_rule(&mut self, family: Family, handle: u64) {
        let mut attrs = Attrs::default();
        attrs
            .string(1, DOCKER_TABLE)
            .string(2, DOCKER_CHAIN)
            .bytes(3, &handle.to_be_bytes());
        self.message_in(family_of(family), DELRULE, 0, &attrs);
    }

    /// The bytes to send and how many acknowledgements answer them.
    pub(crate) fn finish(mut self) -> (Vec<u8>, usize) {
        let messages = self.messages;
        self.messages += 1;
        self.header(BATCH_END, NLM_F_REQUEST, 0, SUBSYSTEM, &[]);
        (self.bytes, messages)
    }

    pub(crate) fn add_table(&mut self, owned: bool) {
        let mut attrs = Attrs::default();
        attrs.string(1, TABLE);
        attrs.u32(2, if owned { TABLE_F_OWNER } else { 0 });
        self.message(NEWTABLE, NLM_F_CREATE, &attrs);
    }

    pub(crate) fn delete_table(&mut self) {
        let mut attrs = Attrs::default();
        attrs.string(1, TABLE);
        self.message(DELTABLE, 0, &attrs);
    }

    pub(crate) fn add_ruleset(&mut self, ruleset: &Ruleset) {
        for (index, set) in ruleset.sets.iter().enumerate() {
            self.add_set(index as u32 + 1, set);
        }
        for chain in &ruleset.chains {
            self.add_chain(chain);
            for rule in &chain.rules {
                self.add_rule(chain.name, rule);
            }
        }
    }

    fn add_set(&mut self, id: u32, set: &Set) {
        let (flags, kind, width) = match &set.kind {
            SetKind::Mac(_) => (SET_F_CONSTANT, TYPE_ETHER_ADDR, 6),
            SetKind::Protocols(_) => (SET_F_CONSTANT, TYPE_INET_PROTO, 1),
            SetKind::Addresses(Family::V4, _) => (SET_F_INTERVAL, TYPE_IPV4_ADDR, 4),
            SetKind::Addresses(Family::V6, _) => (SET_F_INTERVAL, TYPE_IPV6_ADDR, 16),
        };
        let mut attrs = Attrs::default();
        attrs
            .string(1, TABLE)
            .string(2, set.name)
            .u32(3, flags)
            .u32(4, kind)
            .u32(5, width)
            .u32(10, id);
        self.message(NEWSET, NLM_F_CREATE, &attrs);
        match &set.kind {
            SetKind::Mac(addresses) => {
                for chunk in addresses.chunks(RANGES_PER_MESSAGE) {
                    let keys: Vec<_> = chunk.iter().map(|mac| (mac.to_vec(), false)).collect();
                    self.add_elements(set.name, &keys);
                }
            }
            SetKind::Protocols(protocols) => {
                let keys: Vec<_> = protocols.iter().map(|p| (vec![*p], false)).collect();
                self.add_elements(set.name, &keys);
            }
            SetKind::Addresses(family, ranges) => self.add_ranges(set.name, *family, ranges),
        }
    }

    /// `ranges` are inclusive, sorted and apart from each other.
    fn add_ranges(&mut self, name: &str, family: Family, ranges: &[(u128, u128)]) {
        let (width, last) = match family {
            Family::V4 => (4, u128::from(u32::MAX)),
            Family::V6 => (16, u128::MAX),
        };
        let key = |value: u128| value.to_be_bytes().split_at(16 - width).1.to_vec();
        for chunk in ranges.chunks(RANGES_PER_MESSAGE) {
            let mut keys = Vec::with_capacity(chunk.len() * 2);
            for &(start, end) in chunk {
                keys.push((key(start), false));
                // A range that reaches the top of the family has no end element.
                if end < last {
                    keys.push((key(end + 1), true));
                }
            }
            self.add_elements(name, &keys);
        }
    }

    fn add_elements(&mut self, name: &str, keys: &[(Vec<u8>, bool)]) {
        if keys.is_empty() {
            return;
        }
        let mut attrs = Attrs::default();
        attrs.string(1, TABLE).string(2, name).nested(3, |list| {
            for (key, interval_end) in keys {
                list.nested(1, |element| {
                    element.data(1, key);
                    if *interval_end {
                        element.u32(3, ELEM_INTERVAL_END);
                    }
                });
            }
        });
        self.message(NEWSETELEM, NLM_F_CREATE, &attrs);
    }

    pub(crate) fn replace_ranges(&mut self, name: &str, family: Family, ranges: &[(u128, u128)]) {
        let mut attrs = Attrs::default();
        attrs.string(1, TABLE).string(2, name);
        self.message(DELSETELEM, 0, &attrs);
        self.add_ranges(name, family, ranges);
    }

    fn add_chain(&mut self, chain: &Chain) {
        let hook = match chain.hook {
            Hook::Prerouting => 0,
            Hook::Input => 1,
            Hook::Output => 3,
        };
        let kind = match chain.kind {
            ChainType::Nat => "nat",
            ChainType::Route => "route",
            ChainType::Filter => "filter",
        };
        let mut attrs = Attrs::default();
        attrs
            .string(1, TABLE)
            .string(3, chain.name)
            .nested(4, |attr| {
                attr.u32(1, hook).u32(2, chain.priority as u32);
            })
            .u32(5, 1)
            .string(7, kind);
        self.message(NEWCHAIN, NLM_F_CREATE, &attrs);
    }

    fn add_rule(&mut self, chain: &str, terms: &[Term]) {
        let mut attrs = Attrs::default();
        attrs.string(1, TABLE).string(2, chain).nested(4, |list| {
            for term in terms {
                encode(&mut Exprs(list), term);
            }
        });
        self.message(NEWRULE, NLM_F_CREATE | NLM_F_APPEND, &attrs);
    }
}

struct Exprs<'a>(&'a mut Attrs);

impl Exprs<'_> {
    fn expr(&mut self, name: &str, build: impl FnOnce(&mut Attrs)) -> &mut Self {
        self.0.nested(1, |element| {
            element.string(1, name).nested(2, build);
        });
        self
    }

    fn meta(&mut self, key: u32) -> &mut Self {
        self.expr("meta", |a| {
            a.u32(2, key).u32(1, REG);
        })
    }

    fn set_meta_mark(&mut self) -> &mut Self {
        self.expr("meta", |a| {
            a.u32(2, META_MARK).u32(3, REG);
        })
    }

    fn ct(&mut self, key: u32) -> &mut Self {
        self.expr("ct", |a| {
            a.u32(2, key).u32(1, REG);
        })
    }

    fn set_ct_mark(&mut self) -> &mut Self {
        self.expr("ct", |a| {
            a.u32(2, CT_MARK).u32(4, REG);
        })
    }

    fn cmp(&mut self, operation: u32, value: &[u8]) -> &mut Self {
        self.expr("cmp", |a| {
            a.u32(1, REG).u32(2, operation).data(3, value);
        })
    }

    fn within(&mut self, start: &[u8], end: &[u8]) -> &mut Self {
        if start == end {
            return self.cmp(CMP_EQ, start);
        }
        self.cmp(CMP_GTE, start).cmp(CMP_LTE, end)
    }

    fn payload(&mut self, base: u32, offset: u32, length: u32) -> &mut Self {
        self.expr("payload", |a| {
            a.u32(1, REG).u32(2, base).u32(3, offset).u32(4, length);
        })
    }

    fn lookup(&mut self, set: &str, inside: bool) -> &mut Self {
        self.expr("lookup", |a| {
            a.string(1, set).u32(2, REG);
            if !inside {
                a.u32(5, LOOKUP_F_INV);
            }
        })
    }

    fn immediate(&mut self, value: &[u8]) -> &mut Self {
        self.expr("immediate", |a| {
            a.u32(1, REG).data(2, value);
        })
    }

    fn verdict(&mut self, code: u32) -> &mut Self {
        self.expr("immediate", |a| {
            a.u32(1, REG_VERDICT).nested(2, |data| {
                data.nested(2, |verdict| {
                    verdict.u32(1, code);
                });
            });
        })
    }

    fn name(&mut self, key: u32, operation: u32, name: &str) -> &mut Self {
        let mut padded = [0_u8; IFNAMSIZ];
        for (to, from) in padded.iter_mut().zip(name.bytes()) {
            *to = from;
        }
        self.meta(key).cmp(operation, &padded)
    }

    fn mark(&mut self, key_of_ct: bool, operation: u32, mark: u32) -> &mut Self {
        if key_of_ct {
            self.ct(CT_MARK);
        } else {
            self.meta(META_MARK);
        }
        self.cmp(operation, &mark.to_ne_bytes())
    }

    fn port(&mut self, offset: u32, start: u32, end: u32) -> &mut Self {
        self.payload(BASE_TRANSPORT, offset, 2)
            .within(&(start as u16).to_be_bytes(), &(end as u16).to_be_bytes())
    }
}

fn address(exprs: &mut Exprs<'_>, family: Family, destination: bool) {
    let (offset, width) = match (family, destination) {
        (Family::V4, false) => (12, 4),
        (Family::V4, true) => (16, 4),
        (Family::V6, false) => (8, 16),
        (Family::V6, true) => (24, 16),
    };
    exprs.payload(BASE_NETWORK, offset, width);
}

fn destination_is(exprs: &mut Exprs<'_>, to: IpAddr) {
    match to {
        IpAddr::V4(v4) => {
            address(exprs, Family::V4, true);
            exprs.cmp(CMP_EQ, &v4.octets());
        }
        IpAddr::V6(v6) => {
            address(exprs, Family::V6, true);
            exprs.cmp(CMP_EQ, &v6.octets());
        }
    }
}

fn nfproto(ipv4: bool) -> u8 {
    if ipv4 { NFPROTO_IPV4 } else { NFPROTO_IPV6 }
}

fn not_destination_natted(exprs: &mut Exprs<'_>) {
    exprs
        .ct(CT_STATUS)
        .expr("bitwise", |a| {
            a.u32(1, REG).u32(2, REG).u32(3, 4);
            a.data(4, &IPS_DST_NAT.to_ne_bytes());
            a.data(5, &0_u32.to_ne_bytes());
        })
        .cmp(CMP_EQ, &0_u32.to_ne_bytes());
}

fn encode(exprs: &mut Exprs<'_>, term: &Term) {
    match term {
        Term::Nfproto(family) => {
            exprs
                .meta(META_NFPROTO)
                .cmp(CMP_EQ, &[nfproto(*family == Family::V4)]);
        }
        Term::L4(protocol) => {
            exprs.meta(META_L4PROTO).cmp(CMP_EQ, &[*protocol]);
        }
        Term::L4In(set) => {
            exprs.meta(META_L4PROTO).lookup(set, true);
        }
        Term::L4NotIn(set) => {
            exprs.meta(META_L4PROTO).lookup(set, false);
        }
        Term::Daddr {
            family,
            set,
            inside,
        } => {
            address(exprs, *family, true);
            exprs.lookup(set, *inside);
        }
        Term::DaddrIs(to) => destination_is(exprs, *to),
        Term::SaddrIn { family, set } => {
            address(exprs, *family, false);
            exprs.lookup(set, true);
        }
        Term::NonEthernet => {
            exprs.meta(META_IIFTYPE).cmp(CMP_NEQ, &1_u16.to_ne_bytes());
        }
        Term::SourceMac { set, inside } => {
            exprs.payload(BASE_LL_HEADER, 6, 6).lookup(set, *inside);
        }
        Term::Iif(name) => {
            exprs.name(META_IIFNAME, CMP_EQ, name);
        }
        Term::IifNot(name) => {
            exprs.name(META_IIFNAME, CMP_NEQ, name);
        }
        Term::Oif(name) => {
            exprs.name(META_OIFNAME, CMP_EQ, name);
        }
        Term::OifNot(name) => {
            exprs.name(META_OIFNAME, CMP_NEQ, name);
        }
        Term::Mark(mark) => {
            exprs.mark(false, CMP_EQ, *mark);
        }
        Term::CtMark(mark) => {
            exprs.mark(true, CMP_EQ, *mark);
        }
        Term::CtMarkNot(mark) => {
            exprs.mark(true, CMP_NEQ, *mark);
        }
        Term::Uid(range) => {
            exprs
                .meta(META_SKUID)
                .expr("byteorder", |a| {
                    a.u32(1, REG).u32(2, REG).u32(3, BYTEORDER_HTON);
                    a.u32(4, 4).u32(5, 4);
                })
                .within(&range.start.to_be_bytes(), &range.end.to_be_bytes());
        }
        Term::Sport(range) => {
            exprs.port(0, range.start, range.end);
        }
        Term::Dport(range) => {
            exprs.port(2, range.start, range.end);
        }
        Term::NotDestinationNatted => not_destination_natted(exprs),
        Term::Mptcp => {
            exprs
                .expr("exthdr", |a| {
                    a.u32(1, REG).bytes(2, &[TCPOPT_MPTCP]).u32(3, 0).u32(4, 1);
                    a.u32(5, EXTHDR_F_PRESENT).u32(6, EXTHDR_OP_TCPOPT);
                })
                .cmp(CMP_EQ, &[1]);
        }
        Term::SetMark(mark) => {
            exprs.immediate(&mark.to_ne_bytes()).set_meta_mark();
        }
        Term::MarkFromCt => {
            exprs.ct(CT_MARK).set_meta_mark();
        }
        Term::SaveMark => {
            exprs.meta(META_MARK).set_ct_mark();
        }
        Term::Return => {
            exprs.verdict(VERDICT_RETURN);
        }
        Term::Drop => {
            exprs.verdict(VERDICT_DROP);
        }
        Term::Redirect(port) => {
            exprs.immediate(&port.to_be_bytes()).expr("redir", |a| {
                a.u32(1, REG).u32(3, NAT_RANGE_PROTO_SPECIFIED);
            });
        }
        Term::Dnat(to) => {
            let (octets, family) = match to {
                IpAddr::V4(v4) => (v4.octets().to_vec(), nfproto(true)),
                IpAddr::V6(v6) => (v6.octets().to_vec(), nfproto(false)),
            };
            exprs.immediate(&octets).expr("nat", |a| {
                a.u32(1, NAT_DNAT).u32(2, family.into()).u32(3, REG);
            });
        }
        Term::Reset => {
            exprs.expr("reject", |a| {
                a.u32(1, REJECT_TCP_RST);
            });
        }
    }
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "test setup and assertions"
)]
mod tests {
    use super::*;

    struct Message {
        kind: u16,
        flags: u16,
        family: u8,
        attrs: Vec<u8>,
    }

    fn messages(mut bytes: &[u8]) -> Vec<Message> {
        let mut out = Vec::new();
        while !bytes.is_empty() {
            let length = u32::from_ne_bytes(bytes[..4].try_into().unwrap()) as usize;
            out.push(Message {
                kind: u16::from_ne_bytes(bytes[4..6].try_into().unwrap()),
                flags: u16::from_ne_bytes(bytes[6..8].try_into().unwrap()),
                family: bytes[16],
                attrs: bytes[20..length].to_vec(),
            });
            bytes = &bytes[length..];
        }
        out
    }

    fn attrs(mut bytes: &[u8]) -> Vec<(u16, Vec<u8>)> {
        let mut out = Vec::new();
        while !bytes.is_empty() {
            let length = usize::from(u16::from_ne_bytes(bytes[..2].try_into().unwrap()));
            let kind = u16::from_ne_bytes(bytes[2..4].try_into().unwrap()) & !NLA_F_NESTED;
            out.push((kind, bytes[4..length].to_vec()));
            bytes = &bytes[length.next_multiple_of(4)..];
        }
        out
    }

    fn attr(bytes: &[u8], kind: u16) -> Vec<u8> {
        attrs(bytes).into_iter().find(|a| a.0 == kind).unwrap().1
    }

    fn expressions(terms: &[Term]) -> Vec<(String, Vec<u8>)> {
        let mut batch = Batch::new();
        batch.add_rule("output", terms);
        let (bytes, _) = batch.finish();
        let rule = &messages(&bytes)[1];
        attrs(&attr(&rule.attrs, 4))
            .into_iter()
            .map(|(_, element)| {
                let name = attr(&element, 1);
                let name = String::from_utf8(name[..name.len() - 1].to_vec()).unwrap();
                (name, attr(&element, 2))
            })
            .collect()
    }

    fn elements(message: &Message) -> Vec<(Vec<u8>, bool)> {
        attrs(&attr(&message.attrs, 3))
            .into_iter()
            .map(|(_, element)| {
                let ends = attrs(&element).iter().any(|a| a.0 == 3);
                (attr(&attr(&element, 1), 1), ends)
            })
            .collect()
    }

    #[test]
    fn a_batch_is_framed_and_counts_the_messages_to_acknowledge() {
        let mut batch = Batch::new();
        batch.add_table(true);
        batch.delete_table();
        let (bytes, acknowledged) = batch.finish();
        let messages = messages(&bytes);
        assert_eq!(acknowledged, 2);
        let kinds: Vec<_> = messages.iter().map(|m| m.kind).collect();
        assert_eq!(kinds, [0x10, 0xa00, 0xa02, 0x11]);
        assert_eq!(messages[1].flags, NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE);
        assert_eq!(messages[1].family, NFPROTO_INET);
    }

    #[test]
    fn only_an_owned_table_asks_the_kernel_to_remove_it_with_its_socket() {
        for (owned, flags) in [(true, 2_u32), (false, 0)] {
            let mut batch = Batch::new();
            batch.add_table(owned);
            let (bytes, _) = batch.finish();
            let table = &messages(&bytes)[1];
            assert_eq!(attr(&table.attrs, 1), b"concord\0");
            assert_eq!(attr(&table.attrs, 2), flags.to_be_bytes());
        }
    }

    #[test]
    fn ranges_are_half_open_elements_and_the_top_range_has_no_end() {
        let mut batch = Batch::new();
        batch.replace_ranges(
            "s",
            Family::V4,
            &[(0x0a00_0000, 0x0a00_00ff), (0xffff_ff00, 0xffff_ffff)],
        );
        let (bytes, _) = batch.finish();
        let messages = messages(&bytes);
        assert_eq!(messages[1].kind, 0xa0e);
        assert_eq!(attrs(&messages[1].attrs).len(), 2);
        assert_eq!(
            elements(&messages[2]),
            [
                (vec![10, 0, 0, 0], false),
                (vec![10, 0, 1, 0], true),
                (vec![255, 255, 255, 0], false),
            ]
        );
    }

    #[test]
    fn a_large_set_is_split_so_no_attribute_overflows() {
        let ranges: Vec<_> = (0..2000_u128).map(|i| (i * 4, i * 4 + 1)).collect();
        let mut batch = Batch::new();
        batch.replace_ranges("s", Family::V6, &ranges);
        let (bytes, _) = batch.finish();
        let messages = messages(&bytes);
        let added: Vec<_> = messages.iter().filter(|m| m.kind == 0xa0c).collect();
        assert_eq!(added.len(), 2);
        assert_eq!(elements(added[0]).len(), 2 * 1023);
        let total: usize = added.iter().map(|m| elements(m).len()).sum();
        assert_eq!(total, 4000);
    }

    #[test]
    fn mac_lookup_uses_the_ethernet_source_and_six_byte_keys() {
        let mut batch = Batch::new();
        let mac = [2, 3, 4, 5, 6, 7];
        batch.add_set(
            1,
            &Set {
                name: "s",
                kind: SetKind::Mac(vec![mac]),
            },
        );
        let (bytes, _) = batch.finish();
        let messages = messages(&bytes);
        assert_eq!(attr(&messages[1].attrs, 4), 9_u32.to_be_bytes());
        assert_eq!(attr(&messages[1].attrs, 5), 6_u32.to_be_bytes());
        assert_eq!(elements(&messages[2]), [(mac.to_vec(), false)]);
        let exprs = expressions(&[
            Term::NonEthernet,
            Term::SourceMac {
                set: "s",
                inside: false,
            },
        ]);
        assert_eq!(attr(&exprs[0].1, 2), 8_u32.to_be_bytes());
        assert_eq!(attr(&exprs[1].1, 2), CMP_NEQ.to_be_bytes());
        assert_eq!(attr(&attr(&exprs[1].1, 3), 1), 1_u16.to_ne_bytes());
        assert_eq!(attr(&exprs[2].1, 2), 0_u32.to_be_bytes());
        assert_eq!(attr(&exprs[2].1, 3), 6_u32.to_be_bytes());
        assert_eq!(attr(&exprs[2].1, 4), 6_u32.to_be_bytes());
        assert_eq!(attr(&exprs[3].1, 5), LOOKUP_F_INV.to_be_bytes());
    }

    #[test]
    fn a_uid_range_is_compared_in_network_order() {
        let range = crate::IdRange {
            start: 1000,
            end: 1999,
        };
        let exprs = expressions(&[Term::Uid(range)]);
        let names: Vec<_> = exprs.iter().map(|e| e.0.as_str()).collect();
        assert_eq!(names, ["meta", "byteorder", "cmp", "cmp"]);
        assert_eq!(attr(&attr(&exprs[2].1, 3), 1), 1000_u32.to_be_bytes());
        assert_eq!(attr(&exprs[2].1, 2), CMP_GTE.to_be_bytes());
        assert_eq!(attr(&exprs[3].1, 2), CMP_LTE.to_be_bytes());
    }

    #[test]
    fn marks_are_in_host_order_and_saved_to_the_connection() {
        let exprs = expressions(&[Term::SetMark(0x2023), Term::SaveMark]);
        let names: Vec<_> = exprs.iter().map(|e| e.0.as_str()).collect();
        assert_eq!(names, ["immediate", "meta", "meta", "ct"]);
        assert_eq!(attr(&attr(&exprs[0].1, 2), 1), 0x2023_u32.to_ne_bytes());
        assert_eq!(attr(&exprs[1].1, 3), REG.to_be_bytes());
        assert_eq!(attr(&exprs[3].1, 4), REG.to_be_bytes());
    }

    #[test]
    fn a_redirect_carries_the_port_in_network_order() {
        let exprs = expressions(&[Term::Redirect(4321)]);
        assert_eq!(exprs[1].0, "redir");
        assert_eq!(attr(&attr(&exprs[0].1, 2), 1), 4321_u16.to_be_bytes());
    }

    #[test]
    fn an_interface_name_is_compared_over_its_whole_field() {
        let exprs = expressions(&[Term::Oif("tun9".into())]);
        let mut name = [0_u8; 16];
        name[..4].copy_from_slice(b"tun9");
        assert_eq!(attr(&attr(&exprs[1].1, 3), 1), name);
    }

    #[test]
    fn an_inverted_lookup_is_flagged() {
        let exprs = expressions(&[Term::L4NotIn("udp_icmp")]);
        assert_eq!(attr(&exprs[1].1, 5), LOOKUP_F_INV.to_be_bytes());
        let exprs = expressions(&[Term::L4In("udp_icmp")]);
        assert!(!attrs(&exprs[1].1).iter().any(|a| a.0 == 5));
    }

    #[test]
    fn a_verdict_is_written_to_the_verdict_register() {
        let exprs = expressions(&[Term::Return]);
        assert_eq!(attr(&exprs[0].1, 1), 0_u32.to_be_bytes());
        let code = attr(&attr(&attr(&exprs[0].1, 2), 2), 1);
        assert_eq!(code, (-5_i32).to_be_bytes());
    }
}
