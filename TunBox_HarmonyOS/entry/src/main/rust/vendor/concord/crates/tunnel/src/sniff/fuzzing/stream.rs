use std::net::{IpAddr, Ipv4Addr};

use concord_common::fuzzing::{Input, Pieces, cuts, runtime};
use concord_common::{DnsMode, Host};

use super::super::dispatcher::{
    DataSniffer, Dispatcher, DispatcherConfig, MAX_SNIFF_BUFFER, SniffTarget, SnifferEntry,
    SnifferKind,
};
use super::super::error::SniffError;
use super::super::http::HttpSniffer;
use super::super::tls::TlsSniffer;

/// Reads a count of cut marks and the marks, then takes the rest (at most the dispatcher's
/// 64 KiB read-ahead) as what a client sends first. Each stream sniffer must give every prefix
/// that it decides the verdict it gives the whole, and ask only for more than it holds; the
/// dispatcher, reading the bytes in the pieces the cuts make with a stall between them, must
/// reach the verdict it reaches reading them at once, with a head that is a prefix of them.
pub fn sniff_stream(data: &[u8]) {
    run(data);
}

/// The dispatcher's verdict on the bytes read at once.
pub(super) fn run(data: &[u8]) -> Option<Host> {
    let mut input = Input::new(data);
    let marks = input.marks();
    let bytes = input.rest();
    let bytes = bytes.get(..MAX_SNIFF_BUFFER).unwrap_or(bytes);
    let cuts = cuts(&marks, bytes.len());

    let sniffers: [(&str, &dyn DataSniffer); 2] = [("tls", &TlsSniffer), ("http", &HttpSniffer)];
    for (name, sniffer) in sniffers {
        keeps_its_verdict(name, sniffer, bytes, &cuts);
    }

    let whole = dispatch(bytes, &[]);
    let in_pieces = dispatch(bytes, &cuts);
    assert_eq!(
        in_pieces, whole,
        "the dispatcher's verdict changed with the reads' boundaries {cuts:?}"
    );
    whole
}

/// `None` while the sniffer asks for more, else whether it found a host and which.
fn decided(verdict: &Result<String, SniffError>) -> Option<Option<&str>> {
    match verdict {
        Err(SniffError::NeedAtLeast(_)) => None,
        Ok(host) => Some(Some(host)),
        Err(_) => Some(None),
    }
}

fn keeps_its_verdict(name: &str, sniffer: &dyn DataSniffer, bytes: &[u8], cuts: &[usize]) {
    let whole = sniffer.sniff(bytes);
    if let Err(SniffError::NeedAtLeast(need)) = whole {
        assert!(
            need > bytes.len(),
            "{name} asked for {need} bytes holding {}",
            bytes.len()
        );
    }
    for &cut in cuts {
        let prefix = bytes.get(..cut).unwrap_or_default();
        let verdict = sniffer.sniff(prefix);
        if let Err(SniffError::NeedAtLeast(need)) = verdict {
            assert!(need > cut, "{name} asked for {need} bytes holding {cut}");
            continue;
        }
        assert_eq!(
            decided(&verdict),
            decided(&whole),
            "{name} decided {verdict:?} on the first {cut} bytes and {whole:?} on all {}",
            bytes.len()
        );
    }
}

fn dispatch(bytes: &[u8], cuts: &[usize]) -> Option<Host> {
    let entry = |kind| SnifferEntry {
        kind,
        ports: vec![(1, u16::MAX)],
        override_dest: true,
    };
    let dispatcher = Dispatcher::new(DispatcherConfig {
        enable: true,
        sniffers: vec![entry(SnifferKind::Tls), entry(SnifferKind::Http)],
        parse_pure_ip: true,
        ..DispatcherConfig::default()
    });
    let mut stream = Pieces::new(bytes, cuts);
    let mut head = Vec::new();
    let mut host = None;
    let mut dst_ip = Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)));
    let mut dns_mode: Option<DnsMode> = None;
    let mut sniff_host = None;
    let mut target = SniffTarget {
        host: &mut host,
        dst_ip: &mut dst_ip,
        src_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
        dst_port: 443,
        dns_mode: &mut dns_mode,
        sniff_host: &mut sniff_host,
    };
    let Ok(runtime) = runtime() else {
        return None;
    };
    let sniffed = runtime.block_on(dispatcher.sniff_tcp(&mut stream, &mut head, &mut target));
    assert!(
        bytes.starts_with(&head),
        "the dispatcher's head is not what the client sent"
    );
    assert_eq!(sniffed, sniff_host.is_some());
    sniff_host
}
