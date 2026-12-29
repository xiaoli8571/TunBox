use crate::http1::percent_decode;

type RequestTarget<'a> = (Option<Vec<u8>>, &'a [u8], &'a [u8]);

/// `ParseRequestURI` as `readRequest` calls it (`request.go:1104-1125`, `net/url`
/// `parse`): the authority, if the target names one, the path and the query. `None` is a
/// target Go refuses; the path's escapes are left to the caller.
pub(crate) fn split_request_target<'a>(
    method: &[u8],
    target: &'a [u8],
) -> Option<RequestTarget<'a>> {
    if target.iter().any(|&b| b < 0x20 || b == 0x7f) {
        return None;
    }
    let mut halves = target.splitn(2, |&b| b == b'?');
    let before = halves.next().unwrap_or_default();
    let query = halves.next().unwrap_or_default();
    let rest = if method == b"CONNECT" && !before.starts_with(b"/") {
        before
    } else if target == b"*" || before.starts_with(b"/") {
        return Some((None, before, query));
    } else {
        let mut parts = before.splitn(2, |&b| b == b':');
        let scheme = parts.next().unwrap_or_default();
        let rest = parts.next().filter(|_| {
            scheme.first().is_some_and(u8::is_ascii_alphabetic)
                && scheme
                    .iter()
                    .all(|&b| b.is_ascii_alphanumeric() || b"+-.".contains(&b))
        })?;
        match rest.strip_prefix(b"//") {
            Some(rest) => rest,
            None => {
                let path = if rest.starts_with(b"/") { rest } else { b"" };
                return Some((None, path, query));
            }
        }
    };
    let end = rest.iter().position(|&b| b == b'/').unwrap_or(rest.len());
    let (authority, path) = rest.split_at(end);
    let host = authority_host(authority)?;
    Some(((!host.is_empty()).then_some(host), path, query))
}

/// `net/url` `parseAuthority` and `parseHost` under `urlstrictcolons=0`, which the peer is
/// built with: the port follows the last colon whatever the scheme.
fn authority_host(authority: &[u8]) -> Option<Vec<u8>> {
    const HOST_MARKS: &[u8] = b"-._~!$&'()*+,;=:[]<>\"";
    let named = |b: &u8| !b.is_ascii() || b.is_ascii_alphanumeric() || HOST_MARKS.contains(b);
    let (user, host) = match authority.iter().rposition(|&b| b == b'@') {
        Some(at) => (authority.get(..at), authority.get(at + 1..)),
        None => (None, Some(authority)),
    };
    let user = user.unwrap_or_default();
    let host = host.unwrap_or_default();
    if !user
        .iter()
        .all(|&b| b.is_ascii_alphanumeric() || b"-._:~!$&'()*+,;=%@".contains(&b))
    {
        return None;
    }
    percent_decode(user).ok()?;
    let is_port = |p: &[u8]| match p {
        [] => true,
        [b':', digits @ ..] => digits.iter().all(u8::is_ascii_digit),
        _ => false,
    };
    // `unescape`: the bytes written must be a host's, and `escaped` says what an escape may name.
    let unescape = |part: &[u8], escaped: fn(u8) -> bool| {
        let mut pieces = part.split(|&b| b == b'%');
        let mut out = pieces.next().unwrap_or_default().to_vec();
        if !out.iter().all(named) {
            return None;
        }
        for piece in pieces {
            let (byte, raw) = piece
                .split_at_checked(2)
                .filter(|(hex, _)| hex.iter().all(u8::is_ascii_hexdigit))
                .and_then(|(hex, raw)| {
                    let hex = std::str::from_utf8(hex).ok()?;
                    Some((u8::from_str_radix(hex, 16).ok()?, raw))
                })
                .filter(|&(byte, raw)| escaped(byte) && raw.iter().all(named))?;
            out.push(byte);
            out.extend_from_slice(raw);
        }
        Some(out)
    };
    // `url.go:554`.
    if host.iter().skip(1).any(|&b| b == b'[') {
        return None;
    }
    let Some(literal) = host.strip_prefix(b"[") else {
        let colon = host.iter().rposition(|&b| b == b':');
        if !is_port(colon.and_then(|at| host.get(at..)).unwrap_or_default()) {
            return None;
        }
        // Only bytes past ASCII and `%` itself may be escaped in a name.
        return unescape(host, |b| b == b'%' || !b.is_ascii());
    };
    let end = literal.iter().rposition(|&b| b == b']')?;
    let (address, port) = literal.split_at(end);
    let zone_at = address.windows(3).position(|w| w == b"%25");
    let (address, zone) = address.split_at(zone_at.unwrap_or(address.len()));
    // A zone's escapes may name `%`, a space, or a byte a host may hold.
    let decoded = unescape(zone, |b| {
        b.is_ascii_alphanumeric() || b"% -._~!$&'()*+,;=:[]<>\"".contains(&b)
    })?;
    let valid = port.get(1..).is_some_and(is_port)
        && (zone.is_empty() || decoded.len() > 1)
        && std::str::from_utf8(address).is_ok_and(|a| a.parse::<std::net::Ipv6Addr>().is_ok());
    if !valid {
        return None;
    }
    Some([b"[", address, &decoded, port].concat())
}
