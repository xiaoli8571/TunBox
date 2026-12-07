//! Native subscription & provider HTTP/HTTPS downloader (replacing Go `bridge/fetch.go`).
//!
//! Uses Tokio + BoringSSL (`meow_transport::tls::TlsLayer` with Chrome fingerprint) and
//! HarmonyOS NetConn (`OH_NetConn_GetAddrInfo` / `OH_NetConn_BindSocket`) on direct fetches.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub const MAX_FETCH_BYTES: usize = 8 * 1024 * 1024;
#[cfg(target_env = "ohos")]
const MAX_WIRE_BYTES: usize = MAX_FETCH_BYTES + 64 * 1024;
#[cfg(target_env = "ohos")]
const MAX_HEADER_BYTES: usize = 64 * 1024;
#[cfg(target_env = "ohos")]
const MAX_CHUNK_LINE_BYTES: usize = 4096;
#[cfg(target_env = "ohos")]
const MAX_REDIRECTS: usize = 5;
#[cfg(target_env = "ohos")]
const DOWNLOAD_TIMEOUT_SECS: u64 = 20;
#[cfg(target_env = "ohos")]
const CONNECT_TIMEOUT_SECS: u64 = 15;
#[cfg(target_env = "ohos")]
const TLS_HANDSHAKE_TIMEOUT_SECS: u64 = 10;

pub fn is_disallowed_hostname(host: &str) -> bool {
    let lower = host.trim().trim_end_matches('.').to_ascii_lowercase();
    lower.is_empty()
        || lower == "localhost"
        || lower.ends_with(".localhost")
        || lower.ends_with(".local")
        || lower == "localhost.localdomain"
        || lower == "ip6-localhost"
        || lower == "ip6-loopback"
}

pub fn is_public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_public_ipv4(v4),
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_public_ipv4(mapped);
            }
            is_public_ipv6(v6)
        }
    }
}

fn is_public_ipv4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    let is_cgnat = o[0] == 100 && (o[1] >= 64 && o[1] <= 127);
    let is_benchmark = o[0] == 198 && (o[1] == 18 || o[1] == 19);
    let is_doc = (o[0] == 192 && o[1] == 0 && o[2] == 2)
        || (o[0] == 198 && o[1] == 51 && o[2] == 100)
        || (o[0] == 203 && o[1] == 0 && o[2] == 113);
    !(ip.is_unspecified()
        || ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local()
        || ip.is_multicast()
        || ip.is_broadcast()
        || ip.is_documentation()
        || o[0] == 0
        || is_cgnat
        || is_benchmark
        || is_doc
        || o[0] >= 240)
}

fn is_public_ipv6(ip: Ipv6Addr) -> bool {
    let s = ip.segments();
    let is_ula = (s[0] & 0xfe00) == 0xfc00;
    let is_doc = s[0] == 0x2001 && s[1] == 0x0db8;
    let is_discard = s[0] == 0x0100 && s[1] == 0;
    !(ip.is_unspecified()
        || ip.is_loopback()
        || ip.is_unicast_link_local()
        || ip.is_multicast()
        || is_ula
        || is_doc
        || is_discard)
}

pub fn same_or_subdomain(host: &str, origin_host: &str) -> bool {
    let a = host.trim().trim_end_matches('.').to_ascii_lowercase();
    let b = origin_host
        .trim()
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if a.is_empty() || b.is_empty() {
        return false;
    }
    a == b || a.ends_with(&format!(".{b}"))
}

pub fn apply_content_encoding(raw: Vec<u8>, encoding_header: &str) -> Result<Vec<u8>, String> {
    let enc = encoding_header.trim().to_ascii_lowercase();
    let wants_gzip = enc.contains("gzip");
    let wants_deflate = enc.contains("deflate");

    if wants_gzip || wants_deflate {
        if raw.len() >= 2 && crate::http_body_codec::looks_compressed(&raw) {
            match crate::http_body_codec::decompress_with_limit(&raw, MAX_FETCH_BYTES) {
                Ok(decoded) => return Ok(decoded),
                Err(e) => {
                    if e.contains("超过限制") {
                        return Err(format!("response exceeds {MAX_FETCH_BYTES} byte limit"));
                    }
                    if raw.len() > MAX_FETCH_BYTES {
                        return Err(format!("response exceeds {MAX_FETCH_BYTES} byte limit"));
                    }
                    return Ok(raw);
                }
            }
        }
        if raw.len() > MAX_FETCH_BYTES {
            return Err(format!("response exceeds {MAX_FETCH_BYTES} byte limit"));
        }
        return Ok(raw);
    }

    // Some subscription panels return gzip/zlib payloads without Content-Encoding.
    if crate::http_body_codec::looks_compressed(&raw) {
        match crate::http_body_codec::decompress_with_limit(&raw, MAX_FETCH_BYTES) {
            Ok(decoded) => return Ok(decoded),
            Err(e) => {
                if e.contains("超过限制") {
                    return Err(format!("response exceeds {MAX_FETCH_BYTES} byte limit"));
                }
            }
        }
    }

    if raw.len() > MAX_FETCH_BYTES {
        return Err(format!("response exceeds {MAX_FETCH_BYTES} byte limit"));
    }
    Ok(raw)
}

pub fn parse_chunked_bytes(wire: &[u8], limit: usize) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    loop {
        let Some(rel_end) = wire[pos..].windows(2).position(|w| w == b"\r\n") else {
            return Err("incomplete chunk-size line".to_string());
        };
        if rel_end > 4096 {
            return Err("chunk-size line too long".to_string());
        }
        let line = std::str::from_utf8(&wire[pos..pos + rel_end])
            .map_err(|_| "non-UTF-8 chunk size".to_string())?;
        let hex = line.split(';').next().unwrap_or("").trim();
        let size = usize::from_str_radix(hex, 16)
            .map_err(|_| format!("invalid chunk size: {hex}"))?;
        pos += rel_end + 2;
        if size == 0 {
            return Ok(out);
        }
        if size > limit.saturating_sub(out.len()) {
            return Err(format!("response exceeds {limit} byte limit"));
        }
        if pos + size + 2 > wire.len() {
            return Err("incomplete chunk data".to_string());
        }
        out.extend_from_slice(&wire[pos..pos + size]);
        pos += size;
        if &wire[pos..pos + 2] != b"\r\n" {
            return Err("missing CRLF after chunk data".to_string());
        }
        pos += 2;
    }
}

#[cfg(target_env = "ohos")]
mod platform {
    use super::*;
    use meow_transport::tls::{TlsConfig, TlsLayer};
    use meow_transport::{Stream, Transport};
    use serde::Serialize;
    use std::ffi::CString;
    use std::io;
    use std::net::SocketAddr;
    use std::os::fd::AsRawFd;
    use std::time::Duration;
    use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
    use tokio::net::{TcpSocket, TcpStream};
    use url::{Host, Url};

    #[repr(C)]
    struct NetHandle {
        net_id: i32,
    }

    #[link(name = "net_connection")]
    unsafe extern "C" {
        fn OH_NetConn_GetDefaultNet(handle: *mut NetHandle) -> i32;
        fn OH_NetConn_BindSocket(fd: i32, handle: *mut NetHandle) -> i32;
        fn OH_NetConn_GetAddrInfo(
            host: *mut libc::c_char,
            serv: *mut libc::c_char,
            hint: *mut libc::addrinfo,
            res: *mut *mut libc::addrinfo,
            net_id: i32,
        ) -> i32;
        fn OH_NetConn_FreeDnsResult(res: *mut libc::addrinfo) -> i32;
    }

    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    struct FetchReply {
        status: u16,
        body: String,
        etag: String,
        user_info: String,
        disposition: String,
        profile_title: String,
        content_type: String,
        error: String,
    }

    impl FetchReply {
        fn err(status: u16, msg: impl Into<String>) -> String {
            serde_json::to_string(&FetchReply {
                status,
                body: String::new(),
                etag: String::new(),
                user_info: String::new(),
                disposition: String::new(),
                profile_title: String::new(),
                content_type: String::new(),
                error: msg.into(),
            })
            .unwrap_or_else(|_| "{\"status\":0,\"body\":\"\",\"error\":\"json encode failed\"}".to_string())
        }
    }

    struct ParsedHttpResponse {
        status: u16,
        etag: String,
        user_info: String,
        disposition: String,
        profile_title: String,
        content_type: String,
        content_encoding: String,
        location: String,
        body: Vec<u8>,
    }

    fn effective_net_id(requested: i32) -> i32 {
        if requested > 0 {
            return requested;
        }
        let mut handle = NetHandle { net_id: 0 };
        let rc = unsafe { OH_NetConn_GetDefaultNet(&mut handle) };
        if rc == 0 && handle.net_id > 0 {
            handle.net_id
        } else {
            0
        }
    }

    fn resolve_via_netconn(host: &str, net_id: i32) -> io::Result<Vec<IpAddr>> {
        let c_host = CString::new(host)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid hostname"))?;
        let mut hints: libc::addrinfo = unsafe { std::mem::zeroed() };
        hints.ai_family = libc::AF_UNSPEC;
        hints.ai_socktype = libc::SOCK_STREAM;
        let mut res: *mut libc::addrinfo = std::ptr::null_mut();
        let rc = unsafe {
            OH_NetConn_GetAddrInfo(
                c_host.as_ptr() as *mut libc::c_char,
                std::ptr::null_mut(),
                &mut hints,
                &mut res,
                net_id,
            )
        };
        if rc != 0 || res.is_null() {
            return Err(io::Error::other(format!("getaddressesbyname failed: rc={rc}")));
        }
        let mut ips = Vec::new();
        let mut cursor = res;
        while !cursor.is_null() {
            let info = unsafe { &*cursor };
            if !info.ai_addr.is_null() {
                if info.ai_family == libc::AF_INET {
                    let sin = unsafe { *(info.ai_addr as *const libc::sockaddr_in) };
                    let ip = IpAddr::V4(Ipv4Addr::from(sin.sin_addr.s_addr.to_ne_bytes()));
                    if !ips.contains(&ip) {
                        ips.push(ip);
                    }
                } else if info.ai_family == libc::AF_INET6 {
                    let sin6 = unsafe { *(info.ai_addr as *const libc::sockaddr_in6) };
                    let ip = IpAddr::V6(Ipv6Addr::from(sin6.sin6_addr.s6_addr));
                    if !ips.contains(&ip) {
                        ips.push(ip);
                    }
                }
            }
            cursor = info.ai_next;
        }
        unsafe {
            OH_NetConn_FreeDnsResult(res);
        }
        Ok(ips)
    }

    async fn resolve_target_ips(url: &Url, net_id: i32) -> Result<Vec<IpAddr>, String> {
        let host_str = url
            .host_str()
            .ok_or_else(|| "empty host in url".to_string())?
            .trim_start_matches('[')
            .trim_end_matches(']');
        if is_disallowed_hostname(host_str) {
            return Err("订阅目标命中私网或保留地址".to_string());
        }
        match url.host() {
            Some(Host::Ipv4(v4)) => {
                let ip = IpAddr::V4(v4);
                if !is_public_ip(ip) {
                    return Err("订阅目标命中私网或保留地址".to_string());
                }
                return Ok(vec![ip]);
            }
            Some(Host::Ipv6(v6)) => {
                let ip = IpAddr::V6(v6);
                if !is_public_ip(ip) {
                    return Err("订阅目标命中私网或保留地址".to_string());
                }
                return Ok(vec![ip]);
            }
            _ => {}
        }

        let ips: Vec<IpAddr> = if net_id > 0 {
            let host_owned = host_str.to_string();
            tokio::task::spawn_blocking(move || resolve_via_netconn(&host_owned, net_id))
                .await
                .map_err(|e| format!("DNS task failed: {e}"))?
                .map_err(|e| format!("未解析到地址: {e}"))?
        } else {
            let port = url.port_or_known_default().unwrap_or(80);
            let addrs = tokio::net::lookup_host((host_str, port))
                .await
                .map_err(|e| format!("未解析到地址: {e}"))?;
            addrs.map(|sa| sa.ip()).collect()
        };

        if ips.is_empty() {
            return Err("订阅域名未解析到地址".to_string());
        }
        let public: Vec<IpAddr> = ips.into_iter().filter(|ip| is_public_ip(*ip)).collect();
        if public.is_empty() {
            return Err("订阅域名解析到私网或保留地址".to_string());
        }
        Ok(public)
    }

    async fn connect_direct_tcp(ips: &[IpAddr], port: u16, net_id: i32) -> Result<TcpStream, String> {
        let mut last_err = String::from("connect failed");
        for ip in ips {
            let addr = SocketAddr::new(*ip, port);
            let socket = match addr {
                SocketAddr::V4(_) => TcpSocket::new_v4(),
                SocketAddr::V6(_) => TcpSocket::new_v6(),
            }
            .map_err(|e| format!("socket create failed: {e}"))?;

            if net_id > 0 {
                let mut handle = NetHandle { net_id };
                let rc = unsafe { OH_NetConn_BindSocket(socket.as_raw_fd(), &mut handle) };
                if rc != 0 {
                    return Err(format!("physical network socket bind failed: {rc}"));
                }
            }

            match tokio::time::timeout(
                Duration::from_secs(CONNECT_TIMEOUT_SECS),
                socket.connect(addr),
            )
            .await
            {
                Ok(Ok(stream)) => return Ok(stream),
                Ok(Err(e)) => last_err = format!("connect to {addr}: {e}"),
                Err(_) => last_err = format!("connect to {addr} timed out"),
            }
        }
        Err(last_err)
    }

    async fn read_head_bytes(reader: &mut (impl AsyncBufRead + Unpin)) -> Result<Vec<u8>, String> {
        let mut head = Vec::new();
        let mut saw_status = false;
        loop {
            let remaining = MAX_HEADER_BYTES.saturating_sub(head.len());
            if remaining == 0 {
                return Err(format!("HTTP response headers exceed {MAX_HEADER_BYTES} bytes"));
            }
            let start = head.len();
            (&mut *reader)
                .take(remaining as u64)
                .read_until(b'\n', &mut head)
                .await
                .map_err(|e| format!("read header failed: {e}"))?;
            let line = &head[start..];
            if !line.ends_with(b"\n") {
                return Err("incomplete HTTP response headers".to_string());
            }
            if !matches!(line, b"\r\n" | b"\n") {
                saw_status = true;
            } else if saw_status {
                return Ok(head);
            }
        }
    }

    async fn open_transport_stream(
        url: &Url,
        proxy_port: i32,
        net_id: i32,
    ) -> Result<(Box<dyn Stream>, bool), String> {
        let scheme = url.scheme();
        if scheme != "http" && scheme != "https" {
            return Err("invalid subscription URL scheme".to_string());
        }
        let host_raw = url
            .host_str()
            .ok_or_else(|| "empty host in url".to_string())?;
        let host_sni = host_raw.trim_start_matches('[').trim_end_matches(']');
        if is_disallowed_hostname(host_sni) {
            return Err("订阅目标命中私网或保留地址".to_string());
        }
        let port = url
            .port_or_known_default()
            .ok_or_else(|| "missing port".to_string())?;
        let is_https = scheme == "https";

        let use_proxy = (1..=65535).contains(&proxy_port);
        if use_proxy {
            let addr = SocketAddr::from(([127, 0, 0, 1], proxy_port as u16));
            let tcp = tokio::time::timeout(
                Duration::from_secs(CONNECT_TIMEOUT_SECS),
                TcpStream::connect(addr),
            )
            .await
            .map_err(|_| "connect to local proxy timed out".to_string())?
            .map_err(|e| format!("connect to local proxy failed: {e}"))?;

            if !is_https {
                return Ok((Box::new(tcp), true));
            }

            let authority = format!("{host_raw}:{port}");
            let mut reader = BufReader::new(tcp);
            let connect_req = format!(
                "CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\nUser-Agent: TunBox\r\n\r\n"
            );
            reader
                .get_mut()
                .write_all(connect_req.as_bytes())
                .await
                .map_err(|e| format!("proxy CONNECT write failed: {e}"))?;
            reader
                .get_mut()
                .flush()
                .await
                .map_err(|e| format!("proxy CONNECT flush failed: {e}"))?;
            let head = read_head_bytes(&mut reader).await?;
            let mut headers = [httparse::EMPTY_HEADER; 32];
            let mut resp = httparse::Response::new(&mut headers);
            let parsed = resp
                .parse(&head)
                .map_err(|e| format!("proxy CONNECT parse error: {e}"))?;
            if parsed.is_partial() {
                return Err("incomplete proxy CONNECT response".to_string());
            }
            let code = resp.code.unwrap_or(0);
            if !(200..300).contains(&code) {
                return Err(format!("proxy CONNECT HTTP {code}"));
            }
            let tcp = reader.into_inner();
            let tls_stream = upgrade_tls(Box::new(tcp), host_sni).await?;
            return Ok((tls_stream, false));
        }

        let ips = resolve_target_ips(url, net_id).await?;
        let tcp = connect_direct_tcp(&ips, port, net_id).await?;
        if is_https {
            let tls_stream = upgrade_tls(Box::new(tcp), host_sni).await?;
            Ok((tls_stream, false))
        } else {
            Ok((Box::new(tcp), false))
        }
    }

    async fn upgrade_tls(inner: Box<dyn Stream>, sni: &str) -> Result<Box<dyn Stream>, String> {
        let mut cfg = TlsConfig::new(sni);
        cfg.fingerprint = Some("chrome".to_string());
        cfg.alpn = vec!["http/1.1".to_string()];
        let tls = TlsLayer::new(&cfg)
            .map_err(|e| format!("TLS config error for '{sni}': {e}"))?;
        tokio::time::timeout(
            Duration::from_secs(TLS_HANDSHAKE_TIMEOUT_SECS),
            tls.connect(inner),
        )
        .await
        .map_err(|_| format!("TLS handshake to {sni} timed out"))?
        .map_err(|e| format!("TLS handshake to {sni}: {e}"))
    }

    async fn read_body_bytes(
        reader: &mut (impl AsyncBufRead + Unpin),
        content_length: Option<usize>,
        chunked: bool,
    ) -> Result<Vec<u8>, String> {
        if chunked {
            let mut body = Vec::new();
            let mut line = Vec::new();
            loop {
                line.clear();
                (&mut *reader)
                    .take(MAX_CHUNK_LINE_BYTES as u64)
                    .read_until(b'\n', &mut line)
                    .await
                    .map_err(|e| format!("read chunk header failed: {e}"))?;
                let size_line = line
                    .strip_suffix(b"\r\n")
                    .or_else(|| line.strip_suffix(b"\n"))
                    .ok_or_else(|| "incomplete chunk-size line".to_string())?;
                let size_str = std::str::from_utf8(size_line)
                    .map_err(|_| "non-UTF-8 chunk size".to_string())?;
                let hex = size_str.split(';').next().unwrap_or("").trim();
                let size = usize::from_str_radix(hex, 16)
                    .map_err(|_| format!("invalid chunk size: {hex}"))?;
                if size == 0 {
                    return Ok(body);
                }
                if body.len().saturating_add(size) > MAX_WIRE_BYTES {
                    return Err(format!("response exceeds {MAX_FETCH_BYTES} byte limit"));
                }
                let start = body.len();
                body.resize(start + size, 0);
                reader
                    .read_exact(&mut body[start..])
                    .await
                    .map_err(|e| format!("read chunk body failed: {e}"))?;
                let mut crlf = [0u8; 2];
                reader
                    .read_exact(&mut crlf)
                    .await
                    .map_err(|e| format!("read chunk CRLF failed: {e}"))?;
                if &crlf != b"\r\n" {
                    return Err("invalid chunk terminator".to_string());
                }
            }
        }

        if let Some(len) = content_length {
            if len > MAX_WIRE_BYTES {
                return Err(format!("response exceeds {MAX_FETCH_BYTES} byte limit"));
            }
            let mut body = vec![0u8; len];
            reader
                .read_exact(&mut body)
                .await
                .map_err(|e| format!("read response body failed: {e}"))?;
            return Ok(body);
        }

        let mut body = Vec::new();
        (&mut *reader)
            .take((MAX_WIRE_BYTES + 1) as u64)
            .read_to_end(&mut body)
            .await
            .map_err(|e| format!("read response body failed: {e}"))?;
        if body.len() > MAX_WIRE_BYTES {
            return Err(format!("response exceeds {MAX_FETCH_BYTES} byte limit"));
        }
        Ok(body)
    }

    async fn perform_single_http(
        url: &Url,
        ua: &str,
        auth_header: Option<&str>,
        proxy_port: i32,
        net_id: i32,
    ) -> Result<ParsedHttpResponse, String> {
        let (stream, use_absolute_uri) = open_transport_stream(url, proxy_port, net_id).await?;
        let host_raw = url.host_str().unwrap_or("");
        let host_header = match url.port() {
            Some(p) => format!("{host_raw}:{p}"),
            None => host_raw.to_string(),
        };
        let target = if use_absolute_uri {
            let mut u = url.clone();
            u.set_fragment(None);
            u.to_string()
        } else {
            let path = if url.path().is_empty() { "/" } else { url.path() };
            match url.query() {
                Some(q) => format!("{path}?{q}"),
                None => path.to_string(),
            }
        };

        let mut req = format!(
            "GET {target} HTTP/1.1\r\n\
             Host: {host_header}\r\n\
             User-Agent: {ua}\r\n\
             Accept: */*\r\n\
             Accept-Encoding: gzip, deflate\r\n\
             Connection: close\r\n"
        );
        if let Some(auth) = auth_header {
            req.push_str("Authorization: ");
            req.push_str(auth);
            req.push_str("\r\n");
        }
        req.push_str("\r\n");

        let mut reader = BufReader::new(stream);
        reader
            .get_mut()
            .write_all(req.as_bytes())
            .await
            .map_err(|e| format!("write request failed: {e}"))?;
        reader
            .get_mut()
            .flush()
            .await
            .map_err(|e| format!("flush request failed: {e}"))?;

        let head = read_head_bytes(&mut reader).await?;
        let mut headers = [httparse::EMPTY_HEADER; 64];
        let mut resp = httparse::Response::new(&mut headers);
        let parsed = resp
            .parse(&head)
            .map_err(|e| format!("response parse error: {e}"))?;
        if parsed.is_partial() {
            return Err("incomplete HTTP response".to_string());
        }
        let status = resp
            .code
            .ok_or_else(|| "response missing status code".to_string())?;

        let mut etag = String::new();
        let mut user_info = String::new();
        let mut disposition = String::new();
        let mut profile_title = String::new();
        let mut content_type = String::new();
        let mut content_encoding = String::new();
        let mut location = String::new();
        let mut content_length: Option<usize> = None;
        let mut chunked = false;

        for h in resp.headers.iter() {
            let Ok(v) = std::str::from_utf8(h.value) else {
                continue;
            };
            let v = v.trim();
            if h.name.eq_ignore_ascii_case("etag") && etag.is_empty() {
                etag = v.to_string();
            } else if h.name.eq_ignore_ascii_case("subscription-userinfo") && user_info.is_empty() {
                user_info = v.to_string();
            } else if h.name.eq_ignore_ascii_case("content-disposition") && disposition.is_empty()
            {
                disposition = v.to_string();
            } else if h.name.eq_ignore_ascii_case("profile-title") && profile_title.is_empty() {
                profile_title = v.to_string();
            } else if h.name.eq_ignore_ascii_case("content-type") && content_type.is_empty() {
                content_type = v.to_string();
            } else if h.name.eq_ignore_ascii_case("content-encoding") && content_encoding.is_empty()
            {
                content_encoding = v.to_string();
            } else if h.name.eq_ignore_ascii_case("location") && location.is_empty() {
                location = v.to_string();
            } else if h.name.eq_ignore_ascii_case("content-length") {
                let len = v
                    .parse::<usize>()
                    .map_err(|_| "invalid Content-Length header".to_string())?;
                content_length = Some(len);
            } else if h.name.eq_ignore_ascii_case("transfer-encoding")
                && v.split(',').any(|t| t.trim().eq_ignore_ascii_case("chunked"))
            {
                chunked = true;
            }
        }

        if matches!(status, 301 | 302 | 303 | 307 | 308) {
            return Ok(ParsedHttpResponse {
                status,
                etag,
                user_info,
                disposition,
                profile_title,
                content_type,
                content_encoding,
                location,
                body: Vec::new(),
            });
        }

        if let Some(len) = content_length {
            if len > MAX_WIRE_BYTES {
                return Err(format!("response exceeds {MAX_FETCH_BYTES} byte limit"));
            }
        }

        let wire_body = read_body_bytes(&mut reader, content_length, chunked).await?;
        Ok(ParsedHttpResponse {
            status,
            etag,
            user_info,
            disposition,
            profile_title,
            content_type,
            content_encoding,
            location,
            body: wire_body,
        })
    }

    async fn fetch_inner(
        raw_url: String,
        user_agent: String,
        auth_header: String,
        proxy_port: i32,
        physical_net_id: i32,
    ) -> String {
        if raw_url.trim().is_empty() {
            return FetchReply::err(0, "empty url");
        }
        let initial_url = match Url::parse(raw_url.trim()) {
            Ok(u) => u,
            Err(e) => return FetchReply::err(0, format!("invalid url: {e}")),
        };
        if initial_url.scheme() != "http" && initial_url.scheme() != "https" {
            return FetchReply::err(0, "invalid url scheme");
        }
        let initial_host = match initial_url.host_str() {
            Some(h) if !h.is_empty() => h
                .trim_start_matches('[')
                .trim_end_matches(']')
                .to_string(),
            _ => return FetchReply::err(0, "empty host in url"),
        };
        let initial_was_https = initial_url.scheme() == "https";
        let ua = {
            let t = user_agent.trim();
            if t.is_empty() {
                "TunBox/v0 clash-verge Platform/OpenHarmony".to_string()
            } else {
                t.to_string()
            }
        };
        let net_id = if (1..=65535).contains(&proxy_port) {
            0
        } else {
            effective_net_id(physical_net_id)
        };

        let mut current = initial_url;
        let mut redirects = 0usize;
        loop {
            let cur_host = current
                .host_str()
                .unwrap_or("")
                .trim_start_matches('[')
                .trim_end_matches(']');
            let send_auth = if auth_header.is_empty() {
                None
            } else if same_or_subdomain(cur_host, &initial_host)
                && (!initial_was_https || current.scheme() == "https")
            {
                Some(auth_header.as_str())
            } else {
                None
            };

            let resp = match perform_single_http(&current, &ua, send_auth, proxy_port, net_id).await
            {
                Ok(r) => r,
                Err(e) => return FetchReply::err(0, e),
            };

            if matches!(resp.status, 301 | 302 | 303 | 307 | 308) {
                if redirects >= MAX_REDIRECTS {
                    return FetchReply::err(resp.status, "stopped after 5 redirects");
                }
                if resp.location.is_empty() {
                    return FetchReply::err(resp.status, format!("HTTP {} redirect without Location", resp.status));
                }
                let next = match current.join(&resp.location) {
                    Ok(u) => u,
                    Err(e) => return FetchReply::err(resp.status, format!("invalid redirect URL: {e}")),
                };
                if next.scheme() != "http" && next.scheme() != "https" {
                    return FetchReply::err(resp.status, "redirect to disallowed scheme");
                }
                if next.host_str().unwrap_or("").is_empty() {
                    return FetchReply::err(resp.status, "empty host in redirect URL");
                }
                current = next;
                redirects += 1;
                continue;
            }

            let decoded = match apply_content_encoding(resp.body, &resp.content_encoding) {
                Ok(b) => b,
                Err(e) => return FetchReply::err(resp.status, e),
            };

            if !(200..=299).contains(&resp.status) {
                return FetchReply::err(resp.status, format!("HTTP {}", resp.status));
            }

            let body_text = String::from_utf8_lossy(&decoded).into_owned();
            return serde_json::to_string(&FetchReply {
                status: resp.status,
                body: body_text,
                etag: resp.etag,
                user_info: resp.user_info,
                disposition: resp.disposition,
                profile_title: resp.profile_title,
                content_type: resp.content_type,
                error: String::new(),
            })
            .unwrap_or_else(|_| FetchReply::err(0, "json encode failed"));
        }
    }

    pub fn fetch_text(
        raw_url: &str,
        user_agent: &str,
        auth_header: &str,
        proxy_port: i32,
        physical_net_id: i32,
    ) -> String {
        let u = raw_url.to_string();
        let ua = user_agent.to_string();
        let auth = auth_header.to_string();
        match crate::meow_native::block_on(async move {
            tokio::time::timeout(
                Duration::from_secs(DOWNLOAD_TIMEOUT_SECS),
                fetch_inner(u, ua, auth, proxy_port, physical_net_id),
            )
            .await
        }) {
            Ok(Ok(reply)) => reply,
            Ok(Err(_)) => FetchReply::err(0, format!("request timed out after {DOWNLOAD_TIMEOUT_SECS}s")),
            Err(e) => FetchReply::err(0, format!("runtime error: {e}")),
        }
    }
}

#[cfg(target_env = "ohos")]
pub use platform::fetch_text;

#[cfg(not(target_env = "ohos"))]
pub fn fetch_text(
    _raw_url: &str,
    _user_agent: &str,
    _auth_header: &str,
    _proxy_port: i32,
    _physical_net_id: i32,
) -> String {
    "{\"status\":0,\"body\":\"\",\"error\":\"fetch_text is only supported on OHOS\"}".to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn public_ip_rejects_loopback_private_link_local_and_fakeip() {
        assert!(!is_public_ip(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))));
        assert!(!is_public_ip(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))));
        assert!(!is_public_ip(IpAddr::V4(Ipv4Addr::new(172, 16, 0, 1))));
        assert!(!is_public_ip(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1))));
        assert!(!is_public_ip(IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254))));
        assert!(!is_public_ip(IpAddr::V4(Ipv4Addr::new(100, 64, 0, 1))));
        assert!(!is_public_ip(IpAddr::V4(Ipv4Addr::new(198, 18, 0, 1))));
        assert!(!is_public_ip(IpAddr::V4(Ipv4Addr::new(198, 19, 255, 254))));
        assert!(!is_public_ip(IpAddr::V6(Ipv6Addr::LOCALHOST)));
        assert!(!is_public_ip(IpAddr::V6(Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 1))));
        assert!(!is_public_ip(IpAddr::V6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1))));

        assert!(is_public_ip(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))));
        assert!(is_public_ip(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))));
        assert!(is_public_ip(IpAddr::V6(Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111))));
    }

    #[test]
    fn same_or_subdomain_matches_exact_and_child_only() {
        assert!(same_or_subdomain("sub.example.com", "example.com"));
        assert!(same_or_subdomain("EXAMPLE.COM", "example.com"));
        assert!(!same_or_subdomain("evil-example.com", "example.com"));
        assert!(!same_or_subdomain("other.net", "example.com"));
    }

    #[test]
    fn parse_chunked_bytes_decodes_valid_and_rejects_oversize() {
        let wire = b"5\r\nhello\r\n6;ext=1\r\n world\r\n0\r\n\r\n";
        assert_eq!(parse_chunked_bytes(wire, 1024).unwrap(), b"hello world");
        assert!(parse_chunked_bytes(wire, 8).is_err());
    }

    #[test]
    fn apply_content_encoding_handles_gzip_and_plaintext() {
        let payload = b"proxies:\n";
        assert_eq!(
            apply_content_encoding(payload.to_vec(), "").unwrap(),
            payload
        );
        // Stored gzip frame of "hello"
        let mut gz = vec![0x1f, 0x8b, 0x08, 0x00, 0, 0, 0, 0, 0, 0, 0x01, 0x05, 0x00, 0xfa, 0xff];
        gz.extend_from_slice(b"hello");
        // Append CRC32(0x3610a686) and ISIZE(5) in LE
        gz.extend_from_slice(&0x3610_a686u32.to_le_bytes());
        gz.extend_from_slice(&5u32.to_le_bytes());
        assert_eq!(apply_content_encoding(gz.clone(), "").unwrap(), b"hello");
        assert_eq!(apply_content_encoding(gz, "gzip").unwrap(), b"hello");
    }
}
