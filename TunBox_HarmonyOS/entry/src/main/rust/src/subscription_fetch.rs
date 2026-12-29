//! Native subscription & provider HTTP/HTTPS downloader (replacing Go `bridge/fetch.go`).
//!
//! Uses Concord HTTP/TLS and
//! HarmonyOS NetConn (`OH_NetConn_GetAddrInfo` / `OH_NetConn_BindSocket`) on direct fetches.

#![allow(unsafe_code, reason = "HarmonyOS native ABI boundary")]
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub const MAX_FETCH_BYTES: usize = crate::core_bridge::MAX_PROFILE_BYTES;
#[cfg(any(test, target_env = "ohos"))]
const MAX_WIRE_BYTES: usize = MAX_FETCH_BYTES + 64 * 1024;
#[cfg(target_env = "ohos")]
const MAX_HEADER_BYTES: usize = 64 * 1024;
#[cfg(target_env = "ohos")]
const MAX_REDIRECTS: usize = 5;
#[cfg(target_env = "ohos")]
const DOWNLOAD_TIMEOUT_SECS: u64 = 20;
#[cfg(target_env = "ohos")]
const CONNECT_TIMEOUT_SECS: u64 = 15;
#[cfg(any(test, target_env = "ohos"))]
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

// Some servers omit Content-Encoding, others send a stale one. Both cases use
// the same magic-byte check, bounded decoder and raw fallback.
pub fn apply_content_encoding(raw: Vec<u8>) -> Result<Vec<u8>, String> {
    let too_large = || format!("response exceeds {MAX_FETCH_BYTES} byte limit");
    if crate::http_body_codec::looks_compressed(&raw) {
        match crate::http_body_codec::decompress_with_limit(&raw, MAX_FETCH_BYTES) {
            Ok(decoded) => return Ok(decoded),
            Err(e) if e.contains("超过限制") => return Err(too_large()),
            Err(_) => {} // Keep the legacy fallback for falsely labelled plaintext.
        }
    }
    if raw.len() > MAX_FETCH_BYTES { return Err(too_large()); }
    Ok(raw)
}

#[cfg(any(test, target_env = "ohos"))]
mod exchange {
    use super::{MAX_WIRE_BYTES, TLS_HANDSHAKE_TIMEOUT_SECS};
    use concord_common::{BoxStream, Tasks, redirect::is_redirect_status};
    use concord_download::http::{Target, TlsSettings, connect};
    use concord_tls::TrustStore;
    use std::{sync::LazyLock, time::Duration};

    static TLS: LazyLock<TlsSettings> = LazyLock::new(|| TlsSettings {
        trust: TrustStore::new(&[], Vec::new()),
        skip_cert_verify: false,
    });

    pub(super) struct Reply {
        pub status: u16,
        pub etag: String,
        pub user_info: String,
        pub disposition: String,
        pub profile_title: String,
        pub content_type: String,
        pub location: String,
        pub body: Vec<u8>,
    }

    pub(super) async fn get(
        stream: BoxStream,
        target: &Target,
        headers: &[(String, String)],
    ) -> Result<Reply, String> {
        let tasks = Tasks::current(Default::default(), Default::default());
        let mut connection = tokio::time::timeout(
            Duration::from_secs(TLS_HANDSHAKE_TIMEOUT_SECS),
            connect(stream, target, &TLS, &tasks),
        )
        .await
        .map_err(|_| "subscription handshake timed out".to_string())?
        .map_err(|err| format!("subscription handshake failed: {err}"))?;
        let mut response = connection
            .open(
                http::Method::GET,
                headers,
                Default::default(),
                MAX_WIRE_BYTES as u64,
            )
            .await
            .map_err(|err| format!("HTTP request failed: {err}"))?;
        let header = |name: &str| {
            response
                .headers
                .get(name)
                .and_then(|v| std::str::from_utf8(v.as_bytes()).ok())
                .unwrap_or_default()
                .trim()
                .to_string()
        };
        let mut reply = Reply {
            status: response.status,
            etag: header("etag"),
            user_info: header("subscription-userinfo"),
            disposition: header("content-disposition"),
            profile_title: header("profile-title"),
            content_type: header("content-type"),
            location: header("location"),
            body: Vec::new(),
        };
        if is_redirect_status(reply.status) {
            return Ok(reply);
        }
        if header("content-length")
            .parse::<u64>()
            .is_ok_and(|len| len > MAX_WIRE_BYTES as u64)
        {
            return Err(format!("response exceeds {MAX_WIRE_BYTES} byte limit"));
        }
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(|err| format!("read response body failed: {err}"))?
        {
            reply.body.extend_from_slice(&chunk);
        }
        Ok(reply)
    }
}

#[cfg(target_env = "ohos")]
mod platform {
    use super::*;
    use concord_common::redirect::{is_redirect_status, strip_cross_origin};
    use concord_download::http::Target;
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
            .unwrap_or_else(|_| {
                "{\"status\":0,\"body\":\"\",\"error\":\"json encode failed\"}".to_string()
            })
        }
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
            return Err(io::Error::other(format!(
                "getaddressesbyname failed: rc={rc}"
            )));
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

    async fn connect_direct_tcp(
        ips: &[IpAddr],
        port: u16,
        net_id: i32,
    ) -> Result<TcpStream, String> {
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
                return Err(format!(
                    "HTTP response headers exceed {MAX_HEADER_BYTES} bytes"
                ));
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
    ) -> Result<TcpStream, String> {
        let scheme = url.scheme();
        if scheme != "http" && scheme != "https" {
            return Err("invalid subscription URL scheme".to_string());
        }
        let host_raw = url
            .host_str()
            .ok_or_else(|| "empty host in url".to_string())?;
        let host_sni = host_raw.trim_start_matches('[').trim_end_matches(']');
        if is_disallowed_hostname(host_sni)
            || host_sni.parse::<IpAddr>().is_ok_and(|ip| !is_public_ip(ip))
        {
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
                return Ok(tcp);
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
            return Ok(reader.into_inner());
        }
        let ips = resolve_target_ips(url, net_id).await?;
        connect_direct_tcp(&ips, port, net_id).await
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

        let mut headers = vec![
            ("User-Agent".to_string(), ua),
            ("Accept".into(), "*/*".into()),
            ("Accept-Encoding".into(), "gzip, deflate".into()),
        ];
        if !auth_header.is_empty() {
            headers.push(("Authorization".into(), auth_header));
        }
        let mut current = initial_url;
        let mut redirects = 0usize;
        loop {
            if !current.username().is_empty() || current.password().is_some() {
                return FetchReply::err(0, "unexpected URL credentials");
            }
            let mut target = match Target::from_url(&current) {
                Ok(t) => t,
                Err(e) => return FetchReply::err(0, e.to_string()),
            };
            if !target.tls && (1..=65535).contains(&proxy_port) {
                current.set_fragment(None);
                target.path = current.to_string();
            }
            let stream = match open_transport_stream(&current, proxy_port, net_id).await {
                Ok(tcp) => tcp,
                Err(e) => return FetchReply::err(0, e),
            };
            let resp = match exchange::get(Box::new(stream), &target, &headers).await {
                Ok(r) => r,
                Err(e) => return FetchReply::err(0, e),
            };
            if is_redirect_status(resp.status) {
                if redirects >= MAX_REDIRECTS {
                    return FetchReply::err(resp.status, "stopped after 5 redirects");
                }
                if resp.location.is_empty() {
                    return FetchReply::err(
                        resp.status,
                        format!("HTTP {} redirect without Location", resp.status),
                    );
                }
                let next = match current.join(&resp.location) {
                    Ok(u) => u,
                    Err(e) => {
                        return FetchReply::err(resp.status, format!("invalid redirect URL: {e}"));
                    }
                };
                if next.scheme() != "http" && next.scheme() != "https" {
                    return FetchReply::err(resp.status, "redirect to disallowed scheme");
                }
                if next.host_str().unwrap_or("").is_empty() {
                    return FetchReply::err(resp.status, "empty host in redirect URL");
                }
                let next_target = match Target::from_url(&next) {
                    Ok(t) => t,
                    Err(e) => return FetchReply::err(resp.status, e.to_string()),
                };
                strip_cross_origin(&mut headers, &target.origin(), &next_target.origin());
                current = next;
                redirects += 1;
                continue;
            }

            let decoded = match apply_content_encoding(resp.body) {
                Ok(b) => b,
                Err(e) => return FetchReply::err(resp.status, e),
            };

            if !(200..=299).contains(&resp.status) {
                return FetchReply::err(resp.status, format!("HTTP {}", resp.status));
            }

            let body_text = String::from_utf8(decoded)
                .unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned());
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
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build();
        let Ok(rt) = rt else {
            return FetchReply::err(0, "runtime build failed");
        };
        match rt.block_on(async move {
            tokio::time::timeout(
                Duration::from_secs(DOWNLOAD_TIMEOUT_SECS),
                fetch_inner(u, ua, auth, proxy_port, physical_net_id),
            )
            .await
        }) {
            Ok(reply) => reply,
            Err(_) => FetchReply::err(
                0,
                format!("request timed out after {DOWNLOAD_TIMEOUT_SECS}s"),
            ),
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
        assert!(!is_public_ip(IpAddr::V6(Ipv6Addr::new(
            0xfc00, 0, 0, 0, 0, 0, 0, 1
        ))));
        assert!(!is_public_ip(IpAddr::V6(Ipv6Addr::new(
            0xfe80, 0, 0, 0, 0, 0, 0, 1
        ))));

        assert!(is_public_ip(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))));
        assert!(is_public_ip(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))));
        assert!(is_public_ip(IpAddr::V6(Ipv6Addr::new(
            0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111
        ))));
    }

    #[tokio::test]
    async fn concord_download_preserves_metadata_and_enforces_limits() {
        use concord_download::http::Target;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        async fn run(reply: &'static [u8]) -> Result<exchange::Reply, String> {
            let (client, mut server) = tokio::io::duplex(4096);
            let task = tokio::spawn(async move {
                let mut buf = [0; 4096];
                let n = server.read(&mut buf).await.unwrap();
                assert!(buf[..n].starts_with(b"GET /profile?version=1 HTTP/1.1\r\n"));
                server.write_all(reply).await.unwrap();
            });
            let target = Target::parse("http://test.invalid/profile?version=1#unused").unwrap();
            let result = exchange::get(Box::new(client), &target, &[]).await;
            task.await.unwrap();
            result
        }
        let r = run(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nProfile-Title: title\r\nETag: v1\r\nSubscription-Userinfo: total=10\r\nContent-Type: text/plain\r\nContent-Disposition: attachment\r\n\r\n5\r\nhello\r\n6;ext=1\r\n world\r\n0\r\n\r\n").await.unwrap();
        assert_eq!(r.body, b"hello world");
        assert_eq!(r.user_info, "total=10");
        assert_eq!(r.etag, "v1");
        assert_eq!(r.profile_title, "title");
        assert_eq!(r.disposition, "attachment");
        assert_eq!(r.content_type, "text/plain");
        let r = run(b"HTTP/1.1 302 Found\r\nLocation: /new\r\nContent-Length: 99999999\r\n\r\n")
            .await
            .unwrap();
        assert_eq!(r.location, "/new");
        assert!(
            run(b"HTTP/1.1 200 OK\r\nContent-Length: 99999999\r\n\r\n")
                .await
                .is_err()
        );
        assert!(
            run(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nabc")
                .await
                .is_err()
        );
    }

    #[test]
    fn apply_content_encoding_handles_gzip_and_plaintext() {
        let payload = b"proxies:\n";
        assert_eq!(
            apply_content_encoding(payload.to_vec()).unwrap(),
            payload
        );
        // Stored gzip frame of "hello"
        let mut gz = vec![
            0x1f, 0x8b, 0x08, 0x00, 0, 0, 0, 0, 0, 0, 0x01, 0x05, 0x00, 0xfa, 0xff,
        ];
        gz.extend_from_slice(b"hello");
        // Append CRC32(0x3610a686) and ISIZE(5) in LE
        gz.extend_from_slice(&0x3610_a686u32.to_le_bytes());
        gz.extend_from_slice(&5u32.to_le_bytes());
        assert!(apply_content_encoding(vec![0; MAX_FETCH_BYTES + 1]).is_err());
        assert_eq!(apply_content_encoding(gz).unwrap(), b"hello");
    }
}
