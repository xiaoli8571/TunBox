use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use concord_common::Tasks;
use concord_common::redirect::{RedirectOrigin, is_redirect_status, strip_cross_origin};
use concord_config::mitm::text::canonical_header;
use concord_tls::TrustStore;
use http::header::{ACCEPT_ENCODING, CONTENT_ENCODING, CONTENT_LENGTH, HOST};
use http::{HeaderName, HeaderValue, Method, Request};
use http_body_util::Full;
use hyper::client::conn::http1;
use hyper_util::rt::TokioIo;
use rustls_pki_types::ServerName;
use tokio_rustls::TlsConnector;
use url::Url;

use crate::body::{BodyState, Coding, ResumedBody, collect_body, from_incoming};
use crate::body_pool::{BodyLease, BodyPool};
use crate::script::ScriptDial;

const MAX_REDIRECTS: usize = 20;

pub(crate) struct Fetch {
    pub method: String,
    pub url: String,
    pub headers: Vec<(String, Vec<String>)>,
    pub body: Option<Vec<u8>>,
    pub timeout: Duration,
    pub redirect: bool,
    pub binary: bool,
    pub insecure: bool,
}

pub(crate) struct Fetched {
    pub status: u16,
    pub headers: Vec<(String, Vec<String>)>,
    pub body: Bytes,
    pub lease: BodyLease,
}

pub(crate) struct Client {
    pub dial: Arc<dyn ScriptDial>,
    pub trust: Arc<TrustStore>,
    pub max_body: i64,
    pub pool: Arc<BodyPool>,
    /// Scoped to the script run: its connections end when the run does.
    pub tasks: Tasks,
}

/// Whether `url` is HTTPS, and the host and port to dial for it.
fn endpoint(url: &Url) -> Option<(bool, &str, u16)> {
    let tls = match url.scheme() {
        "http" => false,
        "https" => true,
        _ => return None,
    };
    let host = url.host_str()?;
    let host = host.trim_start_matches('[').trim_end_matches(']');
    Some((tls, host, url.port_or_known_default()?))
}

fn origin(url: &Url) -> Option<RedirectOrigin> {
    let (_, host, port) = endpoint(url)?;
    Some(RedirectOrigin::new(url.scheme(), host, port))
}

fn unfit(url: &Url) -> String {
    format!("{:?} is not an http or https URL", url.as_str())
}

impl Client {
    pub async fn fetch(&self, request: Fetch) -> Result<Fetched, String> {
        let timeout = request.timeout;
        match tokio::time::timeout(timeout, self.follow(request)).await {
            Ok(result) => result,
            Err(_) => Err("the request timed out".to_string()),
        }
    }

    async fn follow(&self, request: Fetch) -> Result<Fetched, String> {
        let mut method =
            Method::from_bytes(request.method.as_bytes()).map_err(|err| err.to_string())?;
        let mut url =
            Url::parse(&request.url).map_err(|err| format!("{:?}: {err}", request.url))?;
        let mut body = request.body.clone();
        let mut from = origin(&url).ok_or_else(|| unfit(&url))?;
        let mut headers = request.headers.clone();
        let mut redirects = 0;
        loop {
            let fetched = self
                .once(&method, &url, &headers, body.as_deref(), request.insecure)
                .await?;
            let moved = is_redirect_status(fetched.status);
            let location = fetched
                .headers
                .iter()
                .find(|(name, _)| name == "Location")
                .and_then(|(_, values)| values.first().cloned());
            let (true, true, Some(location)) = (request.redirect, moved, location) else {
                return Ok(fetched);
            };
            if redirects == MAX_REDIRECTS {
                return Err(format!("stopped after {MAX_REDIRECTS} redirects"));
            }
            redirects += 1;
            let next = url
                .join(&location)
                .map_err(|err| format!("{location:?}: {err}"))?;
            let to_get = match fetched.status {
                301 | 302 => method == Method::POST,
                303 => method != Method::GET && method != Method::HEAD,
                _ => false,
            };
            if to_get {
                method = Method::GET;
                body = None;
                headers.retain(|(name, _)| !name.starts_with("Content-"));
            }
            let to = origin(&next).ok_or_else(|| unfit(&next))?;
            strip_cross_origin(&mut headers, &from, &to);
            (from, url) = (to, next);
        }
    }

    async fn once(
        &self,
        method: &Method,
        url: &Url,
        headers: &[(String, Vec<String>)],
        body: Option<&[u8]>,
        insecure: bool,
    ) -> Result<Fetched, String> {
        let (tls, host, port) = endpoint(url).ok_or_else(|| unfit(url))?;
        let stream = self
            .dial
            .dial(host, port)
            .await
            .map_err(|err| err.to_string())?;
        if !tls {
            return self.talk(stream, method, url, headers, body).await;
        }
        let config = concord_tls::http_client_config(self.trust.clone(), insecure, &["http/1.1"])
            .map_err(|err| err.to_string())?;
        let name = ServerName::try_from(host.to_string()).map_err(|err| err.to_string())?;
        let secured = TlsConnector::from(config)
            .connect(name, stream)
            .await
            .map_err(|err| err.to_string())?;
        self.talk(secured, method, url, headers, body).await
    }

    async fn talk<S>(
        &self,
        io: S,
        method: &Method,
        url: &Url,
        headers: &[(String, Vec<String>)],
        body: Option<&[u8]>,
    ) -> Result<Fetched, String>
    where
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
    {
        let (mut sender, conn) = http1::handshake(TokioIo::new(io))
            .await
            .map_err(|err| err.to_string())?;
        let driver = self.tasks.spawn(async move {
            let _ = conn.await;
        });
        let outcome = self.exchange(&mut sender, method, url, headers, body).await;
        driver.abort();
        outcome
    }

    async fn exchange(
        &self,
        sender: &mut http1::SendRequest<Full<Bytes>>,
        method: &Method,
        url: &Url,
        headers: &[(String, Vec<String>)],
        body: Option<&[u8]>,
    ) -> Result<Fetched, String> {
        let mut path = url.path().to_string();
        if let Some(query) = url.query() {
            path.push('?');
            path.push_str(query);
        }
        let mut request = Request::builder().method(method.clone()).uri(path);
        let mut has_host = false;
        let mut has_encoding = false;
        for (name, values) in headers {
            let Ok(header) = HeaderName::from_bytes(name.as_bytes()) else {
                continue;
            };
            has_host |= header == HOST;
            has_encoding |= header == ACCEPT_ENCODING;
            for value in values {
                if let Ok(value) = HeaderValue::from_str(value) {
                    request = request.header(header.clone(), value);
                }
            }
        }
        if !has_host {
            let authority = match url.port() {
                Some(port) => format!("{}:{port}", url.host_str().unwrap_or_default()),
                None => url.host_str().unwrap_or_default().to_string(),
            };
            request = request.header(HOST, authority);
        }
        if !has_encoding {
            request = request.header(ACCEPT_ENCODING, "gzip");
        }
        let data = Bytes::copy_from_slice(body.unwrap_or_default());
        let request = request
            .body(Full::new(data))
            .map_err(|err| err.to_string())?;
        let response = sender
            .send_request(request)
            .await
            .map_err(|err| err.to_string())?;
        let (parts, incoming) = response.into_parts();
        let mut headers = parts.headers;
        let mut encodings = headers.get_all(CONTENT_ENCODING).iter();
        let coding = match (!has_encoding, encodings.next(), encodings.next()) {
            (true, Some(value), None) if value.as_bytes().eq_ignore_ascii_case(b"gzip") => {
                Coding::Gzip
            }
            _ => Coding::Identity,
        };
        let source = ResumedBody::stream(
            from_incoming(incoming),
            None,
            BodyLease::empty(self.pool.clone()),
        );
        let read = collect_body(source, self.max_body, coding)
            .await
            .map_err(|err| err.to_string())?;
        let BodyState::Whole { content, lease, .. } = read else {
            let limit = self.max_body.max(0);
            return Err(format!(
                "the response exceeds its {limit}-byte limit or the MITM memory budget is full"
            ));
        };
        let body = content.into_plain(&mut headers);
        if coding == Coding::Gzip {
            headers.remove(CONTENT_LENGTH);
        }
        Ok(Fetched {
            status: parts.status.as_u16(),
            headers: group(&headers),
            body,
            lease,
        })
    }
}

fn group(headers: &http::HeaderMap) -> Vec<(String, Vec<String>)> {
    let mut out: Vec<(String, Vec<String>)> = Vec::new();
    for (name, value) in headers {
        let name = canonical_header(name.as_str());
        let value = String::from_utf8_lossy(value.as_bytes()).into_owned();
        match out.iter_mut().find(|(have, _)| *have == name) {
            Some((_, values)) => values.push(value),
            None => out.push((name, vec![value])),
        }
    }
    out
}
