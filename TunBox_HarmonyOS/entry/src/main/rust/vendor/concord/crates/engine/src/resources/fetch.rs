use std::io::{self, Read, Write as _};
use std::path::Path;
use std::sync::Arc;

use arc_swap::ArcSwap;
use async_trait::async_trait;
use bytes::{Buf as _, Bytes};
use concord_common::budget::{BudgetExceeded, read_chunks_bounded};
use concord_common::redirect::{MAX_REDIRECTS, is_redirect_status, strip_cross_origin};
use concord_common::stream_buffer::COPY_BUFFER_SIZE;
use concord_common::{CoreError, CoreOptions};
use concord_download::http::{HttpError, Streaming, Target, TlsSettings, connect};
use concord_download::{
    FetchError, FetchErrorKind, FetchHead, FetchRequest, Fetcher, Spilled, download_spilled,
};
use concord_platform::HomeDir;
use concord_tls::TrustStore;
use concord_tunnel::Tunnel;
use flate2::write::MultiGzDecoder;
use sha2::{Digest as _, Sha256};
use tokio::io::{AsyncWrite, AsyncWriteExt};
use tokio::time::Instant;

use crate::error::ResourceError;

/// Everything the core downloads goes through the tunnel as an inner flow, so a
/// provider can name the proxy it is fetched through.
pub(crate) struct TunnelFetcher {
    pub tunnel: Tunnel,
    pub options: Arc<ArcSwap<CoreOptions>>,
    /// The config in force's.
    pub identity: ArcSwap<Identity>,
}

/// What a download presents: a config's `global-ua` and the trust its custom certificates make.
pub(crate) struct Identity {
    pub user_agent: String,
    pub trust: Arc<TrustStore>,
}

/// Downloads as one identity rather than the config in force's: those a config makes while it
/// builds, before it is in force.
pub(crate) struct FetchAs<'a> {
    fetcher: &'a TunnelFetcher,
    identity: &'a Identity,
    skip_cert_verify: bool,
}

fn dial_error(err: io::Error) -> FetchError {
    let kind = match (CoreError::of(&err), err.kind()) {
        (Some(CoreError::IpNotFound(_)), _) => FetchErrorKind::Dns,
        (_, io::ErrorKind::TimedOut) => FetchErrorKind::Timeout,
        _ => FetchErrorKind::Connection,
    };
    FetchError::with_source(kind, err)
}

fn http_error(err: HttpError) -> FetchError {
    match err {
        HttpError::Budget(exceeded) => FetchError::with_source(FetchErrorKind::Other, exceeded),
        HttpError::Tls(msg) => FetchError::new(FetchErrorKind::Tls, msg),
        HttpError::Protocol(msg) => FetchError::new(FetchErrorKind::Connection, msg),
        HttpError::Url(msg) => FetchError::new(FetchErrorKind::Other, msg),
    }
}

impl TunnelFetcher {
    pub(crate) fn fetch_as_with_skip<'a>(
        &'a self,
        identity: &'a Identity,
        skip_cert_verify: bool,
    ) -> FetchAs<'a> {
        FetchAs {
            fetcher: self,
            identity,
            skip_cert_verify,
        }
    }
}

struct FetchHop {
    url: url::Url,
    target: Target,
}

impl FetchHop {
    fn from_url(url: url::Url) -> Result<Self, FetchError> {
        let target = Target::from_url(&url).map_err(http_error)?;
        Ok(FetchHop { url, target })
    }

    fn parse(raw: &str) -> Result<Self, FetchError> {
        let url = url::Url::parse(raw)
            .map_err(|err| FetchError::with_source(FetchErrorKind::Other, err))?;
        Self::from_url(url)
    }

    fn follow(&self, location: &str) -> Result<Self, FetchError> {
        let url = self
            .url
            .join(location)
            .map_err(|err| FetchError::with_source(FetchErrorKind::Other, err))?;
        Self::from_url(url)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ResponseEncoding {
    AutoGunzip,
    Passthrough,
}

/// The request's own headers, with what Go's `Transport` and curl send when it names none:
/// the config's User-Agent, `Accept: */*`, and `Accept-Encoding: gzip`, which also says whether
/// the body is the fetch's to decompress. As in Go, a request that asks for an encoding itself
/// reads the body as sent.
fn request_headers(
    own: &[(String, String)],
    user_agent: &str,
) -> (Vec<(String, String)>, ResponseEncoding) {
    let named = |name: &str| own.iter().any(|(key, _)| key.eq_ignore_ascii_case(name));
    let mut headers = own.to_vec();
    if !named("user-agent") {
        headers.push(("User-Agent".to_string(), user_agent.to_string()));
    }
    if !named("accept") {
        headers.push(("Accept".to_string(), "*/*".to_string()));
    }
    let encoding = if !named("accept-encoding") && !named("range") {
        headers.push(("Accept-Encoding".to_string(), "gzip".to_string()));
        ResponseEncoding::AutoGunzip
    } else {
        ResponseEncoding::Passthrough
    };
    (headers, encoding)
}

/// Streams the body into `sink`. Each decoder write inflates at most the 32 KiB flate2 buffers,
/// so a compressed frame is never held inflated.
async fn pump(
    source: &mut Streaming,
    gunzip: bool,
    sink: &mut (dyn AsyncWrite + Send + Unpin),
) -> Result<(), FetchError> {
    let mut decoder = gunzip.then(|| MultiGzDecoder::new(Vec::new()));
    while let Some(mut piece) = source.chunk().await.map_err(http_error)? {
        let Some(decoder) = &mut decoder else {
            sink.write_all(&piece).await.map_err(FetchError::from_io)?;
            continue;
        };
        while !piece.is_empty() {
            let used = decoder.write(&piece).map_err(FetchError::from_io)?;
            piece.advance(used);
            sink.write_all(decoder.get_ref())
                .await
                .map_err(FetchError::from_io)?;
            decoder.get_mut().clear();
        }
    }
    if let Some(decoder) = decoder {
        let rest = decoder.finish().map_err(FetchError::from_io)?;
        sink.write_all(&rest).await.map_err(FetchError::from_io)?;
    }
    sink.flush().await.map_err(FetchError::from_io)
}

#[async_trait]
impl Fetcher for TunnelFetcher {
    async fn get_into(
        &self,
        request: FetchRequest,
        sink: &mut (dyn AsyncWrite + Send + Unpin),
    ) -> Result<FetchHead, FetchError> {
        let identity = self.identity.load_full();
        let skip_cert_verify = self.options.load().skip_cert_verify;
        self.fetch_as_with_skip(&identity, skip_cert_verify)
            .get_into(request, sink)
            .await
    }
}

#[async_trait]
impl Fetcher for FetchAs<'_> {
    /// Follows redirects to the response that is not one, under the request's deadline,
    /// stripping sensitive and non-allowlisted custom headers once a hop crosses origin.
    async fn get_into(
        &self,
        request: FetchRequest,
        sink: &mut (dyn AsyncWrite + Send + Unpin),
    ) -> Result<FetchHead, FetchError> {
        let deadline = Instant::now() + request.timeout;
        let mut hop = FetchHop::parse(&request.url)?;
        let (mut headers, encoding) = request_headers(&request.headers, &self.identity.user_agent);
        let tls = TlsSettings {
            trust: self.identity.trust.clone(),
            skip_cert_verify: self.skip_cert_verify,
        };
        let mut hops = Vec::new();
        let exchange = async {
            for _ in 0..MAX_REDIRECTS {
                let stream = self
                    .fetcher
                    .tunnel
                    .dial_inner(&hop.target.address(), request.via_proxy.as_deref())
                    .await
                    .map_err(dial_error)?;
                let mut connection =
                    connect(stream, &hop.target, &tls, self.fetcher.tunnel.tasks())
                        .await
                        .map_err(http_error)?;
                let mut response = connection
                    .open(http::Method::GET, &headers, Bytes::new(), request.limit)
                    .await
                    .map_err(http_error)?;
                hops.push(format!("{} {}", response.status, hop.target.host));
                if is_redirect_status(response.status)
                    && let Some(location) = response
                        .headers
                        .get(http::header::LOCATION)
                        .and_then(|value| value.to_str().ok())
                {
                    let next = hop.follow(location)?;
                    strip_cross_origin(&mut headers, &hop.target.origin(), &next.target.origin());
                    hop = next;
                    continue;
                }
                let gunzip = encoding == ResponseEncoding::AutoGunzip
                    && response
                        .headers
                        .get(http::header::CONTENT_ENCODING)
                        .is_some_and(|value| value.as_bytes().eq_ignore_ascii_case(b"gzip"));
                let head = FetchHead {
                    status: response.status,
                    headers: response
                        .headers
                        .iter()
                        .filter(|(name, _)| {
                            !gunzip
                                || (*name != http::header::CONTENT_ENCODING
                                    && *name != http::header::CONTENT_LENGTH)
                        })
                        .filter_map(|(name, value)| {
                            Some((name.to_string(), value.to_str().ok()?.to_string()))
                        })
                        .collect(),
                };
                // RFC 9110 §15.4.5: a 304 has no content, whatever encoding its headers name.
                if head.status != http::StatusCode::NOT_MODIFIED.as_u16() {
                    pump(&mut response, gunzip, sink).await?;
                    if !head.is_success() {
                        tracing::warn!("fetch answered {}", hops.join(" -> "));
                    }
                }
                drop(connection);
                return Ok(head);
            }
            tracing::warn!("fetch redirected {}", hops.join(" -> "));
            Err(FetchError::new(
                FetchErrorKind::Other,
                format!("stopped after {MAX_REDIRECTS} redirects"),
            ))
        };
        tokio::time::timeout_at(deadline, exchange)
            .await
            .map_err(|_| FetchError::new(FetchErrorKind::Timeout, "context deadline exceeded"))?
    }
}

/// The SHA-256 of the file at `path` read up to `limit` bytes; `Ok(None)` when absent, `Err`
/// when unreadable or larger than `limit`.
pub(crate) fn file_digest(home: &HomeDir, path: &Path, limit: u64) -> io::Result<Option<[u8; 32]>> {
    let file = match home.open_caller(path) {
        Ok(file) => file,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(err),
    };
    let meta = file.metadata()?;
    if meta.is_file() && meta.len() > limit {
        return Err(BudgetExceeded {
            limit,
            attempted: meta.len(),
        }
        .into_io());
    }
    digest_open_stream(file, limit).map(Some)
}

pub(crate) fn digest_open_stream(reader: impl Read, limit: u64) -> io::Result<[u8; 32]> {
    let mut hasher = Sha256::new();
    read_chunks_bounded(reader, limit, COPY_BUFFER_SIZE, |chunk| {
        hasher.update(chunk);
    })?;
    Ok(hasher.finalize().into())
}

/// Streams a remote resource into an unnamed temporary file under `dir` and treats any status
/// outside 2xx as [`ResourceError::Status`].
pub(crate) async fn download_spilled_ok(
    fetcher: &dyn Fetcher,
    request: FetchRequest,
    home: &HomeDir,
    dir: &Path,
) -> Result<Spilled, ResourceError> {
    let (head, spilled) = download_spilled(fetcher, request, home, dir)
        .await
        .map_err(ResourceError::Fetch)?;
    if !head.is_success() {
        return Err(ResourceError::Status(head.status));
    }
    Ok(spilled)
}
