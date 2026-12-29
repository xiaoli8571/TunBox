//! URL origins and redirect handling.

/// Strict RFC 6454 origin tuple (`scheme`, `host`, effective `port`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RedirectOrigin {
    scheme: String,
    host: String,
    port: u16,
}

impl RedirectOrigin {
    pub fn new(scheme: &str, host: &str, port: u16) -> Self {
        let host = host.trim_start_matches('[').trim_end_matches(']');
        RedirectOrigin {
            scheme: scheme.to_ascii_lowercase(),
            host: host.to_ascii_lowercase(),
            port,
        }
    }
}

/// HTTP redirect statuses followed by downloads, active probes and script fetches.
pub fn is_redirect_status(status: u16) -> bool {
    matches!(status, 301 | 302 | 303 | 307 | 308)
}

/// Go's `net/http` limit (`client.go:845-849`): a chain of this many requests is an error.
pub const MAX_REDIRECTS: usize = 10;

/// Applied at each redirect from `from` to `to`. When the origins differ, only the negotiation
/// headers stay: Go's six sensitive headers, `Host` and every custom header go, and a later hop
/// back to the first origin does not bring them back.
pub fn strip_cross_origin<V>(
    headers: &mut Vec<(String, V)>,
    from: &RedirectOrigin,
    to: &RedirectOrigin,
) {
    if from != to {
        headers.retain(|(name, _)| {
            ["user-agent", "accept", "accept-encoding", "accept-language"]
                .iter()
                .any(|kept| name.eq_ignore_ascii_case(kept))
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn origin_requires_matching_scheme_host_and_port_individually() {
        let base = RedirectOrigin::new("https", "Example.Test", 8443);
        assert_eq!(base, RedirectOrigin::new("HTTPS", "example.test", 8443));
        // Scheme-only change with identical host and explicit port must be cross-origin.
        assert_ne!(base, RedirectOrigin::new("http", "example.test", 8443));
        assert_ne!(base, RedirectOrigin::new("https", "sub.example.test", 8443));
        assert_ne!(base, RedirectOrigin::new("https", "other.test", 8443));
        assert_ne!(base, RedirectOrigin::new("https", "example.test", 443));
    }

    #[test]
    fn crossing_an_origin_keeps_only_the_negotiation_headers() {
        let origin = RedirectOrigin::new("https", "a.test", 8443);
        let scheme_only = RedirectOrigin::new("http", "a.test", 8443);
        let mut headers: Vec<(String, ())> = [
            "User-Agent",
            "Accept",
            "Accept-Encoding",
            "Accept-Language",
            "Authorization",
            "WWW-Authenticate",
            "Cookie",
            "Cookie2",
            "Proxy-Authorization",
            "Proxy-Authenticate",
            "Host",
            "X-API-Key",
        ]
        .map(|name| (name.to_string(), ()))
        .into();

        strip_cross_origin(&mut headers, &origin, &origin);
        assert_eq!(headers.len(), 12);

        strip_cross_origin(&mut headers, &origin, &scheme_only);
        let kept: Vec<&str> = headers.iter().map(|(name, ())| name.as_str()).collect();
        assert_eq!(
            kept,
            ["User-Agent", "Accept", "Accept-Encoding", "Accept-Language"]
        );
    }
}
