#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Authority {
    pub(crate) host: String,
    /// Raw port text validated as `u16`, preserved verbatim on the wire (e.g. `:080`).
    pub(crate) port: Option<String>,
}

impl Authority {
    /// Strips literal `:80` regardless of scheme (`removeExtraHTTPHostPort`,
    /// `listener/http/utils.go:45-62`) without altering non-literal spellings like `:080`.
    pub(crate) fn strip_extra_80(&mut self) {
        if self.port.as_deref() == Some("80") {
            self.port = None;
        }
    }

    pub(crate) fn dial_port(&self, tls: bool) -> u16 {
        self.port
            .as_deref()
            .and_then(|raw| raw.parse().ok())
            .unwrap_or(if tls { 443 } else { 80 })
    }

    pub(crate) fn host_header(&self) -> String {
        let bracketed = if self.host.contains(':') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        match &self.port {
            Some(raw) => format!("{bracketed}:{raw}"),
            None => bracketed,
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Target {
    pub(crate) scheme: String,
    pub(crate) authority: Authority,
    pub(crate) path: String,
    /// `user:password` from the URL, percent-decoded as `url.User` holds it.
    pub(crate) userinfo: Option<Vec<u8>>,
}

impl Target {
    pub(crate) fn is_tls(&self) -> bool {
        matches!(self.scheme.as_str(), "https" | "wss")
    }
}

pub(crate) fn parse_authority(authority: &str) -> Option<Authority> {
    let authority = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
    let (host, raw_port) = if let Some(rest) = authority.strip_prefix('[') {
        let (host, tail) = rest.split_once(']')?;
        let raw = if tail.is_empty() {
            None
        } else {
            Some(tail.strip_prefix(':')?)
        };
        (host, raw)
    } else if let Some((host, port)) = authority.rsplit_once(':') {
        (host, (!port.is_empty()).then_some(port))
    } else {
        (authority, None)
    };
    if host.is_empty() || (!authority.starts_with('[') && host.contains(':')) {
        return None;
    }
    let port = match raw_port {
        Some(raw) => {
            let _: u16 = raw.parse().ok()?;
            Some(raw.to_owned())
        }
        None => None,
    };
    Some(Authority {
        host: host.to_owned(),
        port,
    })
}

pub(crate) fn parse_absolute(target: &str) -> Option<Target> {
    let (scheme, rest) = target.split_once("://")?;
    if scheme.is_empty()
        || !scheme
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'-' | b'.'))
    {
        return None;
    }
    let rest = rest.split('#').next().unwrap_or_default();
    let end = rest.find(['/', '?']).unwrap_or(rest.len());
    let (raw_authority, tail) = rest.split_at_checked(end)?;
    let authority = parse_authority(raw_authority)?;
    let userinfo = raw_authority.rsplit_once('@').map(|(info, _)| {
        let (user, password) = info.split_once(':').unwrap_or((info, ""));
        let mut out = unescape(user);
        out.push(b':');
        out.extend(unescape(password));
        out
    });
    let path = if tail.starts_with('/') {
        tail.to_owned()
    } else {
        format!("/{tail}")
    };
    Some(Target {
        scheme: scheme.to_ascii_lowercase(),
        authority,
        path,
        userinfo,
    })
}

fn unescape(text: &str) -> Vec<u8> {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while let Some(&byte) = bytes.get(i) {
        let hex = bytes
            .get(i + 1..i + 3)
            .and_then(|pair| std::str::from_utf8(pair).ok())
            .and_then(|pair| u8::from_str_radix(pair, 16).ok());
        match (byte, hex) {
            (b'%', Some(decoded)) => {
                out.push(decoded);
                i += 3;
            }
            _ => {
                out.push(byte);
                i += 1;
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn absolute_targets_split_into_host_port_and_path() {
        let target = parse_absolute("http://example.com:8080/a/b?x=1#frag").unwrap();
        assert_eq!(target.scheme, "http");
        assert_eq!(target.authority.host, "example.com");
        assert_eq!(target.authority.port.as_deref(), Some("8080"));
        assert_eq!(target.path, "/a/b?x=1");
        assert_eq!(target.authority.host_header(), "example.com:8080");
    }

    #[test]
    fn an_empty_path_becomes_a_slash_and_keeps_the_query() {
        assert_eq!(parse_absolute("http://a.test").unwrap().path, "/");
        assert_eq!(parse_absolute("http://a.test?x=1").unwrap().path, "/?x=1");
    }

    #[test]
    fn literal_port_80_is_stripped_while_non_literal_080_preserves_raw_port_text() {
        let mut http80 = parse_absolute("http://a.test:80/").unwrap();
        http80.authority.strip_extra_80();
        assert_eq!(http80.authority.port, None);
        assert_eq!(http80.authority.host_header(), "a.test");
        assert_eq!(http80.authority.dial_port(http80.is_tls()), 80);

        let mut https80 = parse_absolute("https://a.test:80/").unwrap();
        https80.authority.strip_extra_80();
        assert_eq!(https80.authority.port, None);
        assert_eq!(https80.authority.host_header(), "a.test");
        assert_eq!(https80.authority.dial_port(https80.is_tls()), 443);

        let mut https080 = parse_absolute("https://a.test:080/").unwrap();
        https080.authority.strip_extra_80();
        assert_eq!(https080.authority.port.as_deref(), Some("080"));
        assert_eq!(https080.authority.host_header(), "a.test:080");
        assert_eq!(https080.authority.dial_port(https080.is_tls()), 80);

        let mut http81 = parse_absolute("http://a.test:81/").unwrap();
        http81.authority.strip_extra_80();
        assert_eq!(http81.authority.host_header(), "a.test:81");
    }

    #[test]
    fn ipv6_literals_keep_their_brackets_in_the_header_only() {
        let target = parse_absolute("http://[::1]:8080/").unwrap();
        assert_eq!(target.authority.host, "::1");
        assert_eq!(target.authority.host_header(), "[::1]:8080");
        assert_eq!(
            parse_absolute("http://[::1]/")
                .unwrap()
                .authority
                .host_header(),
            "[::1]"
        );
        let mut v6_80 = parse_absolute("https://[::1]:80/").unwrap();
        v6_80.authority.strip_extra_80();
        assert_eq!(v6_80.authority.port, None);
        assert_eq!(v6_80.authority.host_header(), "[::1]");
    }

    #[test]
    fn userinfo_is_not_part_of_the_host() {
        let target = parse_absolute("http://user:p%40w@a.test/x").unwrap();
        assert_eq!(target.authority.host, "a.test");
        assert_eq!(target.userinfo.as_deref(), Some(&b"user:p@w"[..]));
        let bare = parse_absolute("http://user@a.test/").unwrap();
        assert_eq!(bare.userinfo.as_deref(), Some(&b"user:"[..]));
        assert_eq!(parse_absolute("http://a.test/").unwrap().userinfo, None);
    }

    #[test]
    fn targets_without_a_scheme_or_host_are_not_absolute() {
        assert!(parse_absolute("/path").is_none());
        assert!(parse_absolute("example.com:443").is_none());
        assert!(parse_absolute("*").is_none());
        assert!(parse_absolute("http:///path").is_none());
        assert!(parse_absolute("http://a.test:port/").is_none());
    }

    #[test]
    fn authorities_for_connect() {
        assert_eq!(
            parse_authority("example.com:443"),
            Some(Authority {
                host: "example.com".into(),
                port: Some("443".into()),
            })
        );
        assert_eq!(
            parse_authority("example.com:80"),
            Some(Authority {
                host: "example.com".into(),
                port: Some("80".into()),
            })
        );
        assert_eq!(
            parse_authority("example.com"),
            Some(Authority {
                host: "example.com".into(),
                port: None,
            })
        );
        assert_eq!(
            parse_authority("[2001:db8::1]:443"),
            Some(Authority {
                host: "2001:db8::1".into(),
                port: Some("443".into()),
            })
        );
        assert_eq!(parse_authority("::1:443"), None);
        assert_eq!(parse_authority(":443"), None);
    }
}
