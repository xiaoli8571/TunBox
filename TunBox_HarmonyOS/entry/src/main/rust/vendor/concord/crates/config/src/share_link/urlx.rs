use base64::Engine as _;
use base64::alphabet;
use base64::engine::DecodePaddingMode;
use base64::engine::general_purpose::{GeneralPurpose, GeneralPurposeConfig};
use percent_encoding::percent_decode_str;

const LENIENT: GeneralPurposeConfig = GeneralPurposeConfig::new()
    .with_decode_padding_mode(DecodePaddingMode::Indifferent)
    .with_decode_allow_trailing_bits(true);

pub const STD: GeneralPurpose = GeneralPurpose::new(&alphabet::STANDARD, LENIENT);
pub const URL_SAFE: GeneralPurpose = GeneralPurpose::new(&alphabet::URL_SAFE, LENIENT);

pub fn decode_base64_std(text: &str) -> Option<Vec<u8>> {
    let cleaned: String = text.chars().filter(|c| *c != '\r' && *c != '\n').collect();
    STD.decode(cleaned.as_bytes()).ok()
}

pub fn decode_base64_url(text: &str) -> Option<Vec<u8>> {
    let cleaned: String = text.chars().filter(|c| *c != '\r' && *c != '\n').collect();
    URL_SAFE.decode(cleaned.as_bytes()).ok()
}

pub fn try_decode_base64(text: &str) -> Option<Vec<u8>> {
    STD.decode(text.as_bytes())
        .ok()
        .or_else(|| URL_SAFE.decode(text.as_bytes()).ok())
}

pub fn unescape(text: &str) -> String {
    percent_decode_str(text).decode_utf8_lossy().into_owned()
}

/// Whether every `%` starts an escape, as Go's `url.PathUnescape` and `QueryUnescape` require.
fn escapes_valid(text: &str) -> bool {
    let bytes = text.as_bytes();
    bytes.iter().enumerate().all(|(i, b)| {
        *b != b'%'
            || bytes
                .get(i + 1..i + 3)
                .is_some_and(|h| h.iter().all(u8::is_ascii_hexdigit))
    })
}

fn unescape_checked(text: &str) -> Option<String> {
    escapes_valid(text).then(|| unescape(text))
}

pub fn user_text(user: &str, password: Option<&str>) -> String {
    let user = escape(user, EscapeMode::UserPassword);
    match password {
        Some(password) => format!("{user}:{}", escape(password, EscapeMode::UserPassword)),
        None => user,
    }
}

/// The non-empty pairs of `query` as Go's `parseQuery` reads each: `None` where it holds a `;` or
/// a bad escape. `URL.Query` skips those; a caller that checks `ParseQuery`'s error refuses all.
pub fn query_pairs(query: &str) -> impl Iterator<Item = Option<(String, String)>> + '_ {
    query
        .split('&')
        .filter(|pair| !pair.is_empty())
        .map(|pair| {
            if pair.contains(';') {
                return None;
            }
            let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
            let unescape = |s: &str| unescape_checked(&s.replace('+', " "));
            Some((unescape(key)?, unescape(value)?))
        })
}

/// A path-only URL reference split the way Go's `url.Parse` splits it and written back the way
/// `URL.String` writes it: query pairs with a bad escape or `;` are skipped, keys sorted.
pub struct PathRef<'a> {
    path: &'a str,
    pub query: Vec<(String, String)>,
    fragment: &'a str,
}

impl<'a> PathRef<'a> {
    pub fn parse(text: &'a str) -> Option<Self> {
        if text.bytes().any(|b| b < 0x20 || b == 0x7f) {
            return None;
        }
        let (rest, fragment) = text.split_once('#').unwrap_or((text, ""));
        let (path, query) = rest.split_once('?').unwrap_or((rest, ""));
        if !escapes_valid(path) || !escapes_valid(fragment) {
            return None;
        }
        Some(PathRef {
            path,
            query: query_pairs(query).flatten().collect(),
            fragment,
        })
    }

    pub fn first(&self, key: &str) -> Option<&str> {
        self.query
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.as_str())
    }
}

impl std::fmt::Display for PathRef<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let as_written = |raw: &str, mode| {
            let valid = raw
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-_.~!$&'()*+,;=:@[]%/?".contains(&b));
            if valid {
                raw.to_string()
            } else {
                escape(&unescape(raw), mode)
            }
        };
        f.write_str(&as_written(self.path, EscapeMode::Path))?;
        let mut pairs: Vec<_> = self.query.iter().map(|(k, v)| (k, v)).collect();
        pairs.sort_by_key(|(k, _)| *k);
        if !pairs.is_empty() {
            write!(f, "?{}", write_pairs(pairs))?;
        }
        if !self.fragment.is_empty() {
            write!(f, "#{}", as_written(self.fragment, EscapeMode::Fragment))?;
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Default)]
pub struct Link {
    pub user: Option<String>,
    pub password: Option<String>,
    pub host: String,
    pub port: String,
    pub path: String,
    pub query: Vec<(String, String)>,
    pub fragment: String,
}

impl Link {
    pub fn parse(text: &str) -> Option<Link> {
        if text.chars().any(char::is_control) {
            return None;
        }
        let (scheme, rest) = text.split_once("://")?;
        if scheme.is_empty()
            || !scheme
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || "+-.".contains(c))
        {
            return None;
        }
        let (rest, fragment) = match rest.split_once('#') {
            Some((rest, fragment)) => (rest, unescape_checked(fragment)?),
            None => (rest, String::new()),
        };
        let (rest, query_text) = match rest.split_once('?') {
            Some((rest, query)) => (rest, Some(query)),
            None => (rest, None),
        };
        // Some Trojan links leave slashes in the password unescaped.
        let start = if scheme.eq_ignore_ascii_case("trojan") {
            rest.find('@').map_or(0, |at| at + 1)
        } else {
            0
        };
        let authority_end = rest
            .get(start..)?
            .find('/')
            .map_or(rest.len(), |i| start + i);
        let authority = rest.get(..authority_end)?;
        let path = rest.get(authority_end..)?.to_string();
        let (userinfo, hostport) = match authority.rsplit_once('@') {
            Some((user, host)) => (Some(user), host),
            None => (None, authority),
        };
        let (user, password) = match userinfo {
            Some(info) => match info.split_once(':') {
                Some((user, pass)) => {
                    (Some(unescape_checked(user)?), Some(unescape_checked(pass)?))
                }
                None => (Some(unescape_checked(info)?), None),
            },
            None => (None, None),
        };
        let (host, port) = split_host_port(hostport)?;
        if hostport.chars().any(|c| c.is_control() || c == ' ') {
            return None;
        }
        let query = match query_text {
            Some(query) => query_pairs(query).flatten().collect(),
            None => Vec::new(),
        };
        Some(Link {
            user,
            password,
            host,
            port,
            path,
            query,
            fragment,
        })
    }

    pub fn get(&self, key: &str) -> &str {
        self.query
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.as_str())
            .unwrap_or_default()
    }

    pub fn all(&self, key: &str) -> Vec<&str> {
        self.query
            .iter()
            .filter(|(k, _)| k == key)
            .map(|(_, v)| v.as_str())
            .collect()
    }

    pub fn username(&self) -> &str {
        self.user.as_deref().unwrap_or_default()
    }
}

fn split_host_port(hostport: &str) -> Option<(String, String)> {
    if let Some(rest) = hostport.strip_prefix('[') {
        let (host, after) = rest.split_once(']')?;
        return match after.strip_prefix(':') {
            Some(port) if port.bytes().all(|b| b.is_ascii_digit()) => {
                Some((host.to_string(), port.to_string()))
            }
            None if after.is_empty() => Some((host.to_string(), String::new())),
            _ => None,
        };
    }
    match hostport.rsplit_once(':') {
        Some((host, port)) if port.bytes().all(|b| b.is_ascii_digit()) => {
            if host.contains(':') {
                return Some((hostport.to_string(), String::new()));
            }
            Some((host.to_string(), port.to_string()))
        }
        Some(_) => None,
        None => Some((hostport.to_string(), String::new())),
    }
}

pub fn unique_name(names: &mut std::collections::HashMap<String, u32>, name: &str) -> String {
    match names.get_mut(name) {
        Some(index) => {
            *index += 1;
            format!("{name}-{:02}", *index)
        }
        None => {
            names.insert(name.to_string(), 0);
            name.to_string()
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum EscapeMode {
    Path,
    UserPassword,
    Fragment,
    Query,
}

pub fn escape(text: &str, mode: EscapeMode) -> String {
    let mut out = String::with_capacity(text.len());
    for byte in text.bytes() {
        let keep = match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => true,
            b'$' | b'&' | b'+' | b',' | b'/' | b':' | b';' | b'=' | b'?' | b'@' => match mode {
                EscapeMode::Path => byte != b'?',
                EscapeMode::UserPassword => !matches!(byte, b'@' | b'/' | b'?' | b':'),
                EscapeMode::Fragment => true,
                EscapeMode::Query => false,
            },
            b'!' | b'(' | b')' | b'*' => mode == EscapeMode::Fragment,
            _ => false,
        };
        if keep {
            out.push(char::from(byte));
        } else if byte == b' ' && mode == EscapeMode::Query {
            out.push('+');
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

pub(super) fn bracketed(host: &str) -> String {
    if host.contains(':') {
        format!("[{host}]")
    } else {
        host.to_string()
    }
}

pub(super) fn write_pairs<'p>(pairs: impl IntoIterator<Item = (&'p String, &'p String)>) -> String {
    pairs
        .into_iter()
        .map(|(k, v)| {
            format!(
                "{}={}",
                escape(k, EscapeMode::Query),
                escape(v, EscapeMode::Query)
            )
        })
        .collect::<Vec<_>>()
        .join("&")
}
