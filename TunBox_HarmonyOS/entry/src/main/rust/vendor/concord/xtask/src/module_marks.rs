//! The marks published third-party modules carry and the links that point at one, which `mitm_fixtures`
//! keeps out of the tree and `check-commits` out of commit messages.

pub(crate) const ALLOWED_LINKS: &str = include_str!("../mitm-links.txt");
const MODULE_EXTENSIONS: &[&str] = &[
    ".sgmodule",
    ".plugin",
    ".snippet",
    ".conf",
    ".stoverride",
    ".js",
];
pub(crate) const MARK_RULE: &str = "no tracked file or commit message names a published \
    third-party module's author or channel (.agents/rules.md, Comments And Docs); write a neutral \
    sample or describe the behaviour";
pub(crate) const LINK_RULE: &str = "no tracked file or commit message links a third-party module or \
    script (.agents/rules.md, Comments And Docs); a client's official reference goes in \
    xtask/mitm-links.txt as `<URL prefix> # why`";
const RESERVED_TLDS: &[&str] = &["test", "example", "invalid", "localhost", "local"];
const RESERVED_DOMAINS: &[&str] = &["example.com", "example.net", "example.org"];

/// Authors and channels the headers of published third-party modules carry.
pub(crate) const MARKERS: &[&str] = &[
    "fmz200",
    "chavyleung",
    "zirawell",
    "kokoryh",
    "luestr",
    "app2smile",
    "maasea",
    "keywos",
    "blackmatrix7",
    "ifflagged",
    "ddgksf2013",
    "lodepuly",
    "nanocat-me",
    "wool_scripts",
    "tg-channel",
    "tg-group",
    "可莉",
    "奶思",
];

pub(crate) fn is_reserved(host: &str) -> bool {
    let tld = host.rsplit('.').next().unwrap_or(host);
    RESERVED_TLDS.contains(&tld)
        || RESERVED_DOMAINS
            .iter()
            .any(|domain| host == *domain || host.ends_with(&format!(".{domain}")))
}

/// Each mark of a published third-party module `text` carries, with the line it is first on.
pub(crate) fn marks(text: &str) -> Vec<(usize, &'static str)> {
    let lower = text.to_lowercase();
    MARKERS
        .iter()
        .filter_map(|marker| {
            let at = lower.find(marker)?;
            Some((lower[..at].matches('\n').count() + 1, *marker))
        })
        .collect()
}

/// Each `http` or `https` URL in `line`, one inside another's query included.
fn urls_in(line: &str) -> impl Iterator<Item = &str> {
    line.char_indices().filter_map(|(at, _)| {
        let rest = &line[at..];
        let scheme = |name: &str| {
            rest.get(..name.len())
                .is_some_and(|head| head.eq_ignore_ascii_case(name))
        };
        if !scheme("http://") && !scheme("https://") {
            return None;
        }
        let end = rest
            .find(|c: char| !c.is_ascii_graphic() || "<>\"'`|".contains(c))
            .unwrap_or(rest.len());
        Some(rest[..end].trim_end_matches(['.', ',', ';', ':', '!', '?', '*', ')', ']', '}']))
    })
}

fn is_module_link(url: &str) -> bool {
    let url = url.to_ascii_lowercase();
    let Some((_, rest)) = url.split_once("://") else {
        return false;
    };
    let rest = rest.split(['?', '#']).next().unwrap_or(rest);
    let ipv6 = rest
        .strip_prefix('[')
        .and_then(|inner| inner.find(']'))
        .map_or(0, |at| at + 2);
    let end = rest[ipv6..]
        .find(['/', ',', '&', ';', ')', ']'])
        .map_or(rest.len(), |at| ipv6 + at);
    let (authority, tail) = rest.split_at(end);
    let path = tail.strip_prefix('/').unwrap_or("");
    let host = authority.rsplit('@').next().unwrap_or(authority);
    let host = match host.strip_prefix('[') {
        Some(v6) => v6.split(']').next().unwrap_or(v6),
        None => host.split(':').next().unwrap_or(host),
    };
    // Test data writes a URL as a pattern, `a\.test`.
    let host = host.replace('\\', "");
    let host = host.trim_end_matches('.');
    if host == "raw.githubusercontent.com"
        || (matches!(host, "github.com" | "www.github.com")
            && path.split('/').nth(2) == Some("raw"))
    {
        return true;
    }
    let local = is_reserved(host)
        || host
            .parse::<std::net::IpAddr>()
            .is_ok_and(|address| address.is_loopback());
    // A script line, an install link or an escaped string goes on after the file name.
    !local
        && path
            .split([',', '&', ';', ']', ')', '\\'])
            .any(|part| MODULE_EXTENSIONS.iter().any(|ext| part.ends_with(ext)))
}

fn allowed_link_prefixes() -> impl Iterator<Item = &'static str> {
    ALLOWED_LINKS
        .lines()
        .filter(|line| !line.starts_with('#'))
        .filter_map(|line| line.split_whitespace().next())
}

/// Each module link in `text` that `xtask/mitm-links.txt` does not list, with its line.
pub(crate) fn module_links(text: &str) -> Vec<(usize, &str)> {
    let mut links = Vec::new();
    for (index, line) in text.lines().enumerate() {
        for url in urls_in(line) {
            if is_module_link(url) && !allowed_link_prefixes().any(|p| url.starts_with(p)) {
                links.push((index + 1, url));
            }
        }
    }
    links
}

pub(crate) fn message_problems(message: &str) -> Vec<String> {
    let marks = marks(message)
        .into_iter()
        .map(|(_, marker)| format!("`{marker}` marks a published third-party module; {MARK_RULE}"));
    let links = module_links(message)
        .into_iter()
        .map(|(_, url)| format!("`{url}` links a module or script; {LINK_RULE}"));
    marks.chain(links).collect()
}

#[cfg(test)]
pub(crate) mod tests {
    pub(crate) const MODULE_LINK: &str = "https://real.io/x.sgmodule";
}
