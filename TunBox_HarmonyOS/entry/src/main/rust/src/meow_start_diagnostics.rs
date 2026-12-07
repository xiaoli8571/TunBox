//! Safe excerpts from upstream errors for app-owned diagnostic logs.
//! Meow errors can contain arbitrary YAML, credential values, or provider responses.
//! Export only known error phrases and numeric source coordinates, never interpolated input.

pub(crate) const LOAD_CONFIG: &str = "Meow could not read or parse this configuration";
pub(crate) const BUILD_CONFIG: &str =
    "Meow rejected this configuration; check protocols, DNS and rule resources";

// Ordered: retain the specific failure before a broader symptom. These are
// native error fragments, not verdicts inferred from the subscription itself.
const REASONS: &[(&str, &str)] = &[
    ("invalid sni fragment", "encrypted DNS nameserver has an invalid SNI fragment"),
    ("dns.respect-rules is on but 'proxy-server-nameserver' is empty", "dns.respect-rules requires proxy-server-nameserver"),
    ("dns.respect-rules is on and", "dns.respect-rules requires IP-literal default-nameserver"),
    ("which collides with the reserved dns.respect-rules", "proxy name collides with reserved dns.respect-rules sentinel"),
    ("proxy tag", "DNS nameserver uses a reserved proxy tag"),
    ("which is not defined", "DNS nameserver references an unknown proxy"),
    ("unknown nameserver parameter", "DNS nameserver has an unsupported parameter"),
    ("parameter section must be the last", "DNS nameserver has malformed query parameters"),
    ("parameters are only valid on tls://", "plain DNS nameserver cannot carry query parameters"),
    ("requires a build with the 'dns-quic' feature", "DNS over HTTP/3 requires dns-quic support"),
    ("requires the 'quic-dns' cargo feature", "DNS over QUIC requires quic-dns support"),
    ("a quic upstream (quic:// or ?h3=) dialed through a proxy needs an ip-literal", "proxied QUIC DNS upstream requires an IP literal"),
    ("dns.proxy-server-nameserver-policy: rule-set", "dns.proxy-server-nameserver-policy rule-set requires file or inline provider"),
    ("dns.proxy-server-nameserver-policy: unknown proxy", "dns.proxy-server-nameserver-policy references unknown proxy"),
    ("needs independent bootstrap", "dns.proxy-server-nameserver-policy proxy requires an unchained IP-literal node"),
    ("has no valid nameservers after skipping", "nameserver-policy entry has no usable nameservers"),
    ("requires a loaded geosite db", "nameserver-policy geosite matcher requires a GeoSite database"),
    ("'geosite:' key has an empty category", "nameserver-policy has an empty geosite category"),
    ("'rule-set:' key has an empty provider", "nameserver-policy has an empty rule-set name"),
    ("unsupported prefixed key", "nameserver-policy has an unsupported key prefix"),
    ("no dns servers are available for the selected physical network", "no system DNS servers available on physical network"),
    ("must use an ip literal", "default-nameserver must use an IP literal"),
    ("cannot resolve", "bootstrap DNS could not resolve upstream hostname"),
    ("nameserver string is empty", "DNS nameserver entry is empty"),
    ("nameserver uses unsupported scheme", "DNS nameserver uses an unsupported scheme"),
    ("unsupported rcode nameserver", "DNS nameserver uses an unsupported rcode"),
    ("invalid nameserver parameters", "DNS nameserver has invalid query or fragment parameters"),
    ("invalid host in nameserver", "DNS nameserver has an invalid host"),
    ("invalid port in nameserver", "DNS nameserver has an invalid port"),
    ("dns.enhanced-mode: unknown value", "unknown dns.enhanced-mode"),
    ("is not a valid ipv6 cidr", "invalid dns.fake-ip-range6 CIDR"),
    ("is not a valid cidr", "invalid dns.fake-ip-range CIDR"),
    ("cannot build fakeip pool", "failed to initialize FakeIP pool"),
    ("fallback-filter build task failed", "DNS fallback-filter build failed"),
    ("there is a cycle in domain name mapping", "hosts mapping contains an alias cycle"),
    ("is not a valid value", "invalid hosts entry"),
    ("sniffer.enable is true but sniffer.sniff map is absent or empty", "sniffer is enabled without protocol sniff entries"),
    ("sniffer.timeout must be between", "sniffer timeout is out of range"),
    ("sniffer.", "invalid sniffer configuration"),
    ("nameserver-policy: not found rule-set:", "nameserver-policy: referenced rule-set not found"),
    ("behavior is ipcidr, expected domain or classical", "nameserver-policy: rule-set behavior is IpCidr, expected domain or classical"),
    ("failed to load geolite2-asn database", "failed to load GeoLite2-ASN database"),
    ("failed to load geoip database", "failed to load GeoIP database"),
    ("failed to build geoip country index", "failed to build GeoIP country index"),
    ("failed to build asn index", "failed to build ASN index"),
    ("ip-asn rule requires an asn database", "IP-ASN rule requires an ASN database"),
    ("geoip rule requires a geoip database", "GEOIP rule requires a GeoIP database"),
    ("geosite rule requires a category name", "GEOSITE rule requires a category name"),
    ("unknown rule-provider", "referenced rule-provider not found"),
    ("unsupported rule-set format", "unsupported rule-set format"),
    ("unknown rule-set behavior", "unknown rule-set behavior"),
    ("download-proxy resolution failed", "rule-provider download proxy could not be resolved"),
    ("unknown rule-provider type:", "unknown rule-provider type"),
    ("rule-provider load task failed", "rule-provider load task failed"),
    ("invalid cidr", "invalid CIDR"),
    ("unknown rule type", "unknown rule type"),
    ("a dead domain payload", "rule contains a dead domain payload"),
    ("an empty domain-keyword payload", "DOMAIN-KEYWORD rule has an empty payload"),
    ("an empty domain-regex payload", "DOMAIN-REGEX rule has an empty payload"),
    ("an empty payload —", "domain rule has an empty payload"),
    ("malformed rematch-name predicate", "malformed REMATCH-NAME predicate"),
    ("invalid rule:", "invalid rule syntax"),
    ("undefined sub-rule block", "referenced sub-rule block not found"),
    ("dialer-proxy points to itself", "proxy dialer-proxy points to itself"),
    ("dialer-proxy cycle detected", "proxy dialer-proxy cycle detected"),
    ("dialer-proxy", "invalid or missing dialer-proxy reference"),
    ("proxy-group cycle detected", "proxy-group cycle detected"),
    ("duplicate name", "duplicate proxy or proxy-group name"),
    ("load-balance: unknown strategy", "unknown load-balance strategy"),
    ("relay group", "invalid relay group configuration"),
    ("references unknown proxy", "referenced proxy or proxy-provider not found"),
    ("has no valid proxies or providers", "proxy group has no valid proxies or providers"),
    ("unknown proxy-provider type", "unsupported proxy-provider type"),
    ("external sip003 plugin", "external proxy plugin is not available in TunBox"),
    ("unsupported proxy type", "unsupported proxy protocol"),
    ("unsupported network", "unsupported proxy transport"),
    ("port must be non-zero", "proxy port must be non-zero"),
    ("exceeds 65535", "port exceeds 65535"),
    ("missing port", "proxy port missing or invalid"),
    ("invalid uuid", "proxy UUID is invalid"),
    ("duplicate key", "duplicate YAML key"),
    ("unknown field", "unknown configuration field"),
    ("invalid type", "configuration value has the wrong type"),
    ("missing field", "required configuration field missing"),
    ("not valid utf-8", "configuration is not valid UTF-8"),
    ("must be a list of cidrs", "expected a list of CIDRs"),
    ("failed to read config file", "failed to read configuration file"),
    ("conflicts with port", "listener port conflict"),
    ("tun.mtu", "invalid TUN MTU"),
    ("tun.udp-timeout", "invalid TUN UDP timeout"),
    ("tun.auto-route", "invalid TUN auto-route setting"),
    ("ntp.", "invalid NTP configuration"),
    ("global-ua", "invalid global-ua header value"),
    ("lan-allowed-ips", "invalid lan-allowed-ips CIDR"),
    ("lan-disallowed-ips", "invalid lan-disallowed-ips CIDR"),
    ("authentication:", "invalid authentication entry"),
    ("skip-auth-prefixes:", "invalid skip-auth-prefixes CIDR"),
    ("tcp-keepalive", "invalid tcp-keepalive configuration"),
    ("keep-alive-", "invalid outbound keep-alive configuration"),
    ("tcp-idle-timeout", "invalid tcp-idle-timeout"),
    ("max-connections exceeds", "max-connections exceeds runtime limit"),
    ("auto-update-interval", "invalid geodata auto-update interval"),
    ("geo-update-interval", "invalid geodata update interval"),
    ("meow requires a verified physical network", "no verified physical network"),
    ("physical network changed during meow startup", "physical network changed during startup"),
    ("physical network changed while attaching meow", "physical network changed during TUN attachment"),
    ("meow controller listen failed", "controller listener bind failed"),
    ("meow mixed listener bind failed", "mixed listener bind failed"),
    ("meow dns listen failed", "DNS listener bind failed"),
    ("no meow controller address", "controller address missing"),
    ("meow controller requires the tunbox session secret", "controller authentication is not configured"),
    ("accepts only local mixed listeners", "additional inbound is not a local mixed listener"),
    ("must bind to loopback in tunbox", "listener address must be loopback"),
    ("configured tun stack is not compatible", "configured TUN stack is incompatible"),
    ("tun configuration does not match the platform descriptor", "TUN configuration does not match platform descriptor"),
    ("packet engine could not attach to the tun", "packet engine could not attach to TUN"),
    ("meow runtime:", "native async runtime initialization failed"),
];

const CAUSES: &[(&str, &str)] = &[
    ("no such file or directory", "No such file or directory"),
    ("permission denied", "Permission denied"),
    ("address already in use", "Address already in use"),
    ("connection refused", "Connection refused"),
    ("network is unreachable", "Network is unreachable"),
    ("invalid database", "Invalid database"),
    ("certificate verify failed", "TLS certificate verification failed"),
    ("timed out", "Timed out"),
];

fn number_prefix(text: &str) -> Option<(u32, &str)> {
    let end = text.bytes().take_while(u8::is_ascii_digit).count();
    Some((text.get(..end)?.parse().ok()?, text.get(end..)?))
}

/// Never echo the URL, quoted values, paths, arbitrary error lines, or YAML
/// snippets. Match exact upstream fragments and keep numeric parser location.
pub(crate) fn describe(summary: &str, error_chain: &str) -> String {
    let stage = match summary {
        LOAD_CONFIG => "config-load",
        BUILD_CONFIG => "config-build",
        _ => "startup",
    };
    let lower = error_chain.to_ascii_lowercase();
    let reason = REASONS.iter().find(|(text, _)| lower.contains(text))
        .map(|(_, label)| *label);
    let cause = CAUSES.iter().find(|(text, _)| lower.contains(text))
        .map(|(_, label)| *label);
    let mut result = format!("stage={stage}; reason={}",
        reason.or(cause).unwrap_or("unclassified native error; raw detail not exported"));
    if let (Some(_), Some(cause)) = (reason, cause) {
        result.push_str(&format!("; cause={cause}"));
    }
    if let Some((line, col)) = lower.match_indices("line ").find_map(|(i, _)| {
        let (line, rest) = number_prefix(&lower[i + 5..])?;
        let rest = rest.trim_start_matches(',').trim_start().strip_prefix("column ")?;
        Some((line, number_prefix(rest)?.0))
    }) {
        result.push_str(&format!("; line={line}; column={col}"));
    }
    if let Some(errno) = lower.match_indices("(os error ").find_map(|(i, _)| {
        let (errno, tail) = number_prefix(&lower[i + 10..])?;
        tail.starts_with(')').then_some(errno)
    }) {
        result.push_str(&format!("; os_error={errno}"));
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nameserver_fragment_error_omits_the_endpoint_and_input() {
        assert_eq!(describe(BUILD_CONFIG,
            "failed to parse nameserver 'https://private.invalid/dns-query#skip-cert-verify=true': invalid nameserver parameters: invalid SNI fragment '#skip-cert-verify=true'"),
            "stage=config-build; reason=encrypted DNS nameserver has an invalid SNI fragment");
    }

    #[test]
    fn keeps_actual_dns_rule_error_without_provider_identity() {
        assert_eq!(describe(BUILD_CONFIG,
            "nameserver-policy: not found rule-set: account-secret-https://example.invalid/key"),
            "stage=config-build; reason=nameserver-policy: referenced rule-set not found");
    }

    #[test]
    fn keeps_geo_kind_and_errno_but_omits_path_and_full_rule() {
        assert_eq!(describe(BUILD_CONFIG,
            "Failed to load GeoLite2-ASN database at /private/secret.mmdb\n required by rule: IP-ASN,123,private-node\n underlying error: No such file or directory (os error 2)"),
            "stage=config-build; reason=failed to load GeoLite2-ASN database; cause=No such file or directory; os_error=2");
    }

    #[test]
    fn yaml_location_survives_redaction_even_with_a_source_snippet() {
        assert_eq!(describe(LOAD_CONFIG,
            "invalid type at line 18, column 4: password: sensitive with spaces"),
            "stage=config-load; reason=configuration value has the wrong type; line=18; column=4");
    }

    #[test]
    fn distinguishes_bad_rule_format_and_unclassified_payload() {
        assert_eq!(describe(BUILD_CONFIG, "unsupported rule-set format: private value"),
            "stage=config-build; reason=unsupported rule-set format");
        assert!(!describe(BUILD_CONFIG, "unlabeled-sensitive-value").contains("sensitive-value"));
        assert_eq!(describe("startup", "Meow DNS listen failed: Address already in use (os error 98)"),
            "stage=startup; reason=DNS listener bind failed; cause=Address already in use; os_error=98");
    }

    #[test]
    fn classifies_dns_policy_sniffer_and_cidr_failures_without_leaking_secrets() {
        let cases = [
            (
                "dns.prefer-h3 / '?h3=' asks for DNS over HTTP/3, which requires a build with the 'dns-quic' feature; secret-url",
                "DNS over HTTP/3 requires dns-quic support",
            ),
            (
                "nameserver uses the 'quic' scheme which requires the 'quic-dns' Cargo feature; quic://secret.example",
                "DNS over QUIC requires quic-dns support",
            ),
            (
                "dns.proxy-server-nameserver-policy: proxy 'SecretNode' needs independent bootstrap",
                "dns.proxy-server-nameserver-policy proxy requires an unchained IP-literal node",
            ),
            (
                "nameserver-policy entry '+.secret.example' has no valid nameservers after skipping unsupported entries",
                "nameserver-policy entry has no usable nameservers",
            ),
            (
                "dns.fake-ip-range6 'secret-cidr' is not a valid IPv6 CIDR: invalid",
                "invalid dns.fake-ip-range6 CIDR",
            ),
            (
                "sniffer.enable is true but sniffer.sniff map is absent or empty",
                "sniffer is enabled without protocol sniff entries",
            ),
            (
                "proxy 'SecretProxy': dialer-proxy 'MissingHop' not found",
                "invalid or missing dialer-proxy reference",
            ),
            (
                "rules item 447: \"DOMAIN-SUFFIX,secret.invalid,SecretGroup\": a dead domain payload — it can never match a normalized host",
                "rule contains a dead domain payload",
            ),
            (
                "dns.respect-rules is on but 'proxy-server-nameserver' is empty; secret",
                "dns.respect-rules requires proxy-server-nameserver",
            ),
            (
                "nameserver '8.8.8.8#SecretGroup' references proxy 'SecretGroup', which is not defined",
                "DNS nameserver references an unknown proxy",
            ),
            (
                "lan-allowed-ips[0]: 'secret-bad' is not a CIDR",
                "invalid lan-allowed-ips CIDR",
            ),
        ];
        for (raw, expected_reason) in cases {
            let out = describe(BUILD_CONFIG, raw);
            assert_eq!(out, format!("stage=config-build; reason={expected_reason}"));
            assert!(!out.contains("secret"));
            assert!(!out.contains("Secret"));
        }
    }
}
