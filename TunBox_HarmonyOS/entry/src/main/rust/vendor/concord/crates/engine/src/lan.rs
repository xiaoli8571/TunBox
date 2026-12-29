use concord_config::net::IpCidr;

pub(crate) fn texts(prefixes: &[IpCidr]) -> Vec<String> {
    prefixes.iter().map(ToString::to_string).collect()
}
