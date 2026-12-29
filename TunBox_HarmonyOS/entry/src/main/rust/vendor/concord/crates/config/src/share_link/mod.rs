mod decode;
mod encode;
mod plain_url;
mod shadowsocks;
mod urlx;
mod v2ray;
mod xhttp;

use crate::Map;

pub use decode::decode_subscription_text as decode_subscription;

pub use decode::{decode_subscription_bytes, decode_subscription_with_stats};
pub use xhttp::apply_extra as apply_xhttp_extra;

pub fn decode_link(line: &str) -> Vec<Map> {
    decode::decode_subscription_text(line).unwrap_or_default()
}

pub fn encode_link(proxy: &Map) -> String {
    encode::encode_share_link(proxy)
}

#[cfg(test)]
mod tests;
