use serde_json::Value;

use crate::lenient::Fields;

type Blocks = fn(&mut Fields<'_>) -> bool;

const OPTIONS: &[(&str, Blocks)] = &[
    ("res-tls", restls),
    ("tlsmirror-config", tlsmirror),
    ("mkcp-config", |fields| {
        flag_blocks(fields) || fields.u32("mtu").is_err()
    }),
    ("mekya-config", flag_blocks),
    ("kcp-tun", |fields| required_flag_blocks(fields, &[])),
];

pub(super) fn blocked_option(fields: &mut Fields<'_>) -> Option<&'static str> {
    OPTIONS.iter().find_map(|&(key, blocks)| {
        fields
            .sub(key)
            .map_or(true, |sub| sub.is_some_and(|mut sub| blocks(&mut sub)))
            .then_some(key)
    })
}

fn flag_blocks(fields: &mut Fields<'_>) -> bool {
    match fields.raw("enable") {
        None | Some(Value::Bool(false)) => false,
        Some(Value::Number(value)) => value.as_i64() != Some(0),
        Some(_) => true,
    }
}

fn required_flag_blocks(fields: &mut Fields<'_>, required: &[&str]) -> bool {
    fields.require("enable");
    for key in required {
        fields.require(key);
    }
    fields.unset().is_err() || flag_blocks(fields)
}

fn nonempty_text(fields: &Fields<'_>, key: &str) -> Option<bool> {
    match fields.raw(key) {
        None => Some(false),
        Some(Value::String(value)) => Some(!value.is_empty()),
        Some(Value::Number(_)) => Some(true),
        _ => None,
    }
}

fn restls(fields: &mut Fields<'_>) -> bool {
    required_flag_blocks(fields, &["dest", "password"])
        || ["dest", "password"]
            .iter()
            .any(|key| nonempty_text(fields, key).is_none())
}

fn tlsmirror(fields: &mut Fields<'_>) -> bool {
    nonempty_text(fields, "primary-key") != Some(false) || nonempty_text(fields, "dest").is_none()
}
