use std::fmt::Write as _;

use super::{Map, RuleLines, Value, plain_resolves_to_string};

fn plain_safe(text: &str) -> bool {
    let mut chars = text.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    if !(first.is_alphanumeric() || first == '_' || first == '/' || first == '.') {
        return false;
    }
    if text.ends_with([' ', ':']) || text.contains(": ") || text.contains(" #") {
        return false;
    }
    if !text.chars().all(|c| {
        c.is_alphanumeric()
            || matches!(
                c,
                '_' | '-' | '.' | '/' | ' ' | ':' | '@' | '+' | '(' | ')' | '=' | '*' | ','
            )
    }) {
        return false;
    }
    if first == '.' && text.len() > 1 {
        return false;
    }
    plain_resolves_to_string(text)
        && !["y", "n", "yes", "no", "on", "off", "<<"]
            .iter()
            .any(|word| text.eq_ignore_ascii_case(word))
}

fn write_quoted(out: &mut String, text: &str) {
    out.push('"');
    for ch in text.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\0' => out.push_str("\\0"),
            '\x07' => out.push_str("\\a"),
            '\x08' => out.push_str("\\b"),
            '\t' => out.push_str("\\t"),
            '\n' => out.push_str("\\n"),
            '\x0b' => out.push_str("\\v"),
            '\x0c' => out.push_str("\\f"),
            '\r' => out.push_str("\\r"),
            '\x1b' => out.push_str("\\e"),
            '\u{0085}' => out.push_str("\\N"),
            '\u{00a0}' => out.push_str("\\_"),
            '\u{2028}' => out.push_str("\\L"),
            '\u{2029}' => out.push_str("\\P"),
            '\u{fffe}' | '\u{ffff}' => {
                let _ = write!(out, "\\u{:04x}", ch as u32);
            }
            c if (c as u32) < 0x20 || (0x7f..=0x9f).contains(&(c as u32)) => {
                let _ = write!(out, "\\x{:02x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

fn write_string(out: &mut String, text: &str) {
    if plain_safe(text) {
        out.push_str(text);
    } else {
        write_quoted(out, text);
    }
}

fn write_key(out: &mut String, key: &str, depth: usize) {
    let start = out.len();
    write_string(out, key);
    let breaks = key.contains(['\n', '\r', '\u{85}', '\u{2028}', '\u{2029}']);
    if breaks || out.len() - start >= 1024 {
        let rendered = out.split_off(start);
        out.push_str("? ");
        out.push_str(&rendered);
        out.push('\n');
        indent(out, depth);
    }
    out.push(':');
}

#[derive(Clone, Copy)]
enum ValuePosition {
    Root,
    MappingValue,
    SequenceItem,
}

use ValuePosition::{MappingValue, Root, SequenceItem};

impl ValuePosition {
    fn block<T>(
        self,
        out: &mut String,
        depth: usize,
        items: impl Iterator<Item = T>,
        write_item: impl Fn(&mut String, T, usize),
    ) {
        if matches!(self, MappingValue) {
            out.push('\n');
        }
        let depth = depth + usize::from(!matches!(self, Root));
        for (index, item) in items.enumerate() {
            if index != 0 || !matches!(self, SequenceItem) {
                indent(out, depth);
            }
            write_item(out, item, depth);
        }
    }

    fn inline(self, out: &mut String, write: impl FnOnce(&mut String)) {
        if matches!(self, MappingValue) {
            out.push(' ');
        }
        write(out);
        out.push('\n');
    }
}

fn indent(out: &mut String, depth: usize) {
    out.extend(std::iter::repeat_n(' ', depth * 2));
}

fn write_object(out: &mut String, map: &Map, depth: usize, position: ValuePosition) {
    if map.is_empty() {
        if !matches!(position, Root) {
            position.inline(out, |out| out.push_str("{}"));
        }
        return;
    }
    position.block(out, depth, map.iter(), |out, (key, value), depth| {
        write_key(out, key, depth);
        write_value(out, value, depth, MappingValue);
    });
}

fn write_sequence<T>(
    out: &mut String,
    items: impl ExactSizeIterator<Item = T>,
    depth: usize,
    position: ValuePosition,
    write_item: impl Fn(&mut String, T, usize, ValuePosition),
) {
    if items.len() == 0 {
        position.inline(out, |out| out.push_str("[]"));
        return;
    }
    position.block(out, depth, items, |out, value, depth| {
        out.push_str("- ");
        write_item(out, value, depth, SequenceItem);
    });
}

fn write_text(out: &mut String, text: &str, _: usize, position: ValuePosition) {
    position.inline(out, |out| write_string(out, text));
}

fn write_value(out: &mut String, value: &Value, depth: usize, position: ValuePosition) {
    match value {
        Value::Object(map) => write_object(out, map, depth, position),
        Value::Array(items) => write_sequence(out, items.iter(), depth, position, write_value),
        Value::Null => position.inline(out, |out| out.push_str("null")),
        Value::Bool(b) => {
            position.inline(out, |out| out.push_str(if *b { "true" } else { "false" }))
        }
        Value::Number(n) => position.inline(out, |out| out.push_str(&n.to_string())),
        Value::String(s) => write_text(out, s, depth, position),
    }
}

pub fn write_map(out: &mut String, map: &Map) {
    write_object(out, map, 0, Root);
}

pub fn write_entry(out: &mut String, key: &str, value: &Value) {
    write_key(out, key, 0);
    write_value(out, value, 0, MappingValue);
}

pub fn write_map_list(out: &mut String, key: &str, items: &[Map]) {
    write_key(out, key, 0);
    write_sequence(out, items.iter(), 0, MappingValue, write_object);
}

pub fn write_rules(out: &mut String, key: &str, rules: &RuleLines) {
    write_key(out, key, 0);
    write_sequence(out, rules.iter(), 0, MappingValue, write_text);
}

#[cfg(test)]
pub fn to_yaml(value: &Value) -> String {
    let mut out = String::new();
    write_value(&mut out, value, 0, Root);
    out
}
