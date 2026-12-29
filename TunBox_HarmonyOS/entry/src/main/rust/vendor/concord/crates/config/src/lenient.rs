use std::borrow::Cow;
use std::cell::{Cell, RefCell};
use std::fmt;
use std::rc::Rc;

use base64::Engine;
use indexmap::IndexMap;
use serde_json::Value;

use crate::Map;
use crate::error::{ConfigError, Result};
use crate::report::{Cause, Kind, Platform};

pub fn parse_int_base0(text: &str) -> Option<i128> {
    let (negative, digits) = match text.strip_prefix('-') {
        Some(rest) => (true, rest),
        None => (false, text.strip_prefix('+').unwrap_or(text)),
    };
    let lower = digits.to_ascii_lowercase();
    let (radix, body) = if let Some(rest) = lower.strip_prefix("0x") {
        (16, rest)
    } else if let Some(rest) = lower.strip_prefix("0b") {
        (2, rest)
    } else if let Some(rest) = lower.strip_prefix("0o") {
        (8, rest)
    } else if lower.len() > 1 && lower.starts_with('0') {
        (8, lower.get(1..).unwrap_or_default())
    } else {
        (10, lower.as_str())
    };
    if body.is_empty() || body.starts_with('_') || body.ends_with('_') || body.contains("__") {
        return None;
    }
    let cleaned: String = body.chars().filter(|c| *c != '_').collect();
    let magnitude = i128::from_str_radix(&cleaned, radix).ok()?;
    Some(if negative { -magnitude } else { magnitude })
}

fn kind_name(value: &Value) -> &'static str {
    match value {
        Value::Null => "nil",
        Value::Bool(_) => "bool",
        Value::Number(n) if n.is_f64() => "float64",
        Value::Number(_) => "int",
        Value::String(_) => "string",
        Value::Array(_) => "slice",
        Value::Object(_) => "map",
    }
}

pub fn scalar_text(value: &Value) -> Option<String> {
    match value {
        Value::String(s) => Some(s.clone()),
        Value::Number(n) => Some(match n.as_f64() {
            Some(f) if n.is_f64() => format_float(f),
            _ => n.to_string(),
        }),
        Value::Bool(b) => Some(b.to_string()),
        _ => None,
    }
}

fn format_float(f: f64) -> String {
    if f.fract() == 0.0 && f.abs() < 1e15 {
        format!("{f:.0}")
    } else {
        f.to_string()
    }
}

pub fn to_i128(value: &Value) -> Option<i128> {
    match value {
        Value::Number(n) => n
            .as_i64()
            .map(i128::from)
            .or_else(|| n.as_u64().map(i128::from))
            .or_else(|| n.as_f64().map(|f| f as i128)),
        Value::String(s) => parse_int_base0(s.trim()),
        _ => None,
    }
}

pub fn to_bool(value: &Value) -> Option<bool> {
    match value {
        Value::Bool(b) => Some(*b),
        Value::Number(n) => Some(n.as_f64().is_some_and(|f| f != 0.0)),
        Value::String(s) => match s.trim().to_ascii_lowercase().as_str() {
            "true" | "t" | "1" | "yes" | "y" | "on" => Some(true),
            "false" | "f" | "0" | "no" | "n" | "off" | "" => Some(false),
            _ => None,
        },
        _ => None,
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ignored {
    pub kind: Kind,
    pub key: String,
    pub why: String,
}

impl fmt::Display for Ignored {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} is ignored: {}", self.key, self.why)
    }
}

/// The type a key has in mihomo's `RawConfig`, as far as it decides which values that decoder
/// refuses.
#[derive(Clone, Copy)]
pub(crate) enum MihomoType {
    /// A bool, string, string list or map, for which mihomo refuses whatever [`Fields`] refuses.
    Plain,
    Int(i128, i128),
    Ints(i128, i128),
    /// A list of `netip.Prefix`.
    Prefixes,
    /// A name from a fixed set, in any case; the function says whether it is one.
    Name(fn(&str) -> bool),
}

impl MihomoType {
    pub const INT: Self = Self::Int(i64::MIN as i128, i64::MAX as i128);
    pub const UINT: Self = Self::Int(0, u64::MAX as i128);
    pub const UINT32: Self = Self::Int(0, u32::MAX as i128);
}

/// Whether mihomo may read `value` into an integer field holding `min..=max`. go-yaml takes a
/// number as a signed integer, else as an unsigned one, else as a decimal float, and checks a float
/// against the field only as it converts it. A quoted scalar is no longer told from a plain one
/// here, so every text that is a number when plain counts.
fn may_read_as_int(value: &Value, min: i128, max: i128) -> bool {
    let whole = |number: i128| (min..=max).contains(&number);
    let float = |number: f64| match min {
        // Go compares with `MaxInt64`, which rounds up to 2^63, and saturates what is below.
        ..0 => number <= max as f64,
        // Go converts a negative float, and 2^64, differently on each architecture.
        _ => number < max as f64 + 1.0 || number == u64::MAX as f64,
    };
    match value {
        Value::Null => true,
        Value::Number(n) if n.is_f64() => n.as_f64().is_some_and(float),
        Value::Number(_) => to_i128(value).is_some_and(whole),
        Value::String(text) => {
            let plain = text.replace('_', "");
            let signed = i128::from(i64::MIN)..=i128::from(i64::MAX);
            match parse_int_base0(&plain) {
                Some(number) if signed.contains(&number) => whole(number),
                Some(number) if !plain.starts_with(['+', '-']) && u64::try_from(number).is_ok() => {
                    whole(number)
                }
                _ => go_float(&plain).is_some_and(float),
            }
        }
        _ => false,
    }
}

fn go_float(text: &str) -> Option<f64> {
    let unsigned = text.strip_prefix(['+', '-']).unwrap_or(text);
    match unsigned {
        ".inf" | ".Inf" | ".INF" if text.starts_with('-') => Some(f64::NEG_INFINITY),
        ".inf" | ".Inf" | ".INF" => Some(f64::INFINITY),
        ".nan" | ".NaN" | ".NAN" => Some(f64::NAN),
        _ if unsigned.starts_with(|c: char| c.is_ascii_digit() || c == '.') => {
            text.parse().ok().filter(|number: &f64| number.is_finite())
        }
        _ => None,
    }
}

/// Go lowercases a character to one character, where `str::to_lowercase` makes two of `İ`.
fn go_lowercase(text: &str) -> String {
    text.chars()
        .map(|c| c.to_lowercase().next().unwrap_or(c))
        .collect()
}

/// `netip.Prefix` reads empty text as its zero value, and so does any map: it is a struct with no
/// exported field.
fn reads_as_prefix(value: &Value) -> bool {
    match value {
        Value::Null | Value::Object(_) => true,
        Value::String(text) => text.is_empty() || crate::net::IpCidr::parse(text).is_some(),
        _ => false,
    }
}

struct Field<'a> {
    original: &'a str,
    value: &'a Value,
    read: Cell<bool>,
}

pub struct Fields<'a> {
    map: &'a Map,
    folded: Option<IndexMap<Cow<'a, str>, Field<'a>>>,
    path: String,
    missing: Vec<String>,
    replace_underscore: bool,
    platform: Platform,
    /// Shared with the fields of every sub-map, so a note from one reaches the caller.
    ignored: Rc<RefCell<Vec<Ignored>>>,
}

impl<'a> Fields<'a> {
    pub fn new(map: &'a Map, path: &str, replace_underscore: bool) -> Self {
        Self::build(map, path, replace_underscore, false)
    }

    pub(crate) fn tracked(map: &'a Map, replace_underscore: bool) -> Self {
        Self::build(map, "", replace_underscore, true)
    }

    fn build(map: &'a Map, path: &str, replace_underscore: bool, track: bool) -> Self {
        let needs_fold = |key: &str| {
            key.bytes()
                .any(|b| b.is_ascii_uppercase() || (replace_underscore && b == b'_'))
        };
        let folded = (track || map.keys().any(|key| needs_fold(key))).then(|| {
            let mut folded = IndexMap::with_capacity(map.len());
            for (original, value) in map {
                let mut key = Cow::Borrowed(original.as_str());
                if needs_fold(original) {
                    key.to_mut().make_ascii_lowercase();
                    if replace_underscore && key.contains('_') {
                        key = Cow::Owned(key.replace('_', "-"));
                    }
                }
                folded.entry(key).or_insert(Field {
                    original,
                    value,
                    read: Cell::new(false),
                });
            }
            folded
        });
        Fields {
            map,
            folded,
            path: path.to_string(),
            missing: Vec::new(),
            replace_underscore,
            platform: Platform::TARGET,
            ignored: Rc::default(),
        }
    }

    pub fn on(mut self, platform: Platform) -> Self {
        self.platform = platform;
        self
    }

    pub fn platform(&self) -> Platform {
        self.platform
    }

    pub fn path(&self) -> &str {
        &self.path
    }

    fn name(&self, key: &str) -> String {
        if self.path.is_empty() {
            key.to_string()
        } else {
            format!("{}.{key}", self.path)
        }
    }

    fn lookup(&self, key: &str) -> Option<&'a Value> {
        self.lookup_present(key).filter(|value| !value.is_null())
    }

    fn lookup_present(&self, key: &str) -> Option<&'a Value> {
        let lowered;
        let key = if key.bytes().any(|b| b.is_ascii_uppercase()) {
            lowered = key.to_ascii_lowercase();
            lowered.as_str()
        } else {
            key
        };
        match &self.folded {
            None => self.map.get(key),
            Some(folded) => folded.get(key).map(|field| {
                field.read.set(true);
                field.value
            }),
        }
    }

    /// Whether mihomo's YAML decoder refuses the profile for what `key` holds. It matches a key
    /// only as spelled and skips a null list element.
    pub(crate) fn mihomo_refuses(&self, key: &str, expected: MihomoType) -> bool {
        let value = match &self.folded {
            None => self.map.get(key),
            Some(folded) => folded
                .get(key)
                .filter(|field| field.original == key)
                .map(|field| field.value),
        };
        let Some(value) = value.filter(|value| !value.is_null()) else {
            return false;
        };
        let list = |element: &dyn Fn(&Value) -> bool| match value {
            Value::Array(items) => !items.iter().all(element),
            _ => true,
        };
        match expected {
            MihomoType::Plain => true,
            MihomoType::Int(min, max) => !may_read_as_int(value, min, max),
            MihomoType::Ints(min, max) => list(&|item| may_read_as_int(item, min, max)),
            MihomoType::Prefixes => list(&reads_as_prefix),
            MihomoType::Name(known) => {
                scalar_text(value).is_none_or(|text| !known(&go_lowercase(&text)))
            }
        }
    }

    pub fn has(&self, key: &str) -> bool {
        self.lookup(key).is_some()
    }

    pub fn raw(&self, key: &str) -> Option<&'a Value> {
        self.lookup(key)
    }

    fn mismatch(&self, key: &str, expected: &str, value: &Value) -> ConfigError {
        ConfigError::new(format!(
            "'{}' expected type '{expected}', got unconvertible type '{}'",
            self.name(key),
            kind_name(value)
        ))
    }

    /// A key written with no value is set, as mihomo's decoder reads it; it keeps the zero value.
    pub fn require(&mut self, key: &str) {
        if self.lookup_present(key).is_none() {
            self.missing.push(key.to_string());
        }
    }

    pub fn opt_string(&mut self, key: &str) -> Result<Option<String>> {
        match self.lookup(key) {
            None => Ok(None),
            Some(value) => scalar_text(value)
                .map(Some)
                .ok_or_else(|| self.mismatch(key, "string", value)),
        }
    }

    pub(crate) fn exact_string(&self, key: &str) -> Result<Option<&'a str>> {
        let value = match self.lookup(key) {
            Some(value @ (Value::Array(_) | Value::Object(_))) => {
                return Err(self.mismatch(key, "string", value));
            }
            value if self.folded.is_none() => value,
            _ => self.map.get(key),
        };
        Ok(value.and_then(Value::as_str))
    }

    pub fn string(&mut self, key: &str) -> Result<String> {
        Ok(self.opt_string(key)?.unwrap_or_default())
    }

    pub fn req_string(&mut self, key: &str) -> Result<String> {
        self.require(key);
        self.string(key)
    }

    pub fn opt_bool(&mut self, key: &str) -> Result<Option<bool>> {
        match self.lookup(key) {
            None => Ok(None),
            Some(value) => to_bool(value)
                .map(Some)
                .ok_or_else(|| self.mismatch(key, "bool", value)),
        }
    }

    pub fn boolean(&mut self, key: &str) -> Result<bool> {
        Ok(self.opt_bool(key)?.unwrap_or(false))
    }

    fn integer(&self, key: &str, expected: &str, min: i128, max: i128) -> Result<Option<i128>> {
        let Some(value) = self.lookup(key) else {
            return Ok(None);
        };
        let number = to_i128(value).ok_or_else(|| self.mismatch(key, expected, value))?;
        if number < min || number > max {
            return Err(ConfigError::new(format!(
                "cannot parse '{}' as int: value out of range",
                self.name(key)
            )));
        }
        Ok(Some(number))
    }

    pub fn opt_u16(&mut self, key: &str) -> Result<Option<u16>> {
        Ok(self
            .integer(key, "uint16", 0, i128::from(u16::MAX))?
            .and_then(|n| u16::try_from(n).ok()))
    }

    pub fn u16(&mut self, key: &str) -> Result<u16> {
        Ok(self.opt_u16(key)?.unwrap_or(0))
    }

    pub fn req_u16(&mut self, key: &str) -> Result<u16> {
        self.require(key);
        self.u16(key)
    }

    /// A number mihomo keeps as a Go `int` and does not check: one this type cannot hold is
    /// noted and read as `fallback`, as is an absent one.
    pub fn loose<T: TryFrom<i128>>(&mut self, key: &str, fallback: T) -> Result<T> {
        self.loose_at(Kind::Info("out_of_range"), key, fallback)
    }

    /// [`Fields::loose`] for a port, whose `fallback` leaves the listener closed.
    pub fn loose_port<T: TryFrom<i128>>(&mut self, key: &str, fallback: T) -> Result<T> {
        self.loose_at(Kind::Warn(Cause::PortOutOfRange), key, fallback)
    }

    fn loose_at<T: TryFrom<i128>>(&mut self, kind: Kind, key: &str, fallback: T) -> Result<T> {
        let Some(number) = self.integer(key, "int", i128::MIN, i128::MAX)? else {
            return Ok(fallback);
        };
        Ok(T::try_from(number).unwrap_or_else(|_| {
            self.note(kind, key, format!("{number} is out of range"));
            fallback
        }))
    }

    pub fn u32(&mut self, key: &str) -> Result<u32> {
        Ok(self
            .integer(key, "uint32", 0, i128::from(u32::MAX))?
            .and_then(|n| u32::try_from(n).ok())
            .unwrap_or(0))
    }

    pub fn u64(&mut self, key: &str) -> Result<u64> {
        Ok(self
            .integer(key, "uint64", 0, i128::from(u64::MAX))?
            .and_then(|n| u64::try_from(n).ok())
            .unwrap_or(0))
    }

    pub fn i64(&mut self, key: &str) -> Result<i64> {
        Ok(self
            .integer(key, "int64", i128::from(i64::MIN), i128::from(i64::MAX))?
            .and_then(|n| i64::try_from(n).ok())
            .unwrap_or(0))
    }

    /// mihomo keeps a mark as an `int` and hands it to `setsockopt` as a C `int`, so its low 32
    /// bits are the mark.
    pub fn mark(&mut self, key: &str) -> Result<u32> {
        Ok(self.i64(key)? as u32)
    }

    pub fn i32(&mut self, key: &str) -> Result<i32> {
        Ok(self
            .integer(key, "int", i128::from(i32::MIN), i128::from(i32::MAX))?
            .and_then(|n| i32::try_from(n).ok())
            .unwrap_or(0))
    }

    pub fn strings(&mut self, key: &str) -> Result<Vec<String>> {
        let Some(value) = self.lookup(key) else {
            return Ok(Vec::new());
        };
        match value {
            Value::Array(items) => items
                .iter()
                .map(|item| match item {
                    Value::Null => Ok(String::new()),
                    other => scalar_text(other).ok_or_else(|| self.mismatch(key, "string", other)),
                })
                .collect(),
            other => scalar_text(other)
                .map(|text| vec![text])
                .ok_or_else(|| self.mismatch(key, "slice", other)),
        }
    }

    pub fn ints(&mut self, key: &str, min: i128, max: i128) -> Result<Vec<i128>> {
        let Some(value) = self.lookup(key) else {
            return Ok(Vec::new());
        };
        let items: Vec<&Value> = match value {
            Value::Array(items) => items.iter().collect(),
            other => vec![other],
        };
        items
            .into_iter()
            .map(|item| match to_i128(item) {
                Some(n) if (min..=max).contains(&n) => Ok(n),
                _ => Err(self.mismatch(key, "integer", item)),
            })
            .collect()
    }

    pub fn u8_list(&mut self, key: &str) -> Result<Vec<u8>> {
        let Some(value) = self.lookup(key) else {
            return Ok(Vec::new());
        };
        let items: Vec<&Value> = match value {
            Value::String(text) => {
                return base64::engine::general_purpose::STANDARD
                    .decode(text)
                    .map_err(|err| {
                        ConfigError::new(format!("try decode '{key}' by base64 error: {err}"))
                    });
            }
            Value::Array(items) => items.iter().collect(),
            other => vec![other],
        };
        items
            .into_iter()
            .map(|item| {
                to_i128(item)
                    .and_then(|n| u8::try_from(n).ok())
                    .ok_or_else(|| self.mismatch(key, "uint8", item))
            })
            .collect()
    }

    pub fn sub(&mut self, key: &str) -> Result<Option<Fields<'a>>> {
        match self.lookup(key) {
            None => Ok(None),
            Some(Value::Object(map)) => {
                let mut sub = Fields::new(map, &self.name(key), self.replace_underscore);
                sub.platform = self.platform;
                sub.ignored = self.ignored.clone();
                Ok(Some(sub))
            }
            Some(other) => Err(ConfigError::new(format!(
                "'{}' expected a map, got '{}'",
                self.name(key),
                kind_name(other)
            ))),
        }
    }

    pub fn object(&self, key: &str) -> Result<Option<&'a Map>> {
        match self.lookup(key) {
            None => Ok(None),
            Some(Value::Object(map)) => Ok(Some(map)),
            Some(other) => Err(ConfigError::new(format!(
                "'{}' expected a map, got '{}'",
                self.name(key),
                kind_name(other)
            ))),
        }
    }

    pub fn string_map(&mut self, key: &str) -> Result<IndexMap<String, String>> {
        let mut out = IndexMap::new();
        if let Some(map) = self.object(key)? {
            for (name, value) in map {
                let text = match value {
                    Value::Array(items) => items.first().and_then(scalar_text),
                    other => scalar_text(other),
                }
                .unwrap_or_default();
                out.insert(name.clone(), text);
            }
        }
        Ok(out)
    }

    pub fn list_map(&mut self, key: &str) -> Result<IndexMap<String, Vec<String>>> {
        let mut out = IndexMap::new();
        if let Some(map) = self.object(key)? {
            for (name, value) in map {
                let items = match value {
                    Value::Array(items) => items.iter().filter_map(scalar_text).collect(),
                    other => scalar_text(other).into_iter().collect(),
                };
                out.insert(name.clone(), items);
            }
        }
        Ok(out)
    }

    /// Notes, at `info`, a key this core reads past when it asks for something, for the load report.
    pub fn ignore(&mut self, key: &str, why: &str) {
        if self.lookup(key).is_some_and(crate::raw::asks_for_something) {
            self.note(Kind::Info("not_applied"), key, why.to_string());
        }
    }

    /// Like [`Fields::ignore`] for a switch whose `false` is the behaviour this core already has.
    pub fn ignore_switch(&mut self, key: &str, why: &str) {
        if self.lookup(key) != Some(&Value::Bool(false)) {
            self.ignore(key, why);
        }
    }

    /// Notes, at `info`, a value this core skipped, for the load report.
    pub fn note_skipped(&mut self, key: &str, why: &str) {
        self.note(Kind::Info("not_applied"), key, why.to_string());
    }

    /// Like [`Fields::note_skipped`] for a value whose skipping changes what the profile asks for.
    pub fn warn_skipped(&mut self, cause: Cause, key: &str, why: &str) {
        self.note(Kind::Warn(cause), key, why.to_string());
    }

    fn note(&self, kind: Kind, key: &str, why: String) {
        self.ignored.borrow_mut().push(Ignored {
            kind,
            key: self.name(key),
            why,
        });
    }

    pub(crate) fn note_unknown(&self, known: impl Fn(&str) -> bool) {
        for (key, field) in self.folded.iter().flatten() {
            if !field.read.get() && !known(key) {
                self.note(
                    Kind::Info("unknown_key"),
                    field.original,
                    "unknown key".into(),
                );
            }
        }
    }

    pub fn take_ignored(&mut self) -> Vec<Ignored> {
        std::mem::take(&mut *self.ignored.borrow_mut())
    }

    pub fn finish(self) -> Result<()> {
        self.unset()
    }

    /// The `finish` error for the fields required so far, for a caller that may stop
    /// before it finishes.
    pub fn unset(&self) -> Result<()> {
        if self.missing.is_empty() {
            return Ok(());
        }
        let mut missing = self.missing.clone();
        missing.sort();
        Err(ConfigError::new(format!(
            "'{}' has unset fields: {}",
            self.path,
            missing.join(", ")
        )))
    }
}

pub fn value_to_strings(value: &Value) -> Vec<String> {
    match value {
        Value::Array(items) => items.iter().filter_map(scalar_text).collect(),
        other => scalar_text(other).into_iter().collect(),
    }
}
