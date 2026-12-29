//! `GeoSite.dat`: a v2ray protobuf list, read one category at a time.

use std::io::{self, BufReader, Read, Seek, SeekFrom};

use aho_corasick::AhoCorasick;
use concord_common::budget::{BudgetExceeded, check_slice_len};
use prost::Message as _;

use super::regexes::SiteRegexes;
use crate::domain_set::{DomainSet, DomainSetBuilder};

#[derive(Debug, thiserror::Error)]
pub enum DatError {
    #[error("failed to read bytes")]
    Read(#[source] io::Error),
    #[error("failed to read expected length of bytes")]
    ShortRead(#[source] io::Error),
    #[error("invalid geodata file")]
    Invalid,
    #[error("invalid geodata varint length")]
    InvalidVarint,
    #[error("code not found")]
    CodeNotFound,
    #[error("unsupported domain type {0}")]
    UnsupportedDomainType(i32),
    #[error("{0}")]
    Budget(
        #[source]
        #[from]
        BudgetExceeded,
    ),
    #[error("{category} record {record}: invalid {field}: {reason}")]
    Record {
        category: String,
        record: usize,
        field: &'static str,
        reason: String,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum MatchPolarity {
    Positive,
    Negated,
}

#[derive(Clone, PartialEq, prost::Message)]
struct Attribute {
    #[prost(string, tag = "1")]
    key: String,
}

#[derive(Clone, PartialEq, prost::Message)]
struct Domain {
    #[prost(int32, tag = "1")]
    kind: i32,
    #[prost(string, tag = "2")]
    value: String,
    #[prost(message, repeated, tag = "3")]
    attribute: Vec<Attribute>,
}

#[derive(Clone, PartialEq, prost::Message)]
struct GeoSiteEntry {
    #[prost(string, tag = "1")]
    country_code: String,
    #[prost(message, repeated, tag = "2")]
    domain: Vec<Domain>,
}

const KIND_PLAIN: i32 = 0;
const KIND_REGEX: i32 = 1;
const KIND_DOMAIN: i32 = 2;
const KIND_FULL: i32 = 3;
const READ_BUFFER: usize = 16 * 1024;

/// Streams past the other categories and reads only the wanted one into memory.
pub(crate) fn load_site_file<R: Read + Seek>(
    file: R,
    code: &str,
    attrs: &[String],
    polarity: MatchPolarity,
    limit: u64,
) -> Result<SiteMatcher, DatError> {
    let mut acc = SiteAccumulator::new(attrs, polarity);
    for (index, domain) in read_entry(file, code, limit)?
        .domain
        .into_iter()
        .enumerate()
    {
        acc.push(code, index + 1, domain)?;
    }
    Ok(acc.finish())
}

/// Validates that `code` exists and its domain records decode within `limit`, without mapping or
/// loading the entire database onto the heap.
pub(crate) fn validate_site_reader<R: Read + Seek>(
    reader: R,
    code: &str,
    limit: u64,
) -> Result<(), DatError> {
    for domain in read_entry(reader, code, limit)?.domain {
        if !matches!(
            domain.kind,
            KIND_PLAIN | KIND_REGEX | KIND_DOMAIN | KIND_FULL
        ) {
            return Err(DatError::UnsupportedDomainType(domain.kind));
        }
    }
    Ok(())
}

fn read_entry<R: Read + Seek>(reader: R, code: &str, limit: u64) -> Result<GeoSiteEntry, DatError> {
    let mut reader = BufReader::with_capacity(READ_BUFFER, reader);
    let start = reader.stream_position().map_err(DatError::Read)?;
    let end = reader.seek(SeekFrom::End(0)).map_err(DatError::Read)?;
    let total = end.saturating_sub(start);
    if total > limit {
        return Err(DatError::Budget(BudgetExceeded {
            limit,
            attempted: total,
        }));
    }
    reader
        .seek(SeekFrom::Start(start))
        .map_err(DatError::Read)?;
    let wanted_code = code.to_lowercase();
    // Counted here: `stream_position` is a seek system call for every category passed over.
    let mut position = start;
    loop {
        let mut tag = [0u8; 1];
        match reader.read(&mut tag) {
            Ok(0) => return Err(DatError::CodeNotFound),
            Ok(_) => {}
            Err(err) => return Err(DatError::Read(err)),
        }
        if tag[0] != 10 {
            return Err(DatError::Invalid);
        }
        let (length, length_bytes) = read_varint(&mut reader)?;
        let entry_pos = position + 1 + length_bytes as u64;
        if length > end.saturating_sub(entry_pos) {
            return Err(DatError::Invalid);
        }
        position = entry_pos + length;
        let mut inner_tag = [0u8; 1];
        reader
            .read_exact(&mut inner_tag)
            .map_err(DatError::ShortRead)?;
        if inner_tag[0] != 10 {
            return Err(DatError::Invalid);
        }
        let (code_len, code_len_bytes) = read_varint(&mut reader)?;
        let prefix = 1u64
            .checked_add(code_len_bytes as u64)
            .and_then(|n| n.checked_add(code_len))
            .ok_or(DatError::Invalid)?;
        let rest = length.checked_sub(prefix).ok_or(DatError::Invalid)?;
        let mut name = vec![0u8; check_slice_len(code_len, limit)?];
        reader.read_exact(&mut name).map_err(DatError::ShortRead)?;
        if String::from_utf8_lossy(&name).to_lowercase() == wanted_code {
            reader
                .seek(SeekFrom::Start(entry_pos))
                .map_err(DatError::Read)?;
            let mut body = Vec::new();
            (&mut reader)
                .take(length)
                .read_to_end(&mut body)
                .map_err(DatError::ShortRead)?;
            // A prefix that ends between fields would decode as the whole category.
            if body.len() as u64 != length {
                return Err(DatError::ShortRead(io::ErrorKind::UnexpectedEof.into()));
            }
            return GeoSiteEntry::decode(body.as_slice()).map_err(|_| DatError::Invalid);
        }
        reader
            .seek_relative(i64::try_from(rest).map_err(|_| DatError::Invalid)?)
            .map_err(DatError::Read)?;
    }
}

fn read_varint<R: Read>(reader: &mut R) -> Result<(u64, usize), DatError> {
    let mut buf = [0u8; 10];
    for (idx, slot) in buf.iter_mut().enumerate() {
        reader
            .read_exact(std::slice::from_mut(slot))
            .map_err(DatError::ShortRead)?;
        if *slot < 0x80 {
            let mut read = buf.get(..=idx).unwrap_or_default();
            let value =
                prost::encoding::decode_varint(&mut read).map_err(|_| DatError::InvalidVarint)?;
            return Ok((value, idx + 1));
        }
    }
    Err(DatError::InvalidVarint)
}

#[cfg(test)]
fn write_varint(out: &mut Vec<u8>, mut value: u64) {
    while value >= 128 {
        out.push((value & 0x7f) as u8 | 0x80);
        value >>= 7;
    }
    out.push(value as u8);
}

struct SiteAccumulator<'a> {
    attrs: &'a [String],
    polarity: MatchPolarity,
    builder: DomainSetBuilder,
    plain: Vec<Box<str>>,
    regexes: SiteRegexes,
    count: usize,
}

impl<'a> SiteAccumulator<'a> {
    fn new(attrs: &'a [String], polarity: MatchPolarity) -> Self {
        SiteAccumulator {
            attrs,
            polarity,
            builder: DomainSetBuilder::new(),
            plain: Vec::new(),
            regexes: SiteRegexes::default(),
            count: 0,
        }
    }

    fn push(&mut self, category: &str, record: usize, domain: Domain) -> Result<(), DatError> {
        if !self.attrs.iter().all(|want| {
            domain
                .attribute
                .iter()
                .any(|have| have.key.to_lowercase() == *want)
        }) {
            return Ok(());
        }
        self.count += 1;
        let invalid = |field, reason| DatError::Record {
            category: category.to_owned(),
            record,
            field,
            reason,
        };
        match domain.kind {
            KIND_PLAIN => self.plain.push(domain.value.into_boxed_str()),
            KIND_REGEX => self
                .regexes
                .push(&domain.value)
                .map_err(|err| invalid("Regex", format!("{:?}: {err}", domain.value)))?,
            KIND_DOMAIN => self
                .builder
                .insert(&["+.", &domain.value].concat())
                .map_err(|err| invalid("Domain", format!("{:?}: {}", domain.value, err.reason)))?,
            KIND_FULL => self
                .builder
                .insert(&domain.value)
                .map_err(|err| invalid("Full", format!("{:?}: {}", domain.value, err.reason)))?,
            other => return Err(DatError::UnsupportedDomainType(other)),
        }
        Ok(())
    }

    fn finish(self) -> SiteMatcher {
        let plain_index = (self.plain.len() > 8)
            .then(|| AhoCorasick::new(self.plain.iter().map(|p| p.as_bytes())).ok())
            .flatten();
        let plain_bytes = self.plain.capacity() * size_of::<Box<str>>()
            + self.plain.iter().map(|s| s.len()).sum::<usize>();
        SiteMatcher {
            plain_bytes,
            set: self.builder.build(),
            plain: self.plain,
            plain_index,
            regexes: self.regexes,
            count: self.count,
            polarity: self.polarity,
        }
    }
}

/// One category of `GeoSite.dat`, ready to match host names.
#[derive(Debug)]
pub struct SiteMatcher {
    plain_bytes: usize,
    set: Option<DomainSet>,
    plain: Vec<Box<str>>,
    plain_index: Option<AhoCorasick>,
    regexes: SiteRegexes,
    count: usize,
    polarity: MatchPolarity,
}

impl SiteMatcher {
    pub(super) fn heap_bytes(&self) -> usize {
        self.set.as_ref().map_or(0, DomainSet::heap_bytes)
            + self.plain_bytes
            + self
                .plain_index
                .as_ref()
                .map_or(0, AhoCorasick::memory_usage)
    }

    pub fn matches(&self, host: &str) -> bool {
        if host.is_empty() {
            return false;
        }
        match self.polarity {
            MatchPolarity::Positive => self.raw_match(host),
            MatchPolarity::Negated => !self.raw_match(host),
        }
    }

    fn raw_match(&self, host: &str) -> bool {
        if self.set.as_ref().is_some_and(|set| set.has(host)) {
            return true;
        }
        let plain = match &self.plain_index {
            Some(index) => index.is_match(host),
            None => self.plain.iter().any(|p| host.contains(&**p)),
        };
        plain || self.regexes.is_match(host)
    }

    pub fn count(&self) -> usize {
        self.count
    }
}

#[cfg(test)]
pub(crate) mod testing {
    use super::*;

    pub(crate) fn site(code: &str, domains: &[(i32, &str, &[&str])]) -> Vec<u8> {
        let entry = GeoSiteEntry {
            country_code: code.to_uppercase(),
            domain: domains
                .iter()
                .map(|(kind, value, attrs)| Domain {
                    kind: *kind,
                    value: (*value).to_string(),
                    attribute: attrs
                        .iter()
                        .map(|key| Attribute {
                            key: (*key).to_string(),
                        })
                        .collect(),
                })
                .collect(),
        };
        let body = entry.encode_to_vec();
        let mut out = vec![10];
        write_varint(&mut out, body.len() as u64);
        out.extend_from_slice(&body);
        out
    }

    pub(crate) fn regexes_by_category(mut database: &[u8]) -> Vec<(String, Vec<String>)> {
        let mut categories = Vec::new();
        while let Some((&tag, mut rest)) = database.split_first() {
            assert_eq!(tag, 10);
            let (length, _) = read_varint(&mut rest).unwrap();
            let (body, next) = rest.split_at(usize::try_from(length).unwrap());
            database = next;
            let entry = GeoSiteEntry::decode(body).unwrap();
            let patterns: Vec<String> = entry
                .domain
                .into_iter()
                .filter(|domain| domain.kind == KIND_REGEX)
                .map(|domain| domain.value)
                .collect();
            if !patterns.is_empty() {
                categories.push((entry.country_code, patterns));
            }
        }
        categories
    }
}

#[cfg(test)]
mod tests {
    use std::fs::File;
    use std::io::Cursor;

    use super::testing::site;
    use super::*;

    #[test]
    fn a_category_cut_short_after_it_was_measured_is_an_error() {
        struct Shrunk(Cursor<Vec<u8>>, u64);
        impl Read for Shrunk {
            fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                self.0.read(buf)
            }
        }
        impl Seek for Shrunk {
            fn seek(&mut self, to: SeekFrom) -> io::Result<u64> {
                match to {
                    SeekFrom::End(0) => Ok(self.1),
                    to => self.0.seek(to),
                }
            }
        }
        let mut data = site("cn", &[(KIND_FULL, "a.cn", &[]), (KIND_FULL, "b.cn", &[])]);
        let measured = data.len() as u64;
        // The second domain's field: tag, length, type and value.
        data.truncate(data.len() - 10);
        let result = validate_site_reader(Shrunk(Cursor::new(data), measured), "cn", 4096);
        assert!(matches!(result, Err(DatError::ShortRead(_))), "{result:?}");
    }

    #[test]
    fn a_record_that_cannot_be_built_names_its_location_and_value() {
        for (kind, field, value, reason) in [
            (KIND_REGEX, "Regex", "hunter2(", "unclosed group"),
            (
                KIND_DOMAIN,
                "Domain",
                "hunter2.",
                "trailing dot is not allowed",
            ),
            (KIND_FULL, "Full", "hunter2.", "trailing dot is not allowed"),
        ] {
            let domain = Domain {
                kind,
                value: value.to_owned(),
                attribute: Vec::new(),
            };
            let err = SiteAccumulator::new(&[], MatchPolarity::Positive)
                .push("cn", 3, domain)
                .unwrap_err();
            let text = err.to_string();
            assert!(
                text.starts_with(&format!("cn record 3: invalid {field}: {value:?}: ")),
                "{text}"
            );
            assert!(text.contains(reason), "{text}");
        }
    }

    #[test]
    fn load_site_streams_past_other_categories_and_enforces_limit() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("GeoSite.dat");
        let mut data = site("cn", &[(KIND_DOMAIN, "baidu.com", &[])]);
        data.extend(site("google", &[(KIND_FULL, "www.google.com", &[])]));
        data.extend(site("ads", &[(KIND_PLAIN, "adservice", &["ads"])]));
        std::fs::write(&path, &data).unwrap();
        let matcher = load_site_file(
            File::open(&path).unwrap(),
            "GOOGLE",
            &[],
            MatchPolarity::Positive,
            4096,
        )
        .unwrap();
        assert_eq!(matcher.count(), 1);
        assert!(matcher.matches("www.google.com") && !matcher.matches("a.www.google.com"));
        assert!(matches!(
            load_site_file(
                File::open(&path).unwrap(),
                "nope",
                &[],
                MatchPolarity::Positive,
                4096,
            ),
            Err(DatError::CodeNotFound)
        ));
        let load_err = load_site_file(
            File::open(&path).unwrap(),
            "cn",
            &[],
            MatchPolarity::Positive,
            8,
        )
        .unwrap_err();
        assert!(
            matches!(load_err, DatError::Budget(BudgetExceeded { limit: 8, .. })),
            "{load_err}"
        );
        let err = validate_site_reader(File::open(&path).unwrap(), "cn", 8).unwrap_err();
        assert!(
            matches!(err, DatError::Budget(BudgetExceeded { limit: 8, .. })),
            "{err}"
        );
        validate_site_reader(File::open(&path).unwrap(), "cn", 4096).unwrap();
    }

    #[test]
    fn site_matcher_group_semantics_via_streaming_loader() {
        let bytes = site(
            "x",
            &[
                (KIND_DOMAIN, "baidu.com", &[]),
                (KIND_FULL, "exact.example", &[]),
                (KIND_PLAIN, "adservice", &[]),
                (KIND_REGEX, r"^ad[0-9]+\.net$", &[]),
            ],
        );
        let matcher =
            load_site_file(Cursor::new(&bytes), "x", &[], MatchPolarity::Positive, 4096).unwrap();
        assert!(matcher.matches("baidu.com") && matcher.matches("www.baidu.com"));
        assert!(matcher.matches("exact.example") && !matcher.matches("a.exact.example"));
        assert!(matcher.matches("my-adservice-1.org"));
        assert!(matcher.matches("ad42.net") && !matcher.matches("bad42.net"));
        assert!(!matcher.matches("") && !matcher.matches("google.com"));
        let negated =
            load_site_file(Cursor::new(&bytes), "x", &[], MatchPolarity::Negated, 4096).unwrap();
        assert!(negated.matches("google.com") && !negated.matches("baidu.com"));
        assert!(!negated.matches(""));
    }

    #[test]
    fn attributes_filter_the_category_via_streaming_loader() {
        let bytes = site(
            "x",
            &[
                (KIND_DOMAIN, "a.com", &["ads"]),
                (KIND_DOMAIN, "b.com", &["cn"]),
                (KIND_DOMAIN, "c.com", &["ads", "cn"]),
            ],
        );
        let matcher = load_site_file(
            Cursor::new(&bytes),
            "x",
            &["ads".to_string(), "cn".to_string()],
            MatchPolarity::Positive,
            4096,
        )
        .unwrap();
        assert!(matcher.matches("c.com") && !matcher.matches("a.com") && !matcher.matches("b.com"));
        assert_eq!(matcher.count(), 1);
    }

    #[test]
    fn find_entry_rejects_lengths_past_stream_end() {
        let mut oversized_entry = vec![10];
        write_varint(&mut oversized_entry, 1 << 40);
        oversized_entry.extend_from_slice(&[10, 2, b'c', b'n']);
        assert!(matches!(
            validate_site_reader(Cursor::new(oversized_entry), "cn", 4096),
            Err(DatError::Invalid)
        ));

        let mut oversized_code = vec![10, 4, 10];
        write_varint(&mut oversized_code, 999);
        oversized_code.extend_from_slice(b"cn");
        assert!(matches!(
            validate_site_reader(Cursor::new(oversized_code), "cn", 4096),
            Err(DatError::Invalid)
        ));
    }
}
