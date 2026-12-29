//! The regex records of one `GeoSite.dat` category.

use regex::Regex;
use regex_syntax::hir::{Hir, HirKind, Look};

#[derive(Debug, Default)]
pub(crate) struct SiteRegexes(Vec<SiteRegex>);

/// A pattern with what a name must hold for it to match, each cheaper to test than a search.
#[derive(Debug)]
struct SiteRegex {
    regex: Regex,
    suffix: Box<[u8]>,
    pairs: u64,
}

impl SiteRegexes {
    pub(crate) fn push(&mut self, pattern: &str) -> Result<(), regex::Error> {
        self.0.push(SiteRegex::new(pattern)?);
        Ok(())
    }

    pub(crate) fn is_match(&self, host: &str) -> bool {
        let mut held = None;
        self.0.iter().any(|site| {
            host.as_bytes().ends_with(&site.suffix)
                && (site.pairs == 0
                    || site.pairs & !*held.get_or_insert_with(|| pairs(host.as_bytes())) == 0)
                && site.regex.is_match(host)
        })
    }
}

impl SiteRegex {
    /// Takes the pattern, not a built `Regex`: what a name must hold is read with the default
    /// syntax options, so the search has to be built with them too.
    fn new(pattern: &str) -> Result<SiteRegex, regex::Error> {
        let regex = Regex::new(pattern)?;
        let hir = regex_syntax::parse(pattern).ok();
        let parts = hir.as_ref().map_or(&[][..], |hir| match hir.kind() {
            HirKind::Concat(parts) => parts.as_slice(),
            _ => std::slice::from_ref(hir),
        });
        let suffix = match parts {
            [.., last, end] if matches!(end.kind(), HirKind::Look(Look::End)) => literal(last),
            _ => None,
        };
        Ok(SiteRegex {
            suffix: suffix.unwrap_or_default().into(),
            // Every match runs through each part of a concatenation, so it holds each literal.
            pairs: parts
                .iter()
                .filter_map(literal)
                .fold(0, |mask, literal| mask | pairs(literal)),
            regex,
        })
    }
}

fn literal(hir: &Hir) -> Option<&[u8]> {
    match hir.kind() {
        HirKind::Literal(literal) => Some(&literal.0),
        _ => None,
    }
}

/// One bit for each adjacent byte pair, shared between pairs that collide.
fn pairs(bytes: &[u8]) -> u64 {
    bytes.windows(2).fold(0, |mask, pair| {
        let key = pair
            .iter()
            .fold(0u32, |key, &byte| key * 31 + u32::from(byte));
        mask | 1 << (key % u64::BITS)
    })
}

#[cfg(test)]
mod tests;
