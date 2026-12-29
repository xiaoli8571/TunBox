use std::borrow::Cow;

/// Go's `strings.ToLower`, which mihomo lowers names and patterns with: a rune at a time, so a
/// final capital sigma has no form of its own and `İ` becomes a plain `i`.
pub fn lowercase(text: &str) -> Cow<'_, str> {
    if text
        .bytes()
        .all(|byte| byte.is_ascii() && !byte.is_ascii_uppercase())
    {
        return Cow::Borrowed(text);
    }
    if text.is_ascii() {
        return Cow::Owned(text.to_ascii_lowercase());
    }
    Cow::Owned(
        text.chars()
            .flat_map(|c| match c {
                '\u{130}' => 'i'.to_lowercase(),
                c => c.to_lowercase(),
            })
            .collect(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lowercasing_is_a_rune_at_a_time() {
        assert_eq!(lowercase("ΟΔΟΣ"), "οδοσ");
        assert_eq!(lowercase("İSTANBUL"), "istanbul");
        assert!(matches!(lowercase("a.com"), Cow::Borrowed(_)));
    }
}
