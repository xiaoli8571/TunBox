//! Byte-level string matching shared by the rule kinds.

pub(crate) fn equal_fold(a: &str, b: &str) -> bool {
    if a.is_ascii() && b.is_ascii() {
        return a.eq_ignore_ascii_case(b);
    }
    a.chars()
        .flat_map(char::to_lowercase)
        .eq(b.chars().flat_map(char::to_lowercase))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn equal_fold_handles_non_ascii() {
        assert!(equal_fold("Curl", "cURL"));
        assert!(equal_fold("Ünï", "üNÏ"));
        assert!(!equal_fold("a", "b"));
    }
}
