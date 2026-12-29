//! The values of `xhttp-config` and `xhttp-opts` that `concord-config` and `concord-transport`
//! both read (mihomo `transport/xhttp/config.go`).

/// A range that is neither `n` nor `min-max` with `min` at most `max`, as written, or one
/// that must reach above zero and does not.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum InvalidRange {
    Malformed(String),
    Zero,
}

impl std::fmt::Display for InvalidRange {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Malformed(text) => write!(f, "invalid range: {text}"),
            Self::Zero => f.write_str("must be greater than zero"),
        }
    }
}

impl std::error::Error for InvalidRange {}

/// An inclusive range written `n` or `min-max`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Range {
    min: usize,
    max: usize,
}

impl Range {
    /// `min..=max`, or `min` alone where `max` is below it.
    pub const fn new(min: usize, max: usize) -> Self {
        let max = if max < min { min } else { max };
        Range { min, max }
    }

    pub const fn min(self) -> usize {
        self.min
    }

    pub const fn max(self) -> usize {
        self.max
    }

    pub const fn fixed(value: usize) -> Self {
        Range::new(value, value)
    }

    /// The range `text` writes, or `fallback` where it is blank.
    pub fn parse(text: &str, fallback: Range) -> Result<Range, InvalidRange> {
        let trimmed = text.trim();
        if trimmed.is_empty() {
            return Ok(fallback);
        }
        let invalid = || InvalidRange::Malformed(text.to_string());
        let number = |s: &str| s.trim().parse::<usize>().map_err(|_| invalid());
        let (min, max) = match trimmed.split_once('-') {
            None => {
                let value = number(trimmed)?;
                (value, value)
            }
            Some((min, max)) => (number(min)?, number(max)?),
        };
        if max < min {
            return Err(invalid());
        }
        Ok(Range { min, max })
    }
}

/// A [`Range`] whose upper end is above zero, as a limit or an interval must be.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NonZeroRange(Range);

impl NonZeroRange {
    pub const fn new(range: Range) -> Option<Self> {
        if range.max == 0 {
            None
        } else {
            Some(NonZeroRange(range))
        }
    }

    pub fn parse(text: &str, fallback: Range) -> Result<Self, InvalidRange> {
        Self::new(Range::parse(text, fallback)?).ok_or(InvalidRange::Zero)
    }
}

impl std::ops::Deref for NonZeroRange {
    type Target = Range;

    fn deref(&self) -> &Range {
        &self.0
    }
}

pub const X_PADDING_BYTES: Range = Range::new(100, 1000);
pub const SC_MAX_EACH_POST_BYTES: Range = Range::fixed(1_000_000);

/// The `mode` of either side; a listener reads `Auto` as every mode.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum XhttpMode {
    #[default]
    Auto,
    StreamUp,
    StreamOne,
    PacketUp,
}

impl XhttpMode {
    pub fn parse(text: &str) -> Option<Self> {
        Some(match text {
            "" | "auto" => Self::Auto,
            "stream-up" => Self::StreamUp,
            "stream-one" => Self::StreamOne,
            "packet-up" => Self::PacketUp,
            _ => return None,
        })
    }

    pub fn allow_stream_one(self) -> bool {
        matches!(self, Self::Auto | Self::StreamOne | Self::StreamUp)
    }

    pub fn allow_session_download(self) -> bool {
        matches!(self, Self::Auto | Self::StreamUp | Self::PacketUp)
    }

    pub fn allow_stream_up_upload(self) -> bool {
        matches!(self, Self::Auto | Self::StreamUp)
    }

    pub fn allow_packet_up_upload(self) -> bool {
        matches!(self, Self::Auto | Self::PacketUp)
    }
}

/// One xhttp server listener (`listener/inbound/vless.go` `XHTTPConfig`). Empty placements
/// and keys take their defaults when the server is built.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct XhttpServerOptions {
    pub path: String,
    pub host: String,
    pub mode: XhttpMode,
    pub x_padding_bytes: Range,
    pub x_padding_obfs_mode: bool,
    pub x_padding_key: String,
    pub x_padding_header: String,
    pub x_padding_placement: String,
    pub x_padding_method: String,
    pub session_placement: String,
    pub session_key: String,
    pub seq_placement: String,
    pub seq_key: String,
    pub uplink_data_placement: String,
    pub uplink_data_key: String,
    pub no_sse_header: bool,
    pub sc_stream_up_server_secs: Range,
    pub sc_max_buffered_posts: NonZeroRange,
    pub sc_max_each_post_bytes: NonZeroRange,
}

impl Default for XhttpServerOptions {
    fn default() -> Self {
        XhttpServerOptions {
            path: String::new(),
            host: String::new(),
            mode: XhttpMode::Auto,
            x_padding_bytes: X_PADDING_BYTES,
            x_padding_obfs_mode: false,
            x_padding_key: String::new(),
            x_padding_header: String::new(),
            x_padding_placement: String::new(),
            x_padding_method: String::new(),
            session_placement: String::new(),
            session_key: String::new(),
            seq_placement: String::new(),
            seq_key: String::new(),
            uplink_data_placement: String::new(),
            uplink_data_key: String::new(),
            no_sse_header: false,
            sc_stream_up_server_secs: Range::new(20, 80),
            sc_max_buffered_posts: NonZeroRange(Range::fixed(30)),
            sc_max_each_post_bytes: NonZeroRange(SC_MAX_EACH_POST_BYTES),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ranges_parse_like_go() {
        let zero = Range::fixed(0);
        assert_eq!(Range::parse("", X_PADDING_BYTES), Ok(X_PADDING_BYTES));
        assert_eq!(Range::parse("5", zero), Ok(Range::fixed(5)));
        assert_eq!(Range::parse(" 2 - 4 ", zero), Ok(Range::new(2, 4)));
        for bad in ["4-2", "a", "1-2-3", "-1"] {
            assert!(Range::parse(bad, zero).is_err(), "{bad}");
        }
        assert_eq!(
            Range::parse(" 4-2 ", zero),
            Err(InvalidRange::Malformed(" 4-2 ".into()))
        );
        assert_eq!(NonZeroRange::new(zero), None);
        assert!(NonZeroRange::new(Range::new(0, 1)).is_some());
        assert_eq!(
            NonZeroRange::parse("0", X_PADDING_BYTES),
            Err(InvalidRange::Zero)
        );
    }
}
