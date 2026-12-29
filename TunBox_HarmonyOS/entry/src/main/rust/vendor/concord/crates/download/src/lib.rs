#![deny(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

mod error;
mod fetch;
pub mod http;

pub use error::{FetchError, FetchErrorKind};
pub use fetch::{FetchHead, FetchRequest, Fetcher, Spilled, SpilledReader, download_spilled};
