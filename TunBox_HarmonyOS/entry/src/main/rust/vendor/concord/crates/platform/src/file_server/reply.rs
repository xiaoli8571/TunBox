use std::io;
use std::time::SystemTime;

use bytes::{Bytes, BytesMut};
use http::header::{self, HeaderName};
use http::{HeaderMap, HeaderValue, StatusCode};
use time::OffsetDateTime;
use time::format_description::FormatItem;
use time::macros::format_description;
use tokio::io::AsyncReadExt;

/// The buffer Go's `io.CopyN` moves a file through.
const CHUNK: usize = 32 * 1024;

pub(super) const HTTP_DATE: &[FormatItem<'static>] = format_description!(
    "[weekday repr:short], [day] [month repr:short] [year] [hour]:[minute]:[second] GMT"
);

pub fn http_date(time: SystemTime) -> Option<String> {
    OffsetDateTime::from(time).format(HTTP_DATE).ok()
}

/// A response as a handler decides it, before a transport frames it.
pub struct Reply {
    pub status: StatusCode,
    pub headers: HeaderMap,
    pub body: Body,
}

pub enum Body {
    Empty,
    Bytes(Bytes),
    File(FileBody),
}

pub struct FileBody {
    file: tokio::fs::File,
    remaining: u64,
}

impl FileBody {
    pub(super) fn new(file: tokio::fs::File, length: u64) -> Self {
        FileBody {
            file,
            remaining: length,
        }
    }

    /// The next part of the body; `None` once its length is read or the file ends before it.
    pub async fn chunk(&mut self) -> io::Result<Option<Bytes>> {
        let want = usize::try_from(self.remaining).unwrap_or(CHUNK).min(CHUNK);
        if want == 0 {
            return Ok(None);
        }
        let mut chunk = BytesMut::zeroed(want);
        let read = self.file.read(&mut chunk).await?;
        if read == 0 {
            return Ok(None);
        }
        chunk.truncate(read);
        self.remaining -= read as u64;
        Ok(Some(chunk.freeze()))
    }
}

impl Reply {
    pub fn new(status: StatusCode) -> Self {
        Reply {
            status,
            headers: HeaderMap::new(),
            body: Body::Empty,
        }
    }

    /// Go's `http.Error`.
    pub fn error(status: StatusCode, text: &str) -> Self {
        Reply::new(status)
            .header(header::CONTENT_TYPE, "text/plain; charset=utf-8")
            .header(header::X_CONTENT_TYPE_OPTIONS, "nosniff")
            .body(Body::Bytes(Bytes::from(format!("{text}\n"))))
    }

    pub fn header(mut self, name: HeaderName, value: &str) -> Self {
        if let Ok(value) = HeaderValue::from_str(value) {
            self.headers.insert(name, value);
        }
        self
    }

    pub fn body(mut self, body: Body) -> Self {
        self.body = body;
        self
    }

    pub(super) fn last_modified(self, modified: Option<SystemTime>) -> Self {
        match modified.and_then(http_date) {
            Some(date) => self.header(header::LAST_MODIFIED, &date),
            None => self,
        }
    }
}
