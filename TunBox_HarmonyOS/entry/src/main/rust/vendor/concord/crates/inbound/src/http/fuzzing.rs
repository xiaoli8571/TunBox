//! The HTTP inbound's reads of a message head and body, as the `inbound_head` target drives
//! them.

use bytes::BytesMut;

use super::body::{CopyError, MessageFraming, copy_body, request_framing, response_framing};
use super::head::{MAX_RESPONSE_HEAD, read_request_head, read_response_head_bounded};
use crate::fuzzing::Client;

/// Reads a request head and copies its body. Returns what it read, with the body decoded, and
/// how many bytes the message took, or none when reading failed.
pub(crate) async fn request(client: &mut Client<'_>) -> (String, usize) {
    let mut buf = BytesMut::new();
    let head = match read_request_head(client, &mut buf).await {
        Ok(Some(head)) => head,
        Ok(None) => return ("closed".to_owned(), 0),
        Err(err) => return (format!("{:?}", err.kind()), 0),
    };
    let framing = request_framing(head.minor, &head.method, &head.headers);
    let (body, taken) = body(client, &mut buf, framing.as_ref().ok()).await;
    (format!("{head:?} {framing:?} {body}"), taken)
}

/// Reads a response head, to a HEAD request when `head`, and copies its body.
pub(crate) async fn response(client: &mut Client<'_>, head: bool) -> (String, usize) {
    let mut buf = BytesMut::new();
    let read = read_response_head_bounded(client, &mut buf, MAX_RESPONSE_HEAD).await;
    let (response, _) = match read {
        Ok(Some(read)) => read,
        Ok(None) => return ("closed".to_owned(), 0),
        Err(err) => return (format!("{:?}", err.kind()), 0),
    };
    let method = if head { "HEAD" } else { "GET" };
    let framing = response_framing(response.minor, method, response.status, &response.headers);
    let (body, taken) = body(client, &mut buf, framing.as_ref().ok()).await;
    (format!("{response:?} {framing:?} {body}"), taken)
}

async fn body(
    client: &mut Client<'_>,
    buf: &mut BytesMut,
    framing: Option<&MessageFraming>,
) -> (String, usize) {
    let Some(framing) = framing else {
        return (String::new(), 0);
    };
    let mut out = Vec::new();
    let copied = copy_body(framing.clone(), client, buf, &mut out).await;
    let taken = client.sent.read().saturating_sub(buf.len());
    let body = if matches!(framing, MessageFraming::Chunked(_)) {
        let decoded = dechunk(&out);
        assert!(
            decoded.is_some() || copied.is_err(),
            "copied a chunked body that is not chunked: {out:?}"
        );
        format!("{decoded:?}")
    } else {
        format!("{out:?}")
    };
    match copied {
        Ok(()) => (body, taken),
        Err(CopyError::Source(err) | CopyError::Sink(err)) => {
            (format!("{body} {:?}", err.kind()), 0)
        }
    }
}

/// The data and trailer section of a chunked body, however it was cut into chunks; a body cut
/// short keeps what its whole chunks carry.
fn dechunk(mut out: &[u8]) -> Option<(Vec<u8>, Vec<u8>)> {
    let mut data = Vec::new();
    loop {
        let Some(line_end) = out.windows(2).position(|pair| pair == b"\r\n") else {
            return out.is_empty().then_some((data, Vec::new()));
        };
        let line = std::str::from_utf8(out.get(..line_end)?).ok()?;
        let size = usize::from_str_radix(line, 16).ok()?;
        out = out.get(line_end + 2..)?;
        if size == 0 {
            return Some((data, out.to_vec()));
        }
        let (chunk, rest) = out.split_at_checked(size)?;
        data.extend_from_slice(chunk);
        out = rest.strip_prefix(b"\r\n")?;
    }
}
