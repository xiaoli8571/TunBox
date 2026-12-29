use concord_common::xhttp::{InvalidRange, NonZeroRange, Range, XhttpMode};

use super::super::XhttpServer;
use super::{R, skip};
use crate::lenient::Fields;

pub(super) fn xhttp(f: &mut Fields<'_>) -> R<Option<XhttpServer>> {
    let Some(mut o) = f.sub("xhttp-config")? else {
        return Ok(None);
    };
    let path = o.string("path")?;
    let host = o.string("host")?;
    let mode = o.string("mode")?;
    let x_padding_bytes = o.string("x-padding-bytes")?;
    let x_padding_obfs_mode = o.boolean("x-padding-obfs-mode")?;
    let x_padding_key = o.string("x-padding-key")?;
    let x_padding_header = o.string("x-padding-header")?;
    let x_padding_placement = o.string("x-padding-placement")?;
    let x_padding_method = o.string("x-padding-method")?;
    // Client settings mihomo's listener takes and never reads.
    o.string("uplink-http-method")?;
    let session_placement = o.string("session-placement")?;
    let session_key = o.string("session-key")?;
    let seq_placement = o.string("seq-placement")?;
    let seq_key = o.string("seq-key")?;
    let uplink_data_placement = o.string("uplink-data-placement")?;
    let uplink_data_key = o.string("uplink-data-key")?;
    o.string("uplink-chunk-size")?;
    let no_sse_header = o.boolean("no-sse-header")?;
    let sc_stream_up_server_secs = o.string("sc-stream-up-server-secs")?;
    let sc_max_buffered_posts = o.string("sc-max-buffered-posts")?;
    let sc_max_each_post_bytes = o.string("sc-max-each-post-bytes")?;
    o.finish()?;
    let Some(server_mode) = XhttpMode::parse(&mode) else {
        return skip("unsupported xhttp mode");
    };
    if path.is_empty() && host.is_empty() && mode.is_empty() {
        return Ok(None);
    }
    let fallback = XhttpServer::default();
    Ok(Some(XhttpServer {
        path,
        host,
        mode: server_mode,
        x_padding_bytes: range(
            &x_padding_bytes,
            fallback.x_padding_bytes,
            "x-padding-bytes",
        )?,
        x_padding_obfs_mode,
        x_padding_key,
        x_padding_header,
        x_padding_placement,
        x_padding_method,
        session_placement,
        session_key,
        seq_placement,
        seq_key,
        uplink_data_placement,
        uplink_data_key,
        no_sse_header,
        sc_max_each_post_bytes: nonzero_range(
            &sc_max_each_post_bytes,
            *fallback.sc_max_each_post_bytes,
            "sc-max-each-post-bytes",
        )?,
        sc_stream_up_server_secs: range(
            &sc_stream_up_server_secs,
            fallback.sc_stream_up_server_secs,
            "sc-stream-up-server-secs",
        )?,
        sc_max_buffered_posts: nonzero_range(
            &sc_max_buffered_posts,
            *fallback.sc_max_buffered_posts,
            "sc-max-buffered-posts",
        )?,
    }))
}

fn range(raw: &str, fallback: Range, name: &str) -> R<Range> {
    Range::parse(raw, fallback).or_else(|err| invalid(name, &err))
}

fn nonzero_range(raw: &str, fallback: Range, name: &str) -> R<NonZeroRange> {
    NonZeroRange::parse(raw, fallback).or_else(|err| invalid(name, &err))
}

fn invalid<T>(name: &str, err: &InvalidRange) -> R<T> {
    skip(format!("invalid {name}: {err}"))
}
