use std::io;
use std::sync::Arc;

use bytes::Bytes;
use concord_common::{BoxStream, Tasks};
use h2::client::SendRequest;

use super::drive::stamped_handshake;
use super::{Activity, spawn_checked_connection};

/// An h2 client connection on Chromium's liveness check, whose socket stamps it alive on whatever
/// it reads, as Chromium's `SpdySession` sets `last_read_time_` on every socket read
/// (`spdy_session.cc:2079`). Streams write DATA straight to the write half.
pub async fn checked_handshake(
    builder: &h2::client::Builder,
    io: BoxStream,
    tasks: &Tasks,
) -> io::Result<(SendRequest<Bytes>, Arc<Activity>)> {
    let activity = Activity::new();
    let (sender, connection) = stamped_handshake(builder, io, &activity).await?;
    spawn_checked_connection(tasks, connection, activity.clone());
    Ok((sender, activity))
}
