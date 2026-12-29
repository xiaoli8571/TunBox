use std::io;

use concord_common::{Attached, BoxStream, Stream};

pub(super) enum Attach {
    Taken(Box<dyn Attached>, bool),
    NotNow,
    Never,
}

/// Hands the bare socket on one side to the user-space stack on the other; the flag says
/// whether the stack is `a`.
pub(super) fn attach(a: &mut Option<BoxStream>, b: &mut Option<BoxStream>) -> Attach {
    let (stack, original, stack_first) = if b.as_deref().and_then(Stream::tcp).is_some() {
        (a, b, true)
    } else if a.as_deref().and_then(Stream::tcp).is_some() {
        (b, a, false)
    } else {
        return Attach::NotNow;
    };
    let Some(stack) = stack.as_deref_mut() else {
        return Attach::NotNow;
    };
    let Some(direct) = stack.direct() else {
        return Attach::NotNow;
    };
    let Some(stream) = original.take() else {
        return Attach::NotNow;
    };
    let socket = match stream.into_tcp() {
        Ok(socket) => socket,
        Err(stream) => {
            *original = Some(stream);
            return Attach::Never;
        }
    };
    let copy = match duplicate(socket.stream()) {
        Ok(copy) => copy,
        Err(_) => {
            *original = Some(Box::new(socket));
            return Attach::Never;
        }
    };
    let mut copy = Some(socket.share_guard(copy));
    if let Some(handle) = direct.attach_owned(&mut copy) {
        debug_assert!(copy.is_none(), "accepted attachments take the socket");
        return Attach::Taken(handle, stack_first);
    }
    *original = Some(Box::new(socket));
    Attach::Never
}

fn duplicate(socket: &tokio::net::TcpStream) -> io::Result<tokio::net::TcpStream> {
    let copy = crate::duplicate_tcp_std(socket)?;
    copy.set_nonblocking(true)?;
    tokio::net::TcpStream::from_std(copy)
}
