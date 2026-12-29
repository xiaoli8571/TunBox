//! The ABI's callbacks, each converted into one [`Host`] call. A panic answers [`abi::FAILED`]
//! and does not cross into the library.

use std::ffi::c_void;
use std::net::Ipv4Addr;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::Arc;

use concord_easytier_abi as abi;

use crate::{Event, Host, Io, Lookup, Open};

pub(crate) fn table(user: *const Arc<dyn Host>) -> abi::Callbacks {
    abi::Callbacks {
        user: user.cast(),
        open,
        connected,
        accept,
        read,
        write,
        flush,
        shutdown,
        release,
        local_addr_for,
        dns,
        dns_cancel,
        packets,
        event,
        log,
    }
}

fn with<T>(user: *const c_void, fallback: T, call: impl FnOnce(&dyn Host) -> T) -> T {
    catch_unwind(AssertUnwindSafe(|| {
        // SAFETY: `user` is the box `Library::start` made, which outlives every callback.
        let host = unsafe { &*user.cast::<Arc<dyn Host>>() };
        call(&**host)
    }))
    .unwrap_or(fallback)
}

fn code<T>(result: Io<T>, done: impl FnOnce(T) -> i64) -> i64 {
    match result {
        Io::Done(value) => done(value),
        Io::Again => abi::AGAIN,
        Io::Eof => abi::EOF,
        Io::Closed => abi::CLOSED,
        Io::Failed => abi::FAILED,
    }
}

fn count(len: usize) -> i64 {
    i64::try_from(len).unwrap_or(abi::FAILED)
}

/// # Safety
///
/// `data` is readable for `len` bytes, or `len` is zero.
unsafe fn bytes<'a>(data: *const u8, len: usize) -> &'a [u8] {
    if len == 0 {
        return &[];
    }
    // SAFETY: the caller's contract, above.
    unsafe { std::slice::from_raw_parts(data, len) }
}

unsafe extern "C" fn open(
    user: *const c_void,
    kind: i32,
    addr: *const abi::Addr,
    local: *mut abi::Addr,
) -> i64 {
    // SAFETY: the library passes a readable address.
    let Some(addr) = unsafe { *addr }.get() else {
        return abi::FAILED;
    };
    let shared = kind & abi::REUSE != 0;
    let what = match kind & !abi::REUSE {
        abi::TCP_CONNECT => Open::Connect,
        abi::TCP_LISTEN => Open::Listen { shared },
        abi::TCP_RESERVE => Open::Reserve { shared },
        abi::UDP => Open::Udp,
        _ => return abi::FAILED,
    };
    let Some((handle, bound)) = with(user, None, |host| host.open(what, addr)) else {
        return abi::FAILED;
    };
    // SAFETY: the library passes a writable address.
    unsafe { *local = abi::Addr::new(bound) };
    handle
}

unsafe extern "C" fn connected(
    user: *const c_void,
    handle: i64,
    local: *mut abi::Addr,
    peer: *mut abi::Addr,
) -> i64 {
    let result = with(user, Io::Failed, |host| host.connected(handle));
    code(result, |(from, to)| {
        // SAFETY: the library passes writable addresses.
        unsafe { (*local, *peer) = (abi::Addr::new(from), abi::Addr::new(to)) };
        abi::OK
    })
}

unsafe extern "C" fn accept(
    user: *const c_void,
    handle: i64,
    local: *mut abi::Addr,
    peer: *mut abi::Addr,
) -> i64 {
    let result = with(user, Io::Failed, |host| host.accept(handle));
    code(result, |(child, from, to)| {
        // SAFETY: the library passes writable addresses.
        unsafe { (*local, *peer) = (abi::Addr::new(from), abi::Addr::new(to)) };
        child
    })
}

unsafe extern "C" fn read(
    user: *const c_void,
    handle: i64,
    buf: *mut u8,
    cap: usize,
    from: *mut abi::Addr,
) -> i64 {
    let buf = if cap == 0 {
        &mut []
    } else {
        // SAFETY: the library passes a buffer of `cap` initialised bytes it owns for the call.
        unsafe { std::slice::from_raw_parts_mut(buf, cap) }
    };
    let result = with(user, Io::Failed, |host| host.read(handle, buf));
    code(result, |(len, source)| {
        if let Some(source) = source {
            // SAFETY: the library passes a writable address.
            unsafe { *from = abi::Addr::new(source) };
        }
        count(len)
    })
}

unsafe extern "C" fn write(
    user: *const c_void,
    handle: i64,
    data: *const u8,
    len: usize,
    to: *const abi::Addr,
) -> i64 {
    // SAFETY: the library passes `len` readable bytes and a readable address.
    let (data, to) = unsafe { (bytes(data, len), (*to).get()) };
    code(
        with(user, Io::Failed, |host| host.write(handle, data, to)),
        count,
    )
}

unsafe extern "C" fn flush(user: *const c_void, handle: i64) -> i64 {
    code(with(user, Io::Failed, |host| host.flush(handle)), |()| {
        abi::OK
    })
}

unsafe extern "C" fn shutdown(user: *const c_void, handle: i64) -> i64 {
    code(with(user, Io::Failed, |host| host.shutdown(handle)), |()| {
        abi::OK
    })
}

unsafe extern "C" fn release(user: *const c_void, handle: i64) {
    with(user, (), |host| host.release(handle));
}

unsafe extern "C" fn local_addr_for(
    user: *const c_void,
    dest: *const abi::Addr,
    local: *mut abi::Addr,
) -> i64 {
    // SAFETY: the library passes a readable address.
    let Some(dest) = unsafe { *dest }.get() else {
        return abi::FAILED;
    };
    let Some(found) = with(user, None, |host| host.local_addr_for(dest)) else {
        return abi::FAILED;
    };
    // SAFETY: the library passes a writable address.
    unsafe { *local = abi::Addr::new(found) };
    abi::OK
}

unsafe extern "C" fn dns(
    user: *const c_void,
    request: i64,
    kind: i32,
    name: *const u8,
    len: usize,
) -> i64 {
    // SAFETY: the library passes `len` readable bytes.
    let Ok(name) = std::str::from_utf8(unsafe { bytes(name, len) }) else {
        return abi::FAILED;
    };
    let what = match kind {
        abi::DNS_V4 => Lookup::V4,
        abi::DNS_V6 => Lookup::V6,
        abi::DNS_BOTH => Lookup::Both,
        abi::DNS_TXT => Lookup::Txt,
        abi::DNS_SRV => Lookup::Srv,
        _ => return abi::FAILED,
    };
    if with(user, false, |host| host.lookup(request, what, name)) {
        abi::OK
    } else {
        abi::FAILED
    }
}

unsafe extern "C" fn dns_cancel(user: *const c_void, request: i64) {
    with(user, (), |host| host.cancel_lookup(request));
}

unsafe extern "C" fn packets(
    user: *const c_void,
    packets: *const *const u8,
    lens: *const usize,
    number: usize,
) -> i64 {
    if number == 0 {
        return 0;
    }
    // SAFETY: the library passes two arrays of `number` entries, entry `i` describing `lens[i]`
    // readable bytes at `packets[i]`.
    let slices: Vec<&[u8]> = unsafe {
        let pointers = std::slice::from_raw_parts(packets, number);
        let lens = std::slice::from_raw_parts(lens, number);
        pointers
            .iter()
            .zip(lens)
            .map(|(data, len)| bytes(*data, *len))
            .collect()
    };
    code(with(user, Io::Failed, |host| host.packets(&slices)), count)
}

unsafe extern "C" fn event(user: *const c_void, kind: i32, data: *const u8, len: usize) {
    // SAFETY: the library passes `len` readable bytes.
    let data = unsafe { bytes(data, len) };
    let event = match kind {
        abi::EVENT_STARTED => match <[u8; 16]>::try_from(data) {
            Ok(id) => Event::Started(id),
            Err(_) => Event::Failed("the EasyTier library reported no instance id"),
        },
        abi::EVENT_FAILED => Event::Failed(std::str::from_utf8(data).unwrap_or_default()),
        abi::EVENT_ENDED => Event::Ended,
        abi::EVENT_ADDR => Event::Address(<[u8; 4]>::try_from(data).ok().map(Ipv4Addr::from)),
        abi::EVENT_PEERS => Event::Peers(std::str::from_utf8(data).unwrap_or_default()),
        abi::EVENT_WRITABLE => Event::Writable,
        _ => return,
    };
    with(user, (), |host| host.event(event));
}

unsafe extern "C" fn log(level: i32, text: *const u8, len: usize) {
    let _ = catch_unwind(|| {
        // SAFETY: the library passes `len` readable bytes.
        let text = String::from_utf8_lossy(unsafe { bytes(text, len) });
        match level {
            abi::LOG_ERROR => tracing::error!("[EasyTier] {text}"),
            abi::LOG_WARN => tracing::warn!("[EasyTier] {text}"),
            abi::LOG_INFO => tracing::debug!("[EasyTier] {text}"),
            _ => tracing::trace!("[EasyTier] {text}"),
        }
    });
}
