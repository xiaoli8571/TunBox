//! Darwin's batch message calls, which libc does not declare.

use std::ptr;

#[repr(C)]
#[derive(Clone, Copy)]
pub(crate) struct MsgHdrX {
    pub msg_name: *mut libc::c_void,
    pub msg_namelen: libc::socklen_t,
    pub msg_iov: *mut libc::iovec,
    pub msg_iovlen: libc::c_int,
    pub msg_control: *mut libc::c_void,
    pub msg_controllen: libc::socklen_t,
    pub msg_flags: libc::c_int,
    pub msg_datalen: usize,
}

pub(crate) const EMPTY_HEADER: MsgHdrX = MsgHdrX {
    msg_name: ptr::null_mut(),
    msg_namelen: 0,
    msg_iov: ptr::null_mut(),
    msg_iovlen: 0,
    msg_control: ptr::null_mut(),
    msg_controllen: 0,
    msg_flags: 0,
    msg_datalen: 0,
};

unsafe extern "C" {
    pub(crate) fn recvmsg_x(
        s: libc::c_int,
        msgp: *mut MsgHdrX,
        cnt: libc::c_uint,
        flags: libc::c_int,
    ) -> isize;
    pub(crate) fn sendmsg_x(
        s: libc::c_int,
        msgp: *const MsgHdrX,
        cnt: libc::c_uint,
        flags: libc::c_int,
    ) -> isize;
}
