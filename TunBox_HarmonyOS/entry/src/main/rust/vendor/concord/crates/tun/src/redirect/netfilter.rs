//! The NETLINK_NETFILTER socket. A table created with the owner flag lives as long as it.

use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};

use super::wire::{self, Batch};
use crate::route::Family;

const READ_BUFFER: usize = 8192;
/// Every message of a batch is acknowledged, and all the answers are queued before the first
/// is read; the kernel charges each against the socket with its bookkeeping.
const SOCKET_BUFFER_PER_ANSWER: usize = 1024;
const NLMSG_ERROR: u16 = 2;
const NLMSG_DONE: u16 = 3;
/// The kernel queues every answer to a batch before `send` returns; this only bounds a kernel
/// that does not.
const ANSWER_SECONDS: libc::time_t = 5;

pub(crate) struct Netfilter(OwnedFd);

impl AsRawFd for Netfilter {
    fn as_raw_fd(&self) -> RawFd {
        self.0.as_raw_fd()
    }
}

fn option<T>(fd: &OwnedFd, level: i32, name: i32, value: &T) -> io::Result<()> {
    // SAFETY: `value` is a live `T` passed with its own size, and the descriptor is open.
    let rc = unsafe {
        libc::setsockopt(
            fd.as_raw_fd(),
            level,
            name,
            std::ptr::from_ref(value).cast(),
            size_of::<T>() as libc::socklen_t,
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

impl Netfilter {
    pub(crate) fn open() -> io::Result<Self> {
        // SAFETY: socket() takes no pointers.
        let raw = unsafe {
            libc::socket(
                libc::AF_NETLINK,
                libc::SOCK_RAW | libc::SOCK_CLOEXEC,
                libc::NETLINK_NETFILTER,
            )
        };
        if raw < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `raw` was just opened and nothing else holds it.
        let fd = unsafe { OwnedFd::from_raw_fd(raw) };
        let timeout = libc::timeval {
            tv_sec: ANSWER_SECONDS,
            tv_usec: 0,
        };
        option(&fd, libc::SOL_SOCKET, libc::SO_RCVTIMEO, &timeout)?;
        Ok(Netfilter(fd))
    }

    /// A socket that hears of every nftables change in the network namespace.
    pub(crate) fn subscribed() -> io::Result<Self> {
        let netfilter = Netfilter::open()?;
        // SAFETY: an all-zero `sockaddr_nl` is valid, and asks the kernel for a port id.
        let mut address: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
        address.nl_family = libc::AF_NETLINK as libc::sa_family_t;
        // A socket that joins a group without binding keeps port id 0 and hears nothing.
        // SAFETY: the pointer and length are those of `address`, and the descriptor is open.
        let bound = unsafe {
            libc::bind(
                netfilter.0.as_raw_fd(),
                (&raw const address).cast(),
                size_of::<libc::sockaddr_nl>() as libc::socklen_t,
            )
        };
        if bound < 0 {
            return Err(io::Error::last_os_error());
        }
        let group: libc::c_int = wire::NFNLGRP_NFTABLES;
        option(
            &netfilter.0,
            libc::SOL_NETLINK,
            libc::NETLINK_ADD_MEMBERSHIP,
            &group,
        )?;
        Ok(netfilter)
    }

    /// One datagram of notifications, without waiting for it.
    pub(crate) fn notification(&self) -> io::Result<Vec<u8>> {
        let mut buffer = vec![0_u8; READ_BUFFER];
        // SAFETY: the pointer and length are those of `buffer`, and the descriptor is open.
        let read = unsafe {
            libc::recv(
                self.0.as_raw_fd(),
                buffer.as_mut_ptr().cast(),
                buffer.len(),
                libc::MSG_DONTWAIT,
            )
        };
        let read = usize::try_from(read).map_err(|_| io::Error::last_os_error())?;
        buffer.truncate(read);
        Ok(buffer)
    }

    pub(crate) fn has_docker_chain(&self, family: Family) -> io::Result<bool> {
        let messages = self.list(&wire::chains_query(family))?;
        Ok(messages
            .iter()
            .any(|message| wire::is_docker_chain(message)))
    }

    /// The rules of `DOCKER-USER` that carry a comment.
    pub(crate) fn docker_rules(&self, family: Family) -> io::Result<Vec<wire::FilterRule>> {
        let messages = self.list(&wire::docker_rules_query(family))?;
        Ok(messages
            .iter()
            .filter_map(|message| wire::docker_rule(message))
            .collect())
    }

    pub(crate) fn has_table(&self, name: &str) -> io::Result<bool> {
        let messages = self.list(&wire::tables_query())?;
        Ok(messages
            .iter()
            .any(|message| wire::is_inet_table(message, name)))
    }

    /// The messages a dump answers with, without their netlink headers.
    fn list(&self, request: &[u8]) -> io::Result<Vec<Vec<u8>>> {
        let mut messages = Vec::new();
        self.collect(request, &mut |message| messages.push(message.to_vec()))?;
        Ok(messages)
    }

    pub(crate) fn dump(&self, request: &[u8]) -> io::Result<()> {
        self.collect(request, &mut |_| {})
    }

    fn collect(&self, request: &[u8], each: &mut dyn FnMut(&[u8])) -> io::Result<()> {
        // SAFETY: the pointer and length are those of `request`, and the descriptor is open.
        let sent = unsafe {
            libc::send(
                self.0.as_raw_fd(),
                request.as_ptr().cast(),
                request.len(),
                0,
            )
        };
        if sent < 0 {
            return Err(io::Error::last_os_error());
        }
        let mut buffer = [0_u8; READ_BUFFER];
        loop {
            // SAFETY: the pointer and length are those of `buffer`, and the descriptor is open.
            let read = unsafe {
                libc::recv(
                    self.0.as_raw_fd(),
                    buffer.as_mut_ptr().cast(),
                    buffer.len(),
                    0,
                )
            };
            let Ok(read) = usize::try_from(read) else {
                let err = io::Error::last_os_error();
                match err.kind() {
                    io::ErrorKind::Interrupted => continue,
                    _ => return Err(err),
                }
            };
            if let Some(end) = dump_end(buffer.get(..read).unwrap_or_default(), each) {
                return end;
            }
        }
    }

    pub(crate) fn commit(&self, batch: Batch) -> io::Result<()> {
        let (bytes, mut awaited) = batch.finish();
        let room = |bytes: usize| i32::try_from(bytes).unwrap_or(i32::MAX);
        let answers_room = bytes.len().saturating_mul(2) + awaited * SOCKET_BUFFER_PER_ANSWER;
        // Without CAP_NET_ADMIN this fails, and so does the batch, with the error that matters.
        let batch_room = room(bytes.len().saturating_mul(2));
        let _ = option(&self.0, libc::SOL_SOCKET, libc::SO_SNDBUFFORCE, &batch_room);
        let _ = option(
            &self.0,
            libc::SOL_SOCKET,
            libc::SO_RCVBUFFORCE,
            &room(answers_room),
        );
        let _ = option(&self.0, libc::SOL_NETLINK, libc::NETLINK_CAP_ACK, &1_i32);
        // SAFETY: the pointer and length are those of `bytes`, and the descriptor is open.
        let sent = unsafe { libc::send(self.0.as_raw_fd(), bytes.as_ptr().cast(), bytes.len(), 0) };
        if sent < 0 {
            return Err(io::Error::last_os_error());
        }
        let mut failure = None;
        let mut buffer = [0_u8; READ_BUFFER];
        loop {
            let wait = if awaited == 0 || failure.is_some() {
                libc::MSG_DONTWAIT
            } else {
                0
            };
            // SAFETY: the pointer and length are those of `buffer`, and the descriptor is open.
            let read = unsafe {
                libc::recv(
                    self.0.as_raw_fd(),
                    buffer.as_mut_ptr().cast(),
                    buffer.len(),
                    wait,
                )
            };
            let Ok(read) = usize::try_from(read) else {
                let err = io::Error::last_os_error();
                match err.kind() {
                    io::ErrorKind::Interrupted => continue,
                    io::ErrorKind::WouldBlock if wait != 0 => break,
                    _ => return Err(failure.unwrap_or(err)),
                }
            };
            for code in answers(buffer.get(..read).unwrap_or_default()) {
                awaited = awaited.saturating_sub(1);
                if code != 0 && failure.is_none() {
                    failure = Some(io::Error::from_raw_os_error(-code));
                }
            }
        }
        failure.map_or(Ok(()), Err)
    }
}

/// How a dump ended, if this datagram ends it.
fn dump_end(mut bytes: &[u8], each: &mut dyn FnMut(&[u8])) -> Option<io::Result<()>> {
    while let Some(header) = bytes.first_chunk::<20>() {
        let [a, b, c, d, e, f, .., g, h, i, j] = *header;
        if matches!(u16::from_ne_bytes([e, f]), NLMSG_DONE | NLMSG_ERROR) {
            return Some(match i32::from_ne_bytes([g, h, i, j]) {
                0 => Ok(()),
                code => Err(io::Error::from_raw_os_error(-code)),
            });
        }
        let length = u32::from_ne_bytes([a, b, c, d]) as usize;
        each(bytes.get(16..length).unwrap_or_default());
        bytes = bytes.get(length.next_multiple_of(4).max(20)..)?;
    }
    None
}

/// The error codes of the acknowledgements in one datagram, zero for success.
fn answers(mut bytes: &[u8]) -> Vec<i32> {
    let mut codes = Vec::new();
    while let Some(header) = bytes.first_chunk::<20>() {
        let [a, b, c, d, e, f, .., g, h, i, j] = *header;
        let length = u32::from_ne_bytes([a, b, c, d]) as usize;
        if u16::from_ne_bytes([e, f]) == NLMSG_ERROR {
            codes.push(i32::from_ne_bytes([g, h, i, j]));
        }
        let Some(rest) = bytes.get(length.next_multiple_of(4).max(20)..) else {
            break;
        };
        bytes = rest;
    }
    codes
}

#[cfg(test)]
mod tests {
    use super::*;

    fn answer(kind: u16, code: i32) -> Vec<u8> {
        let mut out = 36_u32.to_ne_bytes().to_vec();
        out.extend_from_slice(&kind.to_ne_bytes());
        out.extend_from_slice(&[0; 10]);
        out.extend_from_slice(&code.to_ne_bytes());
        out.resize(36, 0);
        out
    }

    #[test]
    fn a_dump_ends_at_its_done_or_error_message() {
        let tables = answer(0x0A00, 7);
        let mut seen = Vec::new();
        let mut each = |message: &[u8]| seen.push(message.len());
        assert!(dump_end(&tables, &mut each).is_none());
        let done = [tables.clone(), answer(NLMSG_DONE, 0)].concat();
        assert!(dump_end(&done, &mut each).unwrap().is_ok());
        let refused = [tables, answer(NLMSG_ERROR, -libc::EPERM)].concat();
        let err = dump_end(&refused, &mut each).unwrap().unwrap_err();
        assert_eq!(
            seen,
            [20, 20, 20],
            "each message without its netlink header"
        );
        assert_eq!(err.raw_os_error(), Some(libc::EPERM));
    }

    #[test]
    fn each_acknowledgement_in_a_datagram_is_read() {
        let mut bytes = answer(NLMSG_ERROR, 0);
        bytes.extend(answer(3, 7));
        bytes.extend(answer(NLMSG_ERROR, -libc::EPERM));
        assert_eq!(answers(&bytes), [0, -libc::EPERM]);
        assert!(answers(&[1, 2, 3]).is_empty());
    }
}
