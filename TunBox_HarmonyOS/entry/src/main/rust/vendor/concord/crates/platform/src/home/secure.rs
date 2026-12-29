use std::ffi::{CStr, CString, OsStr, OsString};
use std::fs::{File, OpenOptions};
use std::io;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, IntoRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, fchown};
use std::path::Path;

use super::ReplaceError;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Owner {
    pub uid: u32,
    pub gid: u32,
}

impl Owner {
    /// Elevated means root acting for a user: the real uid is not root's.
    pub fn detect() -> Option<Owner> {
        // SAFETY: these calls take no arguments and cannot fail.
        let (euid, uid, gid) = unsafe { (libc::geteuid(), libc::getuid(), libc::getgid()) };
        super::is_setuid_elevated_for(euid, uid).then_some(Owner { uid, gid })
    }
}

/// The home directory, held from construction: validation judges this open directory and every
/// operation starts from it, so renaming or replacing its path redirects nothing.
#[derive(Debug)]
pub struct Root {
    pub owner: Owner,
    dir: Option<File>,
}

impl Root {
    pub fn open(path: &Path, owner: Owner) -> Self {
        let dir = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_CLOEXEC)
            .open(path)
            .ok();
        Self { owner, dir }
    }

    pub fn dir(&self) -> io::Result<&File> {
        self.dir
            .as_ref()
            .ok_or_else(|| super::invalid("the home directory could not be opened"))
    }

    pub(super) fn identity(&self) -> Option<(u64, u64)> {
        let meta = self.dir.as_ref()?.metadata().ok()?;
        Some((meta.dev(), meta.ino()))
    }
}

impl PartialEq for Root {
    fn eq(&self, other: &Self) -> bool {
        self.owner == other.owner && self.identity() == other.identity()
    }
}

impl Eq for Root {}

fn name_of(name: &OsStr) -> io::Result<CString> {
    CString::new(name.as_bytes()).map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))
}

pub(super) fn openat(
    dir: BorrowedFd<'_>,
    name: &OsStr,
    flags: libc::c_int,
    mode: u32,
) -> io::Result<OwnedFd> {
    let name = name_of(name)?;
    // SAFETY: `dir` is open, `name` is NUL-terminated, and a returned descriptor is owned here.
    unsafe {
        let fd = libc::openat(
            dir.as_raw_fd(),
            name.as_ptr(),
            flags | libc::O_CLOEXEC,
            mode as libc::c_uint,
        );
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(OwnedFd::from_raw_fd(fd))
    }
}

fn cvt(rc: libc::c_int) -> io::Result<()> {
    if rc < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

fn mkdirat(dir: BorrowedFd<'_>, name: &OsStr) -> io::Result<()> {
    let name = name_of(name)?;
    // SAFETY: `dir` is open and `name` is NUL-terminated.
    cvt(unsafe { libc::mkdirat(dir.as_raw_fd(), name.as_ptr(), 0o755) })
}

fn unlinkat_flags(dir: BorrowedFd<'_>, name: &OsStr, flags: libc::c_int) -> io::Result<()> {
    let name = name_of(name)?;
    // SAFETY: `dir` is open and `name` is NUL-terminated.
    cvt(unsafe { libc::unlinkat(dir.as_raw_fd(), name.as_ptr(), flags) })
}

fn unlinkat(dir: BorrowedFd<'_>, name: &OsStr) -> io::Result<()> {
    unlinkat_flags(dir, name, 0)
}

fn renameat(dir: BorrowedFd<'_>, from: &OsStr, to: &OsStr) -> io::Result<()> {
    let (from, to) = (name_of(from)?, name_of(to)?);
    // SAFETY: `dir` is an open directory descriptor and both names are NUL-terminated.
    cvt(unsafe { libc::renameat(dir.as_raw_fd(), from.as_ptr(), dir.as_raw_fd(), to.as_ptr()) })
}

/// Opens each component relative to its parent without following a symlink, so
/// swapping a directory for a link after the path was checked cannot redirect it.
pub fn open_dir(
    base: BorrowedFd<'_>,
    names: &[OsString],
    create: Option<Owner>,
) -> io::Result<OwnedFd> {
    let flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW;
    // A duplicate would share the held descriptor's listing position.
    let mut dir = openat(base, OsStr::new("."), flags, 0)?;
    for name in names {
        dir = match openat(dir.as_fd(), name, flags, 0) {
            Ok(next) => next,
            Err(err) if err.kind() == io::ErrorKind::NotFound && create.is_some() => {
                let made = match mkdirat(dir.as_fd(), name) {
                    Ok(()) => true,
                    Err(err) if err.kind() == io::ErrorKind::AlreadyExists => false,
                    Err(err) => return Err(err),
                };
                let next = openat(dir.as_fd(), name, flags, 0)?;
                if let (true, Some(owner)) = (made, create) {
                    fchown(&next, Some(owner.uid), Some(owner.gid))?;
                }
                next
            }
            Err(err) => return Err(err),
        };
    }
    Ok(dir)
}

fn split_name(names: &[OsString]) -> io::Result<(&[OsString], &OsString)> {
    match names.split_last() {
        Some((name, parents)) => Ok((parents, name)),
        None => Err(io::Error::from(io::ErrorKind::InvalidInput)),
    }
}

fn sync_dir(dir: BorrowedFd<'_>) -> io::Result<()> {
    // SAFETY: `dir` is an open directory descriptor.
    match cvt(unsafe { libc::fsync(dir.as_raw_fd()) }) {
        Err(err) if super::is_unsupported_dir_sync(&err) => Ok(()),
        other => other,
    }
}

fn verify_modifiable_regular(file: &File, owner: Owner) -> io::Result<()> {
    let meta = file.metadata()?;
    if !meta.is_file() || meta.nlink() != 1 || meta.uid() != owner.uid {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "refusing to modify non-regular, linked, or foreign-owned file",
        ));
    }
    Ok(())
}

pub(super) fn create_new(dir: BorrowedFd<'_>, name: &OsStr, owner_only: bool) -> io::Result<File> {
    let mode = if owner_only { 0o600 } else { 0o644 };
    let flags = libc::O_RDWR | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW;
    openat(dir, name, flags, mode).map(File::from)
}

pub fn write_file(
    base: BorrowedFd<'_>,
    names: &[OsString],
    temp: &OsStr,
    owner: Owner,
    owner_only: bool,
    fill: impl FnOnce(&mut File) -> io::Result<()>,
) -> Result<(), ReplaceError> {
    let kept = ReplaceError::Kept;
    let (parents, name) = split_name(names).map_err(kept)?;
    let dir = open_dir(base, parents, Some(owner)).map_err(kept)?;
    let mut file = create_new(dir.as_fd(), temp, owner_only).map_err(kept)?;
    let renamed = (|| {
        fchown(&file, Some(owner.uid), Some(owner.gid))?;
        if owner_only {
            super::plain::owner_only(&file)?;
        }
        fill(&mut file)?;
        file.sync_all()?;
        renameat(dir.as_fd(), temp, name)
    })();
    let discard = || drop(unlinkat(dir.as_fd(), temp));
    super::settle(renamed, discard, || sync_dir(dir.as_fd()))
}

pub(super) fn clear_nonblock(file: &File) -> io::Result<()> {
    let fd = file.as_raw_fd();
    // SAFETY: `fd` is a valid open file descriptor owned by `file`.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags < 0 {
        return Err(io::Error::last_os_error());
    }
    if flags & libc::O_NONBLOCK != 0 {
        // SAFETY: clearing `O_NONBLOCK` on an open regular file descriptor is valid.
        if unsafe { libc::fcntl(fd, libc::F_SETFL, flags & !libc::O_NONBLOCK) } < 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

pub fn open_read_entry(base: BorrowedFd<'_>, names: &[OsString]) -> io::Result<super::HomeEntry> {
    let file = if names.is_empty() {
        File::from(open_dir(base, &[], None)?)
    } else {
        let (parents, name) = split_name(names)?;
        let dir = open_dir(base, parents, None)?;
        let flags = libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK;
        File::from(openat(dir.as_fd(), name, flags, 0)?)
    };
    let meta = file.metadata()?;
    if meta.is_dir() {
        let stream = DirStream::open(OwnedFd::from(file))?;
        return Ok(super::HomeEntry::Dir(super::HomeReadDir {
            meta,
            inner: super::HomeReadDirInner::Unix(stream),
        }));
    }
    if !meta.is_file() || meta.nlink() != 1 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "not a regular single-link file",
        ));
    }
    clear_nonblock(&file)?;
    Ok(super::HomeEntry::File { file, meta })
}

pub fn remove_file(base: BorrowedFd<'_>, names: &[OsString]) -> io::Result<()> {
    let (parents, name) = split_name(names)?;
    let dir = open_dir(base, parents, None)?;
    unlinkat(dir.as_fd(), name)
}

pub fn remove_dir(base: BorrowedFd<'_>, names: &[OsString]) -> io::Result<()> {
    let (parents, name) = split_name(names)?;
    let dir = open_dir(base, parents, None)?;
    unlinkat_flags(dir.as_fd(), name, libc::AT_REMOVEDIR)
}

fn clear_errno() {
    #[cfg(any(target_os = "macos", target_os = "ios", target_os = "freebsd"))]
    // SAFETY: `__error` returns a valid thread-local pointer to `errno`.
    unsafe {
        *libc::__error() = 0;
    }
    #[cfg(target_os = "linux")]
    // SAFETY: `__errno_location` returns a valid thread-local pointer to `errno`.
    unsafe {
        *libc::__errno_location() = 0;
    }
    #[cfg(target_os = "android")]
    // SAFETY: `__errno` returns a valid thread-local pointer to `errno`.
    unsafe {
        *libc::__errno() = 0;
    }
    #[cfg(not(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "linux",
        target_os = "android",
    )))]
    compile_error!("clear_errno is not implemented for this Unix target");
}

/// The file type and owner of an entry, not following a link.
pub(super) fn stat_at(dir: BorrowedFd<'_>, name: &OsStr) -> io::Result<(libc::mode_t, u32)> {
    let name = name_of(name)?;
    // SAFETY: `libc::stat` is a plain-old-data C struct.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    let flags = libc::AT_SYMLINK_NOFOLLOW;
    // SAFETY: `dir` is open, `name` is NUL-terminated, and `st` is writable.
    cvt(unsafe { libc::fstatat(dir.as_raw_fd(), name.as_ptr(), &mut st, flags) })?;
    Ok((st.st_mode as libc::mode_t & libc::S_IFMT, st.st_uid))
}

pub(super) struct DirStream(*mut libc::DIR);

// SAFETY: `DirStream` holds exclusive ownership of a POSIX `DIR*` stream handle (closed in
// `Drop`) and is not `Sync`, so moving ownership between threads is sound.
unsafe impl Send for DirStream {}

impl DirStream {
    pub(super) fn open(dir_fd: OwnedFd) -> io::Result<Self> {
        let raw_fd = dir_fd.into_raw_fd();
        // SAFETY: `raw_fd` is an open directory fd; on success `DirStream` owns and closes it.
        let ptr = unsafe { libc::fdopendir(raw_fd) };
        if ptr.is_null() {
            let err = io::Error::last_os_error();
            // SAFETY: `fdopendir` failed, so `raw_fd` is still owned by us.
            unsafe {
                libc::close(raw_fd);
            }
            return Err(err);
        }
        Ok(Self(ptr))
    }

    pub(super) fn as_fd(&self) -> BorrowedFd<'_> {
        // SAFETY: `self.0` is a live `DIR*` whose underlying fd remains open while `self` lives.
        let raw = unsafe { libc::dirfd(self.0) };
        // SAFETY: `raw` is owned by `self.0` for the borrow lifetime.
        unsafe { BorrowedFd::borrow_raw(raw) }
    }

    pub(super) fn list_entries(&self) -> io::Result<Vec<(OsString, bool)>> {
        let dir_fd = self.as_fd();
        let mut entries = Vec::new();
        loop {
            clear_errno();
            // SAFETY: `self.0` is a live `DIR*` owned by `self`.
            let entry = unsafe { libc::readdir(self.0) };
            if entry.is_null() {
                let err = io::Error::last_os_error();
                if err.raw_os_error().unwrap_or(0) != 0 {
                    return Err(err);
                }
                break;
            }
            // SAFETY: `d_name` is a NUL-terminated C string inside the returned `dirent`.
            let bytes = unsafe { CStr::from_ptr((*entry).d_name.as_ptr()).to_bytes() };
            if bytes == b"." || bytes == b".." {
                continue;
            }
            // SAFETY: `entry` is non-null and points to a valid `dirent`.
            let d_type = unsafe { (*entry).d_type };
            let name = OsStr::from_bytes(bytes).to_os_string();
            let is_dir = d_type == libc::DT_DIR
                || d_type == libc::DT_UNKNOWN
                    && stat_at(dir_fd, &name).is_ok_and(|(kind, _)| kind == libc::S_IFDIR);
            entries.push((name, is_dir));
        }
        Ok(entries)
    }
}

impl Drop for DirStream {
    fn drop(&mut self) {
        // SAFETY: `self.0` was returned by a successful `fdopendir` call.
        unsafe {
            libc::closedir(self.0);
        }
    }
}

fn is_not_dir_or_symlink(err: &io::Error) -> bool {
    matches!(err.raw_os_error(), Some(libc::ENOTDIR | libc::ELOOP))
}

struct DirFrame {
    stream: DirStream,
    name: OsString,
    children: Vec<OsString>,
}

pub fn remove_dir_all(base: BorrowedFd<'_>, names: &[OsString]) -> io::Result<()> {
    let (parents, name) = split_name(names)?;
    let parent = match open_dir(base, parents, None) {
        Ok(dir) => dir,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(err) => return Err(err),
    };
    let flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW;
    let root_fd = match openat(parent.as_fd(), name, flags, 0) {
        Ok(fd) => fd,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(err) if is_not_dir_or_symlink(&err) => {
            return match unlinkat_flags(parent.as_fd(), name, 0) {
                Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
                other => other,
            };
        }
        Err(err) => return Err(err),
    };
    let stream = DirStream::open(root_fd)?;
    let children = stream.list_entries()?.into_iter().map(|(n, _)| n).collect();
    let mut stack = vec![DirFrame {
        stream,
        name: name.clone(),
        children,
    }];
    while let Some(top) = stack.last_mut() {
        if let Some(child) = top.children.pop() {
            match openat(top.stream.as_fd(), &child, flags, 0) {
                Ok(child_fd) => {
                    let child_stream = DirStream::open(child_fd)?;
                    let grand = child_stream
                        .list_entries()?
                        .into_iter()
                        .map(|(n, _)| n)
                        .collect();
                    stack.push(DirFrame {
                        stream: child_stream,
                        name: child,
                        children: grand,
                    });
                }
                Err(err) if err.kind() == io::ErrorKind::NotFound => {}
                Err(err) if is_not_dir_or_symlink(&err) => {
                    match unlinkat_flags(top.stream.as_fd(), &child, 0) {
                        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                        other => other?,
                    }
                }
                Err(err) => return Err(err),
            }
        } else {
            let frame = stack.pop().expect("stack is non-empty");
            drop(frame.stream);
            let pfd = stack
                .last()
                .map_or(parent.as_fd(), |upper| upper.stream.as_fd());
            match unlinkat_flags(pfd, &frame.name, libc::AT_REMOVEDIR) {
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                other => other?,
            }
        }
    }
    Ok(())
}

pub fn touch_file(base: BorrowedFd<'_>, names: &[OsString], owner: Owner) -> io::Result<()> {
    let (parents, name) = split_name(names)?;
    let dir = open_dir(base, parents, None)?;
    let flags = libc::O_WRONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK;
    let file = File::from(openat(dir.as_fd(), name, flags, 0)?);
    verify_modifiable_regular(&file, owner)?;
    file.set_modified(std::time::SystemTime::now())
}

pub fn create_temp_file(
    base: BorrowedFd<'_>,
    names: &[OsString],
    temp: &OsStr,
    owner: Owner,
) -> io::Result<File> {
    let dir = open_dir(base, names, Some(owner))?;
    let file = create_new(dir.as_fd(), temp, true)?;
    let ready = (|| {
        fchown(&file, Some(owner.uid), Some(owner.gid))?;
        unlinkat(dir.as_fd(), temp)
    })();
    if let Err(err) = ready {
        let _ = unlinkat(dir.as_fd(), temp);
        return Err(err);
    }
    Ok(file)
}

#[cfg(test)]
mod tests {
    use std::io::{Read as _, Write as _};
    use std::os::unix::fs::{MetadataExt, symlink};

    use super::*;
    use crate::HomeDir;

    fn current() -> Owner {
        // SAFETY: these calls take no arguments and cannot fail.
        let (uid, gid) = unsafe { (libc::getuid(), libc::getgid()) };
        Owner { uid, gid }
    }

    fn held(dir: &tempfile::TempDir) -> File {
        File::open(dir.path()).unwrap()
    }

    fn names(parts: &[&str]) -> Vec<OsString> {
        parts.iter().map(OsString::from).collect()
    }

    #[test]
    fn created_files_and_directories_belong_to_the_owner() {
        let dir = tempfile::tempdir().unwrap();
        let owner = current();
        let home = HomeDir::with_owner(dir.path(), owner.uid, owner.gid);
        assert!(home.is_elevated());

        home.write_atomic("profiles/7/config.yaml", b"mixed-port: 7890\n")
            .unwrap();
        home.create_dir_all("providers/a").unwrap();

        for path in [
            "profiles",
            "profiles/7",
            "profiles/7/config.yaml",
            "providers/a",
        ] {
            let meta = std::fs::metadata(dir.path().join(path)).unwrap();
            assert_eq!((meta.uid(), meta.gid()), (owner.uid, owner.gid), "{path}");
        }
        assert_eq!(
            home.read("profiles/7/config.yaml").unwrap(),
            b"mixed-port: 7890\n"
        );
        home.write_atomic("profiles/7/config.yaml", b"replaced")
            .unwrap();
        assert_eq!(home.read("profiles/7/config.yaml").unwrap(), b"replaced");
        home.remove_file("profiles/7/config.yaml").unwrap();
        assert_eq!(
            std::fs::read_dir(dir.path().join("profiles/7"))
                .unwrap()
                .count(),
            0
        );
    }

    #[test]
    fn a_root_replaced_after_validation_redirects_nothing() {
        let parent = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let root = parent.path().join("home");
        std::fs::create_dir(&root).unwrap();
        std::fs::write(root.join("config"), "mine").unwrap();
        std::fs::write(outside.path().join("config"), "theirs").unwrap();
        let owner = current();
        let mut home = HomeDir::with_owner(&root, owner.uid, owner.gid);
        home.validate_root().unwrap();

        let moved = parent.path().join("moved");
        std::fs::rename(&root, &moved).unwrap();
        symlink(outside.path(), &root).unwrap();

        assert_eq!(home.read("config").unwrap(), b"mine");
        home.write_atomic("written", b"x").unwrap();
        home.remove_file("config").unwrap();
        assert!(moved.join("written").exists() && !moved.join("config").exists());
        assert!(!outside.path().join("written").exists());
        assert!(outside.path().join("config").exists());

        let reopened = HomeDir::with_owner(&root, owner.uid, owner.gid);
        assert!(!home.same_access(&reopened));
    }

    #[test]
    fn a_directory_swapped_for_a_symlink_is_not_followed() {
        let dir = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        symlink(outside.path(), dir.path().join("profiles")).unwrap();

        let temp = OsString::from(".t.tmp");
        let written = write_file(
            held(&dir).as_fd(),
            &names(&["profiles", "x"]),
            &temp,
            current(),
            false,
            |_| Ok(()),
        );
        assert!(written.is_err());
        assert!(open_read_entry(held(&dir).as_fd(), &names(&["profiles", "x"])).is_err());
        assert!(open_dir(held(&dir).as_fd(), &names(&["profiles"]), Some(current())).is_err());
        assert_eq!(std::fs::read_dir(outside.path()).unwrap().count(), 0);
    }

    #[test]
    fn a_planted_final_symlink_is_replaced_and_its_target_untouched() {
        let dir = tempfile::tempdir().unwrap();
        let victim = dir.path().join("victim");
        std::fs::write(&victim, "precious").unwrap();
        symlink(&victim, dir.path().join("config.yaml")).unwrap();

        let owner = current();
        let temp = OsString::from(".c.tmp");
        write_file(
            held(&dir).as_fd(),
            &names(&["config.yaml"]),
            &temp,
            owner,
            false,
            |file| io::Write::write_all(file, b"new"),
        )
        .unwrap();

        assert_eq!(std::fs::read_to_string(&victim).unwrap(), "precious");
        assert!(
            !std::fs::symlink_metadata(dir.path().join("config.yaml"))
                .unwrap()
                .is_symlink()
        );
        assert_eq!(
            std::fs::read_to_string(dir.path().join("config.yaml")).unwrap(),
            "new"
        );
    }

    #[test]
    fn reads_refuse_hard_links_symlinks_and_special_files() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("secret"), "s").unwrap();
        std::fs::write(dir.path().join("regular"), "r").unwrap();
        std::fs::hard_link(dir.path().join("secret"), dir.path().join("alias")).unwrap();
        symlink(dir.path().join("secret"), dir.path().join("soft")).unwrap();
        std::fs::create_dir(dir.path().join("folder")).unwrap();
        let fifo = CString::new(dir.path().join("pipe").as_os_str().as_bytes()).unwrap();
        // SAFETY: `fifo` is NUL-terminated.
        assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0);

        let owner = current();
        let home = HomeDir::with_owner(dir.path(), owner.uid, owner.gid);
        assert_eq!(home.read("regular").unwrap(), b"r");
        assert_eq!(
            open_read_entry(held(&dir).as_fd(), &names(&["alias"]))
                .err()
                .expect("hard link open_read_entry must be rejected")
                .kind(),
            io::ErrorKind::PermissionDenied
        );
        assert!(home.open_read("soft").is_err());
        for name in ["alias", "pipe", "folder", ""] {
            let err = home.open_read(name).expect_err(name);
            assert_eq!(err.kind(), io::ErrorKind::PermissionDenied, "{name}");
        }
        for name in ["folder", ""] {
            assert_eq!(
                home.open_read(name).unwrap_err().to_string(),
                "not a regular file",
                "{name}"
            );
        }
    }

    #[test]
    fn touch_refuses_hard_links_foreign_uid_and_symlinks_and_updates_regular() {
        use std::time::{Duration, UNIX_EPOCH};

        let dir = tempfile::tempdir().unwrap();
        let old = UNIX_EPOCH + Duration::from_secs(1_000_000_000);
        let victim = dir.path().join("victim");
        std::fs::write(&victim, "precious").unwrap();
        OpenOptions::new()
            .write(true)
            .open(&victim)
            .unwrap()
            .set_modified(old)
            .unwrap();
        std::fs::hard_link(&victim, dir.path().join("linked")).unwrap();

        let owned = dir.path().join("owned");
        std::fs::write(&owned, "keep").unwrap();
        OpenOptions::new()
            .write(true)
            .open(&owned)
            .unwrap()
            .set_modified(old)
            .unwrap();
        symlink(&owned, dir.path().join("soft")).unwrap();

        let owner = current();
        let foreign = Owner {
            uid: owner.uid.wrapping_add(1),
            gid: owner.gid,
        };

        let link_err = touch_file(held(&dir).as_fd(), &names(&["linked"]), owner)
            .expect_err("hard link touch must be rejected");
        assert_eq!(link_err.kind(), io::ErrorKind::PermissionDenied);
        assert_eq!(std::fs::metadata(&victim).unwrap().modified().unwrap(), old);

        let uid_err = touch_file(held(&dir).as_fd(), &names(&["owned"]), foreign)
            .expect_err("foreign uid touch must be rejected");
        assert_eq!(uid_err.kind(), io::ErrorKind::PermissionDenied);
        assert_eq!(std::fs::metadata(&owned).unwrap().modified().unwrap(), old);

        assert!(touch_file(held(&dir).as_fd(), &names(&["soft"]), owner).is_err());
        assert_eq!(std::fs::metadata(&owned).unwrap().modified().unwrap(), old);

        touch_file(held(&dir).as_fd(), &names(&["owned"]), owner).unwrap();
        assert!(std::fs::metadata(&owned).unwrap().modified().unwrap() > old);
    }

    #[test]
    fn create_temp_file_refuses_symlink_dir_and_unlinks_regular_temp() {
        use std::io::Seek;

        let dir = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        symlink(outside.path(), dir.path().join("escape")).unwrap();

        let owner = current();
        let temp = OsString::from(".spill.tmp");
        assert!(create_temp_file(held(&dir).as_fd(), &names(&["escape"]), &temp, owner).is_err());
        assert_eq!(std::fs::read_dir(outside.path()).unwrap().count(), 0);

        let mut file = create_temp_file(held(&dir).as_fd(), &names(&["sub"]), &temp, owner)
            .expect("create temp");
        assert_eq!(
            std::fs::read_dir(dir.path().join("sub")).unwrap().count(),
            0
        );
        file.write_all(b"payload").unwrap();
        file.rewind().unwrap();
        let mut out = Vec::new();
        file.read_to_end(&mut out).unwrap();
        assert_eq!(out, b"payload");
    }

    #[test]
    fn remove_dir_all_and_remove_dir_never_follow_symlink_parent_or_child() {
        let dir = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let outside_sub = outside.path().join("3");
        std::fs::create_dir(&outside_sub).unwrap();
        let victim = outside_sub.join("precious");
        std::fs::write(&victim, "keep").unwrap();

        std::fs::create_dir(dir.path().join("profiles")).unwrap();
        symlink(outside.path(), dir.path().join("profiles/providers")).unwrap();

        assert!(
            remove_dir_all(held(&dir).as_fd(), &names(&["profiles", "providers", "3"])).is_err()
        );
        assert!(remove_dir(held(&dir).as_fd(), &names(&["profiles", "providers", "3"])).is_err());
        assert_eq!(std::fs::read_to_string(&victim).unwrap(), "keep");

        let real_tree = dir.path().join("cleanme");
        std::fs::create_dir_all(real_tree.join("nested")).unwrap();
        std::fs::write(real_tree.join("nested/a"), "gone").unwrap();
        symlink(outside.path(), real_tree.join("escape")).unwrap();

        remove_dir_all(held(&dir).as_fd(), &names(&["cleanme"])).unwrap();
        assert!(!real_tree.exists());
        assert_eq!(std::fs::read_to_string(&victim).unwrap(), "keep");

        std::fs::create_dir(dir.path().join("empty")).unwrap();
        remove_dir(held(&dir).as_fd(), &names(&["empty"])).unwrap();
        assert!(!dir.path().join("empty").exists());
    }
}
