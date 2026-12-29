#![allow(
    unsafe_code,
    reason = "loads shared libraries, and stages them through libc and the Windows API"
)]

//! Loads one of the libraries Concord ships beside itself. A packaged Concord pins each to the
//! SHA-256 it was built with, as FlClash's Helper pins the Core it starts with privileges: a
//! library swapped in beside the Core must not run in it. The bytes are checked, then loaded from
//! where nobody else can change them: an anonymous memfd on Linux, elsewhere a directory made new
//! for this process that only it may write.
//!
//! Which paths are tried is the caller's policy.

use std::ffi::CStr;
use std::fs;
use std::io::{self, Write as _};
use std::ops::Deref;
use std::path::Path;

use sha2::{Digest, Sha256};

pub struct Spec {
    pub file_name: &'static str,
    /// Names this library's staging directories, and nothing else's: a load removes the ones
    /// processes now gone left under it.
    pub stage_prefix: &'static str,
    pub memfd_name: &'static CStr,
}

#[derive(Debug)]
pub enum Error {
    Mismatch {
        path: String,
        found: Option<String>,
        pinned: &'static str,
    },
    Stage(String),
}

pub struct Library {
    lib: libloading::Library,
    /// glibc returns a loaded object for a name it has seen, and `/proc/self/fd/N` names whatever
    /// holds N now: a memfd closed here would hand the next one staged this library.
    _staged: Option<fs::File>,
}

impl Deref for Library {
    type Target = libloading::Library;

    fn deref(&self) -> &libloading::Library {
        &self.lib
    }
}

impl From<libloading::Library> for Library {
    fn from(lib: libloading::Library) -> Self {
        Library { lib, _staged: None }
    }
}

/// An empty pin is what a build script leaves where it pins nothing.
#[must_use]
pub const fn pin(variable: Option<&str>) -> Option<&str> {
    match variable {
        Some(pin) if !pin.is_empty() => Some(pin),
        _ => None,
    }
}
pub enum Opened {
    Loaded(Library),
    /// Nothing loadable at this path; the next candidate may have it.
    Missing(String),
}

/// Opens `path`: as it is without a pin, else from a checked copy of its bytes.
///
/// # Errors
///
/// A file that does not match `pinned`, or whose checked copy does not load. Neither is a reason
/// to try another path.
///
/// # Safety
///
/// Loading runs the library's initialisers in this process, and unloading it its finalisers.
/// `path` must be somewhere the caller trusts a library from, and `pinned` the hash of a library
/// it trusts: a matching hash says only that the bytes are those.
pub unsafe fn open(
    spec: &Spec,
    path: &Path,
    pinned: Option<&'static str>,
    elevated: bool,
) -> Result<Opened, Error> {
    let Some(pinned) = pinned else {
        // SAFETY: the caller vouches for `path`.
        return Ok(match unsafe { libloading::Library::new(path) } {
            Ok(lib) => Opened::Loaded(lib.into()),
            Err(err) => Opened::Missing(format!("{}: {err}", path.display())),
        });
    };
    let bytes = match read_file(path) {
        Ok(bytes) => bytes,
        Err(err) => return Ok(Opened::Missing(format!("{}: {err}", path.display()))),
    };
    check(path, &bytes, pinned, elevated)?;
    load(spec, &bytes)
        .map(Opened::Loaded)
        .map_err(|err| Error::Stage(err.to_string()))
}

fn read_file(path: &Path) -> io::Result<Vec<u8>> {
    use std::io::Read as _;
    let mut options = fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NONBLOCK | libc::O_NOCTTY);
    }
    let mut file = options.open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(io::Error::other("not a regular file"));
    }
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes)?;
    Ok(bytes)
}

/// Elevated, it keeps the hash it found to itself: the file may be one only root may read.
fn check(path: &Path, bytes: &[u8], pinned: &'static str, elevated: bool) -> Result<(), Error> {
    let found: String = Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    if found.eq_ignore_ascii_case(pinned) {
        return Ok(());
    }
    Err(Error::Mismatch {
        path: path.display().to_string(),
        found: (!elevated).then_some(found),
        pinned,
    })
}

#[cfg(target_os = "linux")]
fn load(spec: &Spec, bytes: &[u8]) -> io::Result<Library> {
    use std::os::fd::{AsRawFd, FromRawFd};
    // SAFETY: a valid NUL-terminated name and flags; the result is checked below.
    let fd = unsafe { libc::memfd_create(spec.memfd_name.as_ptr(), libc::MFD_CLOEXEC) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `fd` was just created and nothing else owns it.
    let mut file = unsafe { fs::File::from_raw_fd(fd) };
    file.write_all(bytes)?;
    let path = format!("/proc/self/fd/{}", file.as_raw_fd());
    // SAFETY: as in `open`; the bytes are the checked library, which nobody else can reach.
    let lib = unsafe { libloading::Library::new(path) }.map_err(io::Error::other)?;
    Ok(Library {
        lib,
        _staged: Some(file),
    })
}

#[cfg(not(target_os = "linux"))]
fn load(spec: &Spec, bytes: &[u8]) -> io::Result<Library> {
    let root = stage_root(concord_platform::is_setuid_elevated())?;
    let copy = stage(spec, bytes, &root)?;
    // SAFETY: as in `open`; the copy is the checked library in a directory only this process's
    // user may write.
    let lib = unsafe { libloading::Library::new(&copy) }.map_err(io::Error::other)?;
    remove_stale(spec, &root, copy.parent());
    Ok(lib.into())
}

#[cfg(all(unix, not(target_os = "linux")))]
fn stage_root(elevated: bool) -> io::Result<std::path::PathBuf> {
    if elevated {
        trusted_root(&own_temp_dir()?)
    } else {
        Ok(std::env::temp_dir())
    }
}

#[cfg(windows)]
fn stage_root(_elevated: bool) -> io::Result<std::path::PathBuf> {
    Ok(std::env::temp_dir())
}

/// Kept per user under `/var/folders`, not taken from the environment the caller set.
#[cfg(target_vendor = "apple")]
fn own_temp_dir() -> io::Result<std::path::PathBuf> {
    use std::os::unix::ffi::OsStringExt;
    let mut buf = vec![0u8; 1024];
    // SAFETY: `buf` is writable for its whole length, which is passed with it.
    let len = unsafe {
        libc::confstr(
            libc::_CS_DARWIN_USER_TEMP_DIR,
            buf.as_mut_ptr().cast(),
            buf.len(),
        )
    };
    if len == 0 {
        return Err(io::Error::last_os_error());
    }
    if len > buf.len() {
        return Err(io::Error::other(
            "the temporary directory's path is too long",
        ));
    }
    buf.truncate(len - 1);
    Ok(std::ffi::OsString::from_vec(buf).into())
}

#[cfg(all(unix, not(any(target_os = "linux", target_vendor = "apple"))))]
fn own_temp_dir() -> io::Result<std::path::PathBuf> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "no directory to stage the library in that only this user may change",
    ))
}

/// Refused unless root or this user owns each level, so nobody else can replace what is staged.
#[cfg(all(unix, any(not(target_os = "linux"), test)))]
fn trusted_root(dir: &Path) -> io::Result<std::path::PathBuf> {
    use std::os::unix::fs::MetadataExt;
    // SAFETY: geteuid has no preconditions.
    let euid = unsafe { libc::geteuid() };
    let resolved = fs::canonicalize(dir)?;
    for dir in resolved.ancestors() {
        let meta = fs::metadata(dir)?;
        if (meta.uid() != 0 && meta.uid() != euid) || meta.mode() & 0o022 != 0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("{} may be changed by other users", dir.display()),
            ));
        }
    }
    Ok(resolved)
}

/// Writes the checked bytes into a directory made new for this process under `temp`.
#[cfg(any(not(target_os = "linux"), test))]
fn stage(spec: &Spec, bytes: &[u8], temp: &Path) -> io::Result<std::path::PathBuf> {
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |since| since.as_nanos());
    let dir = temp.join(format!(
        "{}{}-{stamp}",
        spec.stage_prefix,
        std::process::id()
    ));
    private_dir(&dir)?;
    let copy = dir.join(spec.file_name);
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o500);
    }
    options.open(&copy)?.write_all(bytes)?;
    Ok(copy)
}

/// Copies earlier starts left, once this one loaded its own (`keep`). A running process's copy
/// stays: it may have staged it and not loaded it yet.
#[cfg(any(not(target_os = "linux"), test))]
fn remove_stale(spec: &Spec, temp: &Path, keep: Option<&Path>) {
    let Ok(entries) = fs::read_dir(temp) else {
        return;
    };
    for entry in entries.flatten() {
        let abandoned = entry
            .file_name()
            .to_str()
            .and_then(|name| name.strip_prefix(spec.stage_prefix))
            .is_some_and(|rest| !staged_by_another_running_process(rest));
        if abandoned && Some(entry.path().as_path()) != keep && owned(&entry.path()) {
            let _ = fs::remove_dir_all(entry.path());
        }
    }
}

/// `rest` is what `stage` puts after the prefix: `<pid>-<stamp>`.
#[cfg(any(not(target_os = "linux"), test))]
fn staged_by_another_running_process(rest: &str) -> bool {
    let pid = rest.split_once('-').and_then(|(pid, _)| pid.parse().ok());
    pid.is_some_and(|pid| pid != std::process::id() && process_exists(pid))
}

#[cfg(all(unix, any(not(target_os = "linux"), test)))]
fn process_exists(pid: u32) -> bool {
    let Ok(pid @ 1..) = libc::pid_t::try_from(pid) else {
        return false;
    };
    // SAFETY: signal 0 is not delivered; the call only looks the process up.
    let found = unsafe { libc::kill(pid, 0) } == 0;
    found || io::Error::last_os_error().raw_os_error() != Some(libc::ESRCH)
}

#[cfg(windows)]
fn process_exists(pid: u32) -> bool {
    use windows_sys::Win32::Foundation::{CloseHandle, ERROR_INVALID_PARAMETER, WAIT_OBJECT_0};
    use windows_sys::Win32::System::Threading::{
        OpenProcess, PROCESS_SYNCHRONIZE, WaitForSingleObject,
    };
    // SAFETY: takes no pointers; the handle is checked and closed below.
    let process = unsafe { OpenProcess(PROCESS_SYNCHRONIZE, 0, pid) };
    if process.is_null() {
        let refused = io::Error::last_os_error().raw_os_error();
        return refused != i32::try_from(ERROR_INVALID_PARAMETER).ok();
    }
    // A process that exited keeps its id, signalled, while anyone holds a handle to it.
    // SAFETY: `process` is the live handle opened above.
    let exited = unsafe { WaitForSingleObject(process, 0) } == WAIT_OBJECT_0;
    // SAFETY: as above, and it is not used after this.
    unsafe { CloseHandle(process) };
    !exited
}

#[cfg(all(unix, any(not(target_os = "linux"), test)))]
fn owned(path: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    // SAFETY: geteuid has no preconditions.
    fs::symlink_metadata(path)
        .is_ok_and(|meta| meta.is_dir() && meta.uid() == unsafe { libc::geteuid() })
}

#[cfg(all(unix, any(not(target_os = "linux"), test)))]
fn private_dir(dir: &Path) -> io::Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    fs::DirBuilder::new().mode(0o700).create(dir)
}

#[cfg(windows)]
fn owned(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|meta| meta.is_dir())
}

/// A protected DACL for SYSTEM, Administrators and the directory's owner, inherited by the copy:
/// the rights FlClash's Helper requires of its own install directory.
#[cfg(windows)]
fn private_dir(dir: &Path) -> io::Result<()> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Authorization::{
        ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
    };
    use windows_sys::Win32::Security::{PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES};
    use windows_sys::Win32::Storage::FileSystem::CreateDirectoryW;

    let sddl: Vec<u16> = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;OW)\0"
        .encode_utf16()
        .collect();
    let mut descriptor: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
    // SAFETY: `sddl` is NUL-terminated and `descriptor` receives a LocalAlloc'd descriptor,
    // freed below.
    let parsed = unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            SDDL_REVISION_1,
            &mut descriptor,
            std::ptr::null_mut(),
        )
    };
    if parsed == 0 {
        return Err(io::Error::last_os_error());
    }
    let attributes = SECURITY_ATTRIBUTES {
        nLength: u32::try_from(size_of::<SECURITY_ATTRIBUTES>()).unwrap_or(u32::MAX),
        lpSecurityDescriptor: descriptor,
        bInheritHandle: 0,
    };
    let wide: Vec<u16> = dir.as_os_str().encode_wide().chain(Some(0)).collect();
    // SAFETY: `wide` is NUL-terminated and `attributes` points to a live descriptor.
    let made = unsafe { CreateDirectoryW(wide.as_ptr(), &attributes) };
    let err = io::Error::last_os_error();
    // SAFETY: `descriptor` came from the conversion above and is not used after this.
    unsafe { LocalFree(descriptor) };
    if made == 0 { Err(err) } else { Ok(()) }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SPEC: Spec = Spec {
        file_name: "libsample.so",
        stage_prefix: "concord-sample-",
        memfd_name: c"concord-sample",
    };

    #[test]
    fn what_the_build_script_leaves_empty_is_no_pin() {
        assert_eq!(pin(Some("")), None);
        assert_eq!(pin(None), None);
        assert_eq!(pin(Some("ab")), Some("ab"));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn two_pinned_libraries_loaded_in_turn_are_each_themselves() {
        let temp = tempfile::tempdir().unwrap();
        let build = |value: u8| {
            let source = temp.path().join(format!("lib{value}.c"));
            fs::write(&source, format!("int which(void) {{ return {value}; }}\n")).unwrap();
            let out = temp.path().join(format!("lib{value}.so"));
            let status = std::process::Command::new("cc")
                .args(["-shared", "-fPIC", "-o"])
                .arg(&out)
                .arg(&source)
                .status()
                .unwrap();
            assert!(status.success());
            let pin = Sha256::digest(fs::read(&out).unwrap())
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>();
            (out, &*pin.leak())
        };
        let which = |path: &Path, pin: &'static str| {
            // SAFETY: the library was compiled above from a source with no initialisers.
            let opened = unsafe { open(&SPEC, path, Some(pin), false) };
            let Ok(Opened::Loaded(lib)) = opened else {
                panic!("{} did not load", path.display());
            };
            // SAFETY: `which` takes nothing and returns an int, as compiled above.
            let value = unsafe { lib.get::<unsafe extern "C" fn() -> i32>(b"which").unwrap()() };
            std::mem::forget(lib);
            value
        };
        for order in [[1, 2], [4, 3]] {
            for value in order {
                let (path, pin) = build(value);
                assert_eq!(which(&path, pin), i32::from(value));
            }
        }
    }

    #[test]
    fn a_library_that_does_not_match_its_pin_is_refused() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("lib");
        fs::write(&path, b"not the library").unwrap();
        let pin = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
        for elevated in [false, true] {
            // SAFETY: the file is no library, so nothing in it can run.
            let opened = unsafe { open(&SPEC, &path, Some(pin), elevated) };
            let Err(Error::Mismatch { found, .. }) = opened else {
                panic!("the pin was not held against the file");
            };
            assert_eq!(found.is_some(), !elevated);
        }
        assert!(check(&path, b"", pin, true).is_ok());
    }

    #[cfg(unix)]
    #[test]
    fn only_a_regular_file_is_read_as_the_library() {
        use std::os::unix::fs::symlink;
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::time::Duration;

        let temp = tempfile::tempdir().unwrap();
        let fifo = temp.path().join("fifo");
        let made = std::process::Command::new("mkfifo").arg(&fifo).status();
        assert!(made.unwrap().success());
        let fifo_link = temp.path().join("fifo-link");
        symlink(&fifo, &fifo_link).unwrap();
        assert!(read_file(&fifo).is_err());
        assert!(read_file(&fifo_link).is_err());
        assert!(read_file(temp.path()).is_err());

        let file = temp.path().join("lib");
        fs::write(&file, b"library").unwrap();
        let file_link = temp.path().join("file-link");
        symlink(&file, &file_link).unwrap();
        assert_eq!(read_file(&file).unwrap(), b"library");
        assert_eq!(read_file(&file_link).unwrap(), b"library");

        let target = temp.path().join("swap");
        let stage_link = temp.path().join("swap-next");
        symlink(&file, &target).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let swapper = {
            let stop = stop.clone();
            let (file, fifo, target, stage_link) = (file, fifo, target.clone(), stage_link);
            std::thread::spawn(move || {
                let mut to_fifo = true;
                while !stop.load(Ordering::Relaxed) {
                    let _ = fs::remove_file(&stage_link);
                    let src = if to_fifo { &fifo } else { &file };
                    if symlink(src, &stage_link).is_ok() {
                        let _ = fs::rename(&stage_link, &target);
                    }
                    to_fifo = !to_fifo;
                }
            })
        };
        let (done_tx, done_rx) = std::sync::mpsc::channel();
        let reader = {
            let target = target.clone();
            std::thread::spawn(move || {
                for _ in 0..400 {
                    if let Ok(bytes) = read_file(&target) {
                        assert_eq!(bytes, b"library");
                    }
                }
                let _ = done_tx.send(());
            })
        };
        let finished = done_rx.recv_timeout(Duration::from_secs(2)).is_ok();
        stop.store(true, Ordering::Relaxed);
        let _ = swapper.join();
        if finished {
            reader.join().unwrap();
        }
        assert!(finished, "read_file blocked on a path swapped to a FIFO");
    }

    #[test]
    fn a_copy_lands_in_a_fresh_private_directory_and_old_ones_go_once_it_is_loaded() {
        let temp = tempfile::tempdir().unwrap();
        let stale = temp
            .path()
            .join(format!("{}{}-1", SPEC.stage_prefix, i32::MAX));
        fs::create_dir(&stale).unwrap();
        fs::write(stale.join(SPEC.file_name), b"old").unwrap();
        let unrelated = temp.path().join("concord-other-1");
        fs::create_dir(&unrelated).unwrap();

        let copy = stage(&SPEC, b"library", temp.path()).unwrap();
        assert_eq!(fs::read(&copy).unwrap(), b"library");
        assert!(stale.exists(), "a copy goes only once this one is loaded");
        remove_stale(&SPEC, temp.path(), copy.parent());
        assert!(!stale.exists() && unrelated.exists() && copy.exists());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let dir_mode = fs::metadata(copy.parent().unwrap())
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(dir_mode & 0o777, 0o700);
            let file_mode = fs::metadata(&copy).unwrap().permissions().mode();
            assert_eq!(file_mode & 0o777, 0o500);
        }
        let again = stage(&SPEC, b"again", temp.path()).unwrap();
        assert!(copy.exists(), "staging leaves another start's copy alone");
        remove_stale(&SPEC, temp.path(), again.parent());
        assert!(!copy.exists() && again.exists());
    }

    #[test]
    fn a_copy_another_process_has_yet_to_load_outlives_this_ones_cleanup() {
        use std::io::{BufRead as _, BufReader, Read as _};
        use std::process::{Command, Stdio};

        const ROOT: &str = "CONCORD_DYLIB_TEST_STAGE_ROOT";
        const STAGED: &str = "staged";
        if let Some(root) = std::env::var_os(ROOT) {
            let copy = stage(&SPEC, b"theirs", Path::new(&root)).unwrap();
            println!("\n{STAGED}");
            io::stdin().read_exact(&mut [0]).unwrap();
            assert_eq!(fs::read(&copy).unwrap(), b"theirs");
            return;
        }

        let temp = tempfile::tempdir().unwrap();
        let module = module_path!().split_once("::").unwrap().1;
        let name =
            format!("{module}::a_copy_another_process_has_yet_to_load_outlives_this_ones_cleanup");
        let mut other = Command::new(std::env::current_exe().unwrap())
            .args([name.as_str(), "--exact", "--nocapture"])
            .env(ROOT, temp.path())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut out = BufReader::new(other.stdout.take().unwrap());
        let mut line = String::new();
        while line.trim_end() != STAGED {
            line.clear();
            assert_ne!(
                out.read_line(&mut line).unwrap(),
                0,
                "the other process staged nothing"
            );
        }

        let own = stage(&SPEC, b"ours", temp.path()).unwrap();
        remove_stale(&SPEC, temp.path(), own.parent());
        other.stdin.take().unwrap().write_all(&[0]).unwrap();
        out.read_to_string(&mut line).unwrap();
        assert!(other.wait().unwrap().success(), "{line}");

        assert_eq!(fs::read_dir(temp.path()).unwrap().count(), 2);
        remove_stale(&SPEC, temp.path(), own.parent());
        let left: Vec<_> = fs::read_dir(temp.path())
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .collect();
        assert_eq!(
            left,
            [own.parent().unwrap()],
            "it goes once its process has"
        );
    }

    #[cfg(unix)]
    #[test]
    fn an_elevated_copy_is_staged_only_where_nobody_else_may_write_it_or_above_it() {
        use std::os::unix::fs::PermissionsExt;
        let mode = |dir: &Path, mode| fs::set_permissions(dir, fs::Permissions::from_mode(mode));
        let temp = tempfile::tempdir().unwrap();
        let open = temp.path().join("open");
        let inner = open.join("inner");
        fs::create_dir_all(&inner).unwrap();
        mode(&open, 0o777).unwrap();
        mode(&inner, 0o700).unwrap();
        let open_canonical = fs::canonicalize(&open).unwrap().display().to_string();
        for refused in [&open, &inner] {
            let err = trusted_root(refused).unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
            assert_eq!(
                err.to_string(),
                format!("{open_canonical} may be changed by other users"),
            );
        }
    }

    #[cfg(target_vendor = "apple")]
    #[test]
    fn only_root_acting_for_a_user_stages_outside_tmpdir_not_setgid_or_another_user() {
        assert!(!concord_platform::is_setuid_elevated());
        let own = fs::canonicalize(own_temp_dir().unwrap()).unwrap();
        let tmp = std::env::temp_dir();
        assert_eq!(
            stage_root(concord_platform::is_setuid_elevated_for(0, 501)).unwrap(),
            own
        );
        for (euid, uid) in [(0, 0), (502, 501), (501, 501)] {
            assert_eq!(
                stage_root(concord_platform::is_setuid_elevated_for(euid, uid)).unwrap(),
                tmp,
                "euid={euid}, uid={uid}",
            );
        }
    }
}
