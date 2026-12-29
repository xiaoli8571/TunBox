use std::ffi::OsStr;
use std::fs::{File, OpenOptions};
use std::io;
use std::path::Path;

use super::{ReplaceError, invalid, settle, sync_parent_dir};

pub(super) fn open_regular(confined: &Path, options: &mut OpenOptions) -> io::Result<File> {
    // A blocking open of a FIFO waits for its other end.
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.custom_flags(libc::O_NONBLOCK);
    }
    let file = options.open(confined)?;
    if !file.metadata()?.is_file() {
        return Err(invalid("not a regular file"));
    }
    #[cfg(unix)]
    super::secure::clear_nonblock(&file)?;
    Ok(file)
}

pub(super) fn open_read(confined: &Path) -> io::Result<File> {
    open_regular(confined, OpenOptions::new().read(true))
}

/// Creates the temporary file of an atomic write or of an unnamed spill. A private one is
/// owner-only from creation: a mode set afterwards would leave a moment in which another user
/// can open the file and read what is written to it later.
pub(super) fn create_new(path: &Path, owner_only: bool) -> io::Result<File> {
    #[cfg(windows)]
    if owner_only {
        return super::win_secure::create_private_file(path, 0);
    }
    let mut options = OpenOptions::new();
    options.read(true).write(true).create_new(true);
    #[cfg(unix)]
    if owner_only {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    #[cfg(not(unix))]
    let _ = owner_only;
    options.open(path)
}

/// The mode asked for at creation is cut by the umask, which may take the owner's own access.
#[cfg(unix)]
pub(super) fn owner_only(file: &File) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt as _;
    file.set_permissions(std::fs::Permissions::from_mode(0o600))
}

#[cfg(not(unix))]
pub(super) fn owner_only(_file: &File) -> io::Result<()> {
    Ok(())
}

pub(super) fn write_file(
    confined: &Path,
    temp: &OsStr,
    owner_only: bool,
    fill: impl FnOnce(&mut File) -> io::Result<()>,
) -> Result<(), ReplaceError> {
    let kept = ReplaceError::Kept;
    let parent = confined
        .parent()
        .ok_or_else(|| kept(invalid("path has no parent")))?;
    std::fs::create_dir_all(parent).map_err(kept)?;
    let temp_path = parent.join(temp);
    let mut file = create_new(&temp_path, owner_only).map_err(kept)?;
    let mode = if owner_only {
        self::owner_only(&file)
    } else {
        Ok(())
    };
    let written = mode
        .and_then(|()| fill(&mut file))
        .and_then(|()| file.sync_all());
    drop(file);
    let renamed = written.and_then(|()| std::fs::rename(&temp_path, confined));
    let discard = || drop(std::fs::remove_file(&temp_path));
    settle(renamed, discard, || sync_parent_dir(parent))
}

#[cfg(all(test, unix))]
mod tests {
    use std::fs::OpenOptions;
    use std::io;
    use std::os::unix::fs::OpenOptionsExt as _;
    use std::sync::{Arc, mpsc};
    use std::time::Duration;

    use super::super::{Backend, HomeDir};

    /// `HomeDir::new` picks the elevated backend in a setuid process.
    fn plain_home(dir: &tempfile::TempDir) -> Arc<HomeDir> {
        Arc::new(HomeDir::from_backend(dir.path(), |_| Backend::Plain))
    }

    fn mkfifo(path: &std::path::Path) {
        let status = std::process::Command::new("mkfifo")
            .arg(path)
            .status()
            .unwrap();
        assert!(status.success(), "mkfifo failed: {status}");
    }

    /// The umask is the process's, so the writes run in a child of this test.
    #[test]
    fn a_private_file_stays_its_owners_to_read_whatever_the_umask() {
        use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};

        const NAME: &str = "a_private_file_stays_its_owners_to_read_whatever_the_umask";
        if std::env::var_os(NAME).is_none() {
            let child = std::process::Command::new(std::env::current_exe().unwrap())
                .args([NAME, "--test-threads=1"])
                .env(NAME, "1")
                .output()
                .unwrap();
            let out = String::from_utf8_lossy(&child.stdout);
            assert!(child.status.success(), "{out}");
            assert!(out.contains("1 passed"), "{out}");
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let owner = std::fs::metadata(dir.path()).unwrap();
        let homes = [
            plain_home(&dir),
            Arc::new(HomeDir::with_owner(dir.path(), owner.uid(), owner.gid())),
        ];
        // Under a umask that cuts nothing, a creation that asks for no mode shows.
        // SAFETY: umask has no preconditions.
        unsafe { libc::umask(0) };
        let created = |file: io::Result<std::fs::File>| {
            file.unwrap().metadata().unwrap().permissions().mode() & 0o777
        };
        assert_eq!(
            created(super::create_new(&dir.path().join("plain"), true)),
            0o600
        );
        let parent = std::fs::File::open(dir.path()).unwrap();
        let elevated = super::super::secure::create_new(
            std::os::fd::AsFd::as_fd(&parent),
            std::ffi::OsStr::new("elevated"),
            true,
        );
        assert_eq!(created(elevated), 0o600);
        // SAFETY: umask has no preconditions.
        unsafe { libc::umask(0o400) };
        for home in homes {
            home.write_private("secret", b"x").unwrap();
            let mode = std::fs::metadata(dir.path().join("secret"))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
        }
    }

    #[test]
    fn private_files_are_owner_only_from_creation() {
        use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};

        fn mode(file: &std::fs::File) -> u32 {
            file.metadata().unwrap().permissions().mode() & 0o777
        }
        let dir = tempfile::tempdir().unwrap();
        let owner = std::fs::metadata(dir.path()).unwrap();
        let homes = [
            plain_home(&dir),
            Arc::new(HomeDir::with_owner(dir.path(), owner.uid(), owner.gid())),
        ];
        for home in homes {
            // The unnamed file keeps the mode of its creation, which the umask may cut further.
            assert_eq!(mode(&home.create_temp_file(dir.path()).unwrap()) & 0o077, 0);
            home.write_private_with("secret", |file| {
                assert_eq!(mode(file), 0o600);
                Ok(())
            })
            .unwrap();
        }
    }

    type Call = fn(&HomeDir) -> io::Result<()>;

    const CALLS: [(&str, Call); 4] = [
        ("read", |home| home.read("pipe").map(drop)),
        ("read_bounded", |home| {
            home.read_bounded("pipe", 16).map(drop)
        }),
        ("open_read_entry", |home| {
            home.open_read_entry("pipe").map(drop)
        }),
        ("touch", |home| home.touch("pipe")),
    ];

    /// A blocked open never returns, so the call runs on a thread this one can give up on.
    fn refusal(home: &Arc<HomeDir>, name: &str, call: Call) -> io::Error {
        let (done, result) = mpsc::channel();
        let home = home.clone();
        std::thread::spawn(move || done.send(call(&home)));
        result
            .recv_timeout(Duration::from_secs(10))
            .unwrap_or_else(|_| panic!("{name} blocked on a FIFO"))
            .expect_err(name)
    }

    #[test]
    fn a_fifo_is_refused_without_blocking() {
        let dir = tempfile::tempdir().unwrap();
        let home = plain_home(&dir);
        let fifo = dir.path().join("pipe");
        mkfifo(&fifo);

        for (name, call) in CALLS {
            refusal(&home, name, call);
        }

        // With a reader the write opens succeed, which leaves the type check to refuse.
        let _reader = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NONBLOCK)
            .open(&fifo)
            .unwrap();
        for (name, call) in CALLS {
            let err = refusal(&home, name, call);
            assert_eq!(err.kind(), io::ErrorKind::PermissionDenied, "{name}: {err}");
        }
    }
}
