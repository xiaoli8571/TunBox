use std::io;
use std::path::Path;

#[cfg(unix)]
use super::secure;
#[cfg(windows)]
use super::win_secure;
use super::{CallerScope, HomeDir, Resolved};

#[cfg(unix)]
pub(super) fn is_unsupported_dir_sync(err: &io::Error) -> bool {
    matches!(
        err.kind(),
        io::ErrorKind::InvalidInput | io::ErrorKind::Unsupported
    ) || err.raw_os_error() == Some(libc::EINVAL)
        || err.raw_os_error() == Some(libc::ENOTSUP)
        || err.raw_os_error() == Some(libc::EOPNOTSUPP)
}

#[cfg(unix)]
pub(super) fn sync_parent_dir(parent: &Path) -> io::Result<()> {
    use std::fs::OpenOptions;
    use std::os::unix::fs::OpenOptionsExt as _;
    // Without O_DIRECTORY a FIFO here would block until a writer opens it.
    let dir = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY)
        .open(parent)?;
    match dir.sync_all() {
        Err(err) if is_unsupported_dir_sync(&err) => Ok(()),
        other => other,
    }
}

#[cfg(not(unix))]
pub(super) fn sync_parent_dir(_parent: &Path) -> io::Result<()> {
    Ok(())
}

impl HomeDir {
    /// Returns `true` only when `path` is a regular file (never following symlinks, rejecting
    /// directories, FIFOs, sockets, and hard-linked files on elevated backends).
    pub fn is_regular_file(&self, path: impl AsRef<Path>) -> io::Result<bool> {
        let opened = match self.resolve(path)? {
            Resolved::Plain(confined) => {
                return match std::fs::symlink_metadata(&confined) {
                    Ok(meta) => Ok(meta.file_type().is_file()),
                    Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(false),
                    Err(err) => Err(err),
                };
            }
            #[cfg(unix)]
            Resolved::Unix { base, names, .. } => secure::open_read_entry(base, &names),
            #[cfg(windows)]
            Resolved::Windows { base, names, guard } => {
                win_secure::open_read_entry(&base, &names, guard)
            }
        };
        match opened {
            Ok(super::HomeEntry::File { .. }) => Ok(true),
            Ok(super::HomeEntry::Dir(_)) => Ok(false),
            Err(err)
                if matches!(
                    err.kind(),
                    io::ErrorKind::NotFound | io::ErrorKind::PermissionDenied
                ) =>
            {
                Ok(false)
            }
            Err(err) => Err(err),
        }
    }

    /// Whether `a` and `b` lead to one file where this home reads a caller's file.
    pub fn same_file(&self, a: impl AsRef<Path>, b: impl AsRef<Path>) -> bool {
        let id = |path: &Path| match self.is_elevated() {
            true => self.confine(path).and_then(|path| identity(&path)),
            false => identity(path),
        };
        matches!((id(a.as_ref()), id(b.as_ref())), (Ok(a), Ok(b)) if a == b)
    }

    /// [`same_file`](Self::same_file) where [`read_scoped`](Self::read_scoped) reads.
    pub fn same_scoped(scope: &CallerScope, a: impl AsRef<Path>, b: impl AsRef<Path>) -> bool {
        match scope {
            CallerScope::Embedded {
                home: Some(home), ..
            } => home.same_file(a, b),
            _ => matches!((identity(a.as_ref()), identity(b.as_ref())), (Ok(a), Ok(b)) if a == b),
        }
    }
}

#[cfg(unix)]
fn identity(path: &Path) -> io::Result<(u64, u64)> {
    use std::os::unix::fs::MetadataExt as _;
    std::fs::metadata(path).map(|meta| (meta.dev(), meta.ino()))
}

#[cfg(not(unix))]
fn identity(path: &Path) -> io::Result<std::path::PathBuf> {
    std::fs::canonicalize(path)
}

#[cfg(all(test, unix))]
mod tests {
    use std::io;
    use std::os::unix::fs::MetadataExt as _;

    use super::super::{Backend, HomeDir};

    #[test]
    fn only_a_regular_file_of_one_link_counts_when_elevated() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("file"), b"x").unwrap();
        std::fs::create_dir(dir.path().join("dir")).unwrap();
        std::fs::write(dir.path().join("linked"), b"x").unwrap();
        std::fs::hard_link(dir.path().join("linked"), dir.path().join("alias")).unwrap();
        std::os::unix::fs::symlink(dir.path().join("file"), dir.path().join("soft")).unwrap();
        let owner = std::fs::metadata(dir.path()).unwrap();

        for (home, linked) in [
            (HomeDir::from_backend(dir.path(), |_| Backend::Plain), true),
            (
                HomeDir::with_owner(dir.path(), owner.uid(), owner.gid()),
                false,
            ),
        ] {
            for (name, expected) in [
                ("file", true),
                ("dir", false),
                ("missing", false),
                ("alias", linked),
            ] {
                assert_eq!(home.is_regular_file(name).unwrap(), expected, "{name}");
            }
            let err = home.is_regular_file("soft").unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
        }
    }

    #[test]
    fn one_file_is_told_by_where_the_home_reads_it() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("config.yaml"), b"x").unwrap();
        std::fs::write(dir.path().join("other.yaml"), b"x").unwrap();
        let owner = std::fs::metadata(dir.path()).unwrap();
        let elevated = HomeDir::with_owner(dir.path(), owner.uid(), owner.gid());
        let plain = HomeDir::from_backend(dir.path(), |_| Backend::Plain);
        let working = dir.path().join("config.yaml");
        let spelled = dir.path().join("missing/../config.yaml");
        assert!(elevated.same_file(&spelled, &working));
        assert!(!plain.same_file(&spelled, &working));
        for home in [&elevated, &plain] {
            assert!(home.same_file(dir.path().join("./config.yaml"), &working));
            assert!(!home.same_file(dir.path().join("other.yaml"), &working));
            assert!(!home.same_file(dir.path().join("gone.yaml"), dir.path().join("gone.yaml")));
        }
    }
}
