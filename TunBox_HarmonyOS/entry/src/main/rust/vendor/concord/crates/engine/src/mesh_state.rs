//! The file a joined network remembers in, inside the home directory.

use std::io;
use std::path::PathBuf;
use std::sync::Arc;

use concord_common::mesh::StateFile;
use concord_platform::{HomeDir, ReplaceError};

pub(crate) struct HomeFile {
    home: Arc<HomeDir>,
    path: PathBuf,
}

impl HomeFile {
    pub(crate) fn new(home: Arc<HomeDir>, path: impl Into<PathBuf>) -> HomeFile {
        let path = path.into();
        HomeFile { home, path }
    }
}

fn missing_is<T>(result: io::Result<T>, absent: T) -> io::Result<T> {
    match result {
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(absent),
        other => other,
    }
}

/// A write that failed after the new file was in place has replaced it, which is what
/// `StateFile::replace` reports; only one that kept the old file is its failure.
fn replaced(written: Result<(), ReplaceError>) -> io::Result<()> {
    match written {
        Ok(()) => Ok(()),
        Err(ReplaceError::Unsynced(err)) => {
            tracing::warn!("a state file was replaced and may not survive a power loss: {err}");
            Ok(())
        }
        Err(ReplaceError::Kept(err)) => Err(err),
    }
}

impl StateFile for HomeFile {
    fn read(&self) -> io::Result<Option<Vec<u8>>> {
        missing_is(self.home.read(&self.path).map(Some), None)
    }

    fn replace(&self, content: &[u8]) -> io::Result<()> {
        replaced(self.home.replace_private(&self.path, content))
    }

    fn remove(&self) -> io::Result<()> {
        missing_is(self.home.remove_file(&self.path), ())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn file_in(dir: &tempfile::TempDir) -> HomeFile {
        HomeFile::new(Arc::new(HomeDir::new(dir.path())), "net/state.json")
    }

    fn names(dir: &tempfile::TempDir) -> Vec<String> {
        let entries = std::fs::read_dir(dir.path().join("net")).unwrap();
        entries
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .collect()
    }

    #[test]
    fn a_file_is_absent_until_written_and_replaced_whole() {
        let dir = tempfile::tempdir().unwrap();
        let file = file_in(&dir);
        assert_eq!(file.read().unwrap(), None);
        file.remove().unwrap();

        file.replace(b"first, and longer").unwrap();
        file.replace(b"second").unwrap();
        assert_eq!(file.read().unwrap().as_deref(), Some(&b"second"[..]));
        assert_eq!(names(&dir), ["state.json"]);

        file.remove().unwrap();
        assert_eq!(file.read().unwrap(), None);
    }

    #[cfg(unix)]
    #[test]
    fn a_write_that_fails_before_the_rename_leaves_the_old_file() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let file = file_in(&dir);
        file.replace(b"old").unwrap();
        let parent = dir.path().join("net");
        std::fs::set_permissions(&parent, std::fs::Permissions::from_mode(0o500)).unwrap();
        let refused = [file.replace(b"new"), file.replace(b"old")];
        std::fs::set_permissions(&parent, std::fs::Permissions::from_mode(0o700)).unwrap();

        assert!(refused.iter().all(Result::is_err), "{refused:?}");
        assert_eq!(file.read().unwrap().as_deref(), Some(&b"old"[..]));
        assert_eq!(names(&dir), ["state.json"]);
    }

    #[test]
    fn a_failure_after_the_rename_counts_as_written_and_one_before_it_does_not() {
        let failed = || io::Error::other("failed");
        assert!(replaced(Err(ReplaceError::Unsynced(failed()))).is_ok());
        assert!(replaced(Err(ReplaceError::Kept(failed()))).is_err());
    }
}
