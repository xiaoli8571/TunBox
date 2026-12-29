use std::fs::File;
use std::io::{self, Write as _};
use std::path::Path;
use std::time::SystemTime;

use concord_common::budget::{BudgetExceeded, read_to_vec_bounded};

use super::{HomeDir, ReplaceError};

/// Reads `file` up to `limit` bytes. A regular file already longer is refused unread.
pub(super) fn read_file(file: File, limit: u64) -> io::Result<Vec<u8>> {
    let meta = file.metadata()?;
    check_length(&meta, limit)?;
    read_to_vec_bounded(file, limit)
}

fn check_length(meta: &std::fs::Metadata, limit: u64) -> io::Result<()> {
    if meta.is_file() && meta.len() > limit {
        let attempted = meta.len();
        return Err(BudgetExceeded { limit, attempted }.into_io());
    }
    Ok(())
}

impl HomeDir {
    pub fn write_atomic(&self, path: impl AsRef<Path>, bytes: &[u8]) -> io::Result<()> {
        Ok(self.replace_atomic(path, bytes)?)
    }

    /// Atomic write that distinguishes pre-rename failures ([`ReplaceError::Kept`]) from
    /// post-rename parent-directory sync failures ([`ReplaceError::Unsynced`]).
    pub fn replace_atomic(&self, path: impl AsRef<Path>, bytes: &[u8]) -> Result<(), ReplaceError> {
        self.replace_with(path.as_ref(), false, |file| file.write_all(bytes))
    }

    /// Streaming atomic write that distinguishes pre-rename failures ([`ReplaceError::Kept`])
    /// from post-rename parent-directory sync failures ([`ReplaceError::Unsynced`]).
    pub fn replace_atomic_with(
        &self,
        path: impl AsRef<Path>,
        fill: impl FnOnce(&mut File) -> io::Result<()>,
    ) -> Result<(), ReplaceError> {
        self.replace_with(path.as_ref(), false, fill)
    }
    /// Reads a confined file up to `limit` bytes, returning a [`BudgetExceeded`] I/O error
    /// before reading when metadata already exceeds `limit` or if the stream exceeds `limit`.
    pub fn read_bounded(&self, path: impl AsRef<Path>, limit: u64) -> io::Result<Vec<u8>> {
        let (bytes, _) = self.read_bounded_with_mtime(path, limit)?;
        Ok(bytes)
    }

    /// Reads a confined file up to `limit` bytes along with its modification time from the
    /// same open file descriptor.
    pub fn read_bounded_with_mtime(
        &self,
        path: impl AsRef<Path>,
        limit: u64,
    ) -> io::Result<(Vec<u8>, Option<SystemTime>)> {
        let file = self.open_read(path)?;
        let meta = file.metadata()?;
        check_length(&meta, limit)?;
        let modified = meta.modified().ok();
        let bytes = read_to_vec_bounded(file, limit)?;
        Ok((bytes, modified))
    }
}

#[cfg(test)]
mod tests {
    use concord_common::budget::BudgetExceeded;

    use crate::HomeDir;

    #[test]
    fn read_bounded_accepts_exact_limit_and_rejects_oversized_file() {
        let dir = tempfile::tempdir().unwrap();
        let home = HomeDir::new(dir.path());
        home.write_atomic("small.txt", b"12345").unwrap();
        let (bytes, modified) = home.read_bounded_with_mtime("small.txt", 5).unwrap();
        assert_eq!(bytes, b"12345");
        assert!(modified.is_some());

        let err = home.read_bounded("small.txt", 4).unwrap_err();
        let exceeded = BudgetExceeded::from_io(&err).expect("typed BudgetExceeded");
        assert_eq!(exceeded.limit, 4);
        assert_eq!(exceeded.attempted, 5);
    }
}
