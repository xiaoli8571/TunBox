use std::ffi::{OsStr, OsString};
use std::fs::File;
use std::io;
use std::os::fd::{AsFd as _, BorrowedFd, OwnedFd};
use std::os::unix::fs::{MetadataExt, fchown};

use super::secure;

type Listed = (secure::DirStream, Vec<OsString>);

fn listed(dir: OwnedFd) -> io::Result<Listed> {
    let stream = secure::DirStream::open(dir)?;
    let names = stream.list_entries()?.into_iter().map(|(name, _)| name);
    let names = names.collect();
    Ok((stream, names))
}

/// Offers `change` the entry if it is a directory or a single-link file another user owns,
/// and returns it if it is a directory. What is judged is the object opened.
fn visit(
    parent: BorrowedFd<'_>,
    name: &OsStr,
    uid: u32,
    change: &mut impl FnMut(&File),
) -> io::Result<Option<OwnedFd>> {
    let (kind, owner) = secure::stat_at(parent, name)?;
    // A hard link is skipped so it cannot smuggle in an inode owned elsewhere.
    if kind != libc::S_IFDIR && (kind != libc::S_IFREG || owner == uid) {
        return Ok(None);
    }
    let flags = libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK;
    let file = File::from(secure::openat(parent, name, flags, 0)?);
    let meta = file.metadata()?;
    if meta.uid() != uid && (meta.is_dir() || meta.is_file() && meta.nlink() <= 1) {
        change(&file);
    }
    Ok(meta.is_dir().then(|| file.into()))
}

/// Walks below `root` relative to each open parent without following a link, so nothing swapped
/// into a path moves the walk or a change of owner outside it.
fn walk(root: BorrowedFd<'_>, uid: u32, mut change: impl FnMut(&File)) -> io::Result<()> {
    let mut stack = vec![listed(secure::open_dir(root, &[], None)?)?];
    while let Some((dir, names)) = stack.last_mut() {
        let Some(name) = names.pop() else {
            stack.pop();
            continue;
        };
        match visit(dir.as_fd(), &name, uid, &mut change)
            .and_then(|sub| sub.map(listed).transpose())
        {
            Ok(Some(below)) => stack.push(below),
            Ok(None) => {}
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(err) => tracing::warn!("reclaim {}: {err}", name.display()),
        }
    }
    Ok(())
}

pub fn reclaim_home(root: &File, uid: u32, gid: u32) -> usize {
    if !root.metadata().is_ok_and(|meta| meta.uid() == uid) {
        return 0;
    }
    let (mut found, mut reclaimed) = (0, 0);
    let walked = walk(root.as_fd(), uid, |file| {
        found += 1;
        match fchown(file, Some(uid), Some(gid)) {
            Ok(()) => reclaimed += 1,
            Err(err) => tracing::warn!("reclaim: {err}"),
        }
    });
    if let Err(err) = walked {
        tracing::warn!("reclaim: {err}");
    }
    if found > 0 {
        tracing::info!("reclaimed {reclaimed} of {found} elevated entries");
    }
    reclaimed
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::os::unix::ffi::OsStrExt as _;
    use std::os::unix::fs::symlink;
    use std::path::Path;

    use super::*;

    fn ids(dir: &Path) -> (u32, u32) {
        let meta = fs::metadata(dir).unwrap();
        (meta.uid(), meta.gid())
    }

    fn inode(path: &Path) -> u64 {
        fs::symlink_metadata(path).unwrap().ino()
    }

    /// The inodes the walk would hand back to a user who owns none of them.
    fn offered(home: &Path) -> Vec<u64> {
        let root = File::open(home).unwrap();
        let mut inodes = Vec::new();
        walk(root.as_fd(), ids(home).0 + 1, |file| {
            inodes.push(file.metadata().unwrap().ino());
        })
        .unwrap();
        inodes.sort_unstable();
        inodes
    }

    #[test]
    fn only_another_users_directories_and_single_link_files_are_offered() {
        let home = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let (uid, _) = ids(home.path());
        let nested = home.path().join("profiles/providers");
        fs::create_dir_all(&nested).unwrap();
        fs::write(nested.join("abc"), "proxies: []\n").unwrap();
        fs::write(home.path().join("linked"), "x").unwrap();
        fs::hard_link(home.path().join("linked"), home.path().join("alias")).unwrap();
        fs::write(outside.path().join("secret"), "secret").unwrap();
        symlink(outside.path(), home.path().join("escape")).unwrap();
        symlink(nested.join("abc"), home.path().join("soft")).unwrap();
        let fifo = std::ffi::CString::new(home.path().join("pipe").as_os_str().as_bytes()).unwrap();
        // SAFETY: `fifo` is NUL-terminated.
        assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0);

        let mut expected = [
            inode(&home.path().join("profiles")),
            inode(&nested),
            inode(&nested.join("abc")),
        ];
        expected.sort_unstable();
        assert_eq!(offered(home.path()), expected);

        let root = File::open(home.path()).unwrap();
        walk(root.as_fd(), uid, |_| panic!("the owner's own entry")).unwrap();
    }

    #[test]
    fn only_a_home_the_caller_owns_is_reclaimed() {
        let home = tempfile::tempdir().unwrap();
        let (uid, gid) = ids(home.path());
        fs::write(home.path().join("provider"), "proxies: []\n").unwrap();
        let root = File::open(home.path()).unwrap();
        assert_eq!(reclaim_home(&root, uid + 1, gid), 0);
        assert_eq!(reclaim_home(&root, uid, gid), 0);
    }
}
