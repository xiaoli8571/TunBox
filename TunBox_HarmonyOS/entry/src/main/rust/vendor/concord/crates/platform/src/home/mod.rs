mod bounded;
mod ops;
mod string_map;
mod subdir;
#[cfg(unix)]
use self::ops::is_unsupported_dir_sync;
use self::ops::sync_parent_dir;
pub use string_map::StringMapFile;
mod plain;
#[cfg(unix)]
mod reclaim;
#[cfg(unix)]
mod secure;
#[cfg(any(windows, test))]
mod win_policy;
#[cfg(windows)]
mod win_secure;

use std::ffi::OsString;
use std::fs::{File, Metadata, OpenOptions};
use std::io::{self, Read as _, Write};
#[cfg(unix)]
use std::os::fd::{AsFd as _, BorrowedFd};
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

/// Identifies whether a caller-supplied file path crosses an embedded host boundary or comes
/// from a standalone CLI / direct library call.
#[derive(Clone, Debug)]
pub enum CallerScope {
    /// Standalone CLI (`concord -t`, `concord run`) or direct library/test call without an
    /// embedded host boundary: always uses ordinary filesystem reads.
    Standalone,
    /// Embedded host core (`Control::host_owned() == true`): if `Some(home)` and elevated,
    /// confines strictly inside `home` via handle-relative `HomeDir` I/O; if `None` while
    /// elevated (`elevated_uninit || HomeDir::process_is_elevated()`), fails closed with
    /// `PermissionDenied`; when unprivileged, preserves ordinary reads (external paths and
    /// shared-store symlinks).
    Embedded {
        home: Option<Arc<HomeDir>>,
        elevated_uninit: bool,
    },
}

impl CallerScope {
    pub fn embedded(home: Option<Arc<HomeDir>>, elevated_uninit: bool) -> Self {
        CallerScope::Embedded {
            home,
            elevated_uninit,
        }
    }
}

/// A confined entry opened for reading via [`HomeDir::open_read_entry`].
pub enum HomeEntry {
    File { file: File, meta: Metadata },
    Dir(HomeReadDir),
}

/// A confined directory opened for reading via [`HomeDir::open_read_entry`].
///
/// Listing directory children is deferred until [`Self::read_entries`] is called so callers that
/// only need metadata (e.g. redirects, `index.html` checks, or `304 Not Modified`) avoid walking
/// the directory.
pub struct HomeReadDir {
    meta: Metadata,
    inner: HomeReadDirInner,
}

enum HomeReadDirInner {
    Path(PathBuf),
    #[cfg(unix)]
    Unix(secure::DirStream),
    #[cfg(windows)]
    Windows(File),
}

impl HomeReadDir {
    pub fn metadata(&self) -> &Metadata {
        &self.meta
    }

    pub fn read_entries(self) -> io::Result<Vec<(String, bool)>> {
        let listed = match self.inner {
            HomeReadDirInner::Path(path) => {
                let mut entries = Vec::new();
                for entry in std::fs::read_dir(path)? {
                    let entry = entry?;
                    let is_dir = match entry.file_type() {
                        Ok(ft) => ft.is_dir(),
                        Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
                        Err(err) => return Err(err),
                    };
                    entries.push((entry.file_name(), is_dir));
                }
                entries
            }
            #[cfg(unix)]
            HomeReadDirInner::Unix(stream) => stream.list_entries()?,
            #[cfg(windows)]
            HomeReadDirInner::Windows(file) => win_secure::list_children_with_type(&file)?,
        };
        Ok(listed
            .into_iter()
            .map(|(name, is_dir)| (name.to_string_lossy().into_owned(), is_dir))
            .collect())
    }
}

#[derive(Debug, PartialEq, Eq)]
enum Backend {
    Plain,
    #[cfg(unix)]
    Unix(secure::Root),
    #[cfg(windows)]
    Windows(win_secure::Guard),
}

enum Resolved<'a> {
    Plain(PathBuf),
    #[cfg(unix)]
    Unix {
        base: BorrowedFd<'a>,
        names: Vec<OsString>,
        owner: &'a secure::Owner,
    },
    #[cfg(windows)]
    Windows {
        base: PathBuf,
        names: Vec<OsString>,
        guard: &'a win_secure::Guard,
    },
}

impl Backend {
    fn detect(root: &Path) -> Self {
        #[cfg(unix)]
        if let Some(owner) = secure::Owner::detect() {
            return Self::Unix(secure::Root::open(root, owner));
        }
        #[cfg(not(unix))]
        let _ = root;
        #[cfg(windows)]
        if let Some(guard) = win_secure::Guard::detect() {
            return Self::Windows(guard);
        }
        Self::Plain
    }

    fn is_elevated(&self) -> bool {
        !matches!(self, Self::Plain)
    }
}

/// Every file the core writes goes through here, so a core running with elevated
/// privileges cannot be steered by a symlink or hard link planted in the home
/// directory, and what it creates belongs to the real user from the first byte.
#[derive(Debug)]
pub struct HomeDir {
    root: PathBuf,
    alias: Option<PathBuf>,
    backend: Backend,
    counter: AtomicU64,
}

/// Why an atomic write failed, by whether it replaced the file.
#[derive(Debug, thiserror::Error)]
pub enum ReplaceError {
    #[error("the file was not replaced")]
    Kept(#[source] io::Error),
    /// A power loss may undo the replacement.
    ///
    /// Returned only when a platform performs parent-directory sync and fails with a real I/O
    /// error; Unix filesystems that do not support directory `fsync` and platforms without a
    /// directory sync stage (such as Windows) treat unsupported sync as `Ok(())`.
    #[error("the file was replaced, but its directory was not synced")]
    Unsynced(#[source] io::Error),
}

impl From<ReplaceError> for io::Error {
    fn from(failed: ReplaceError) -> io::Error {
        match failed {
            ReplaceError::Kept(err) | ReplaceError::Unsynced(err) => err,
        }
    }
}

/// The last two steps of an atomic write, after the temporary file was `renamed` over the
/// target or failed to be.
fn settle(
    renamed: io::Result<()>,
    discard: impl FnOnce(),
    sync: impl FnOnce() -> io::Result<()>,
) -> Result<(), ReplaceError> {
    if let Err(err) = renamed {
        discard();
        return Err(ReplaceError::Kept(err));
    }
    sync().map_err(ReplaceError::Unsynced)
}

fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, message.to_string())
}

fn normalize(path: &Path) -> Option<PathBuf> {
    let mut out = PathBuf::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                if !out.pop() || out.as_os_str().is_empty() {
                    return None;
                }
            }
            other => out.push(other),
        }
    }
    Some(out)
}

pub fn is_setuid_elevated_for(euid: u32, uid: u32) -> bool {
    euid == 0 && uid != 0
}

pub fn is_setuid_elevated() -> bool {
    #[cfg(unix)]
    {
        secure::Owner::detect().is_some()
    }
    #[cfg(not(unix))]
    {
        false
    }
}

impl HomeDir {
    fn from_backend(root: impl Into<PathBuf>, backend: impl FnOnce(&Path) -> Backend) -> Self {
        // Absolute before the backend reads it: callers hand paths joined under the root back,
        // which a relative one joins twice. One that cannot be made so is left empty.
        let root = std::path::absolute(root.into()).unwrap_or_default();
        HomeDir {
            backend: backend(&root),
            root,
            alias: None,
            counter: AtomicU64::new(0),
        }
    }

    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self::from_backend(root, Backend::detect)
    }

    pub fn validate_root(&mut self) -> io::Result<()> {
        self.lexical_root()?;
        #[cfg(windows)]
        if win_secure::keeps_no_acls(&self.root) {
            tracing::warn!(
                "[Home] the volume of the home directory keeps no file permissions: private files \
                 there are open to every account that can read it"
            );
        }
        match &mut self.backend {
            Backend::Plain => Ok(()),
            #[cfg(unix)]
            Backend::Unix(root) => {
                use std::os::unix::fs::MetadataExt;
                let not_owned = || invalid("home directory is not owned by the invoking user");
                let link = std::fs::symlink_metadata(&self.root).map_err(|_| not_owned())?;
                let published = if link.file_type().is_symlink() {
                    std::fs::canonicalize(&self.root).map_err(|_| not_owned())?
                } else {
                    self.root.clone()
                };
                let named = std::fs::metadata(&published).map_err(|_| not_owned())?;
                let held = root
                    .dir()
                    .and_then(File::metadata)
                    .map_err(|_| not_owned())?;
                let uid = root.owner.uid;
                // Callers reach the published name by path, so it has to be the directory judged.
                if link.uid() != uid
                    || !held.is_dir()
                    || held.uid() != uid
                    || root.identity() != Some((named.dev(), named.ino()))
                {
                    return Err(not_owned());
                }
                if link.file_type().is_symlink() {
                    self.alias = normalize(&self.root);
                    self.root = published;
                }
                Ok(())
            }
            #[cfg(windows)]
            Backend::Windows(guard) => guard.validate_root(&self.root),
        }
    }

    #[cfg(unix)]
    pub fn with_owner(root: impl Into<PathBuf>, uid: u32, gid: u32) -> Self {
        let owner = secure::Owner { uid, gid };
        Self::from_backend(root, |root| Backend::Unix(secure::Root::open(root, owner)))
    }

    #[cfg(windows)]
    pub fn with_windows_guard(
        root: impl Into<PathBuf>,
        owner_sid: Option<&str>,
    ) -> io::Result<Self> {
        let guard = win_secure::Guard::for_testing(owner_sid)?;
        Ok(Self::from_backend(root, |_| Backend::Windows(guard)))
    }

    #[cfg(windows)]
    pub fn unprivileged(root: impl Into<PathBuf>) -> Self {
        Self::from_backend(root, |_| Backend::Plain)
    }

    #[cfg(windows)]
    pub fn current_windows_sid() -> io::Result<String> {
        win_secure::Guard::current_process_sid()
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Returns whether `self` and `other` enforce the same filesystem access policy (privilege
    /// backend and canonicalized alias) for a home directory.
    pub fn same_access(&self, other: &HomeDir) -> bool {
        self.backend == other.backend && self.alias == other.alias
    }

    /// Returns whether the current process itself is running with elevated desktop privileges
    /// (Unix setuid-root / Linux Helper `euid=0` with non-root real uid, or Windows elevated /
    /// `SYSTEM` / active Administrators token).
    pub fn process_is_elevated() -> bool {
        Backend::detect(Path::new("")).is_elevated()
    }

    pub fn is_elevated(&self) -> bool {
        self.backend.is_elevated()
    }

    pub fn join(&self, relative: impl AsRef<Path>) -> PathBuf {
        self.root.join(relative)
    }

    /// The root to confine paths to. One that is not absolute would prefix paths anywhere.
    fn lexical_root(&self) -> io::Result<PathBuf> {
        normalize(&self.root)
            .filter(|root| root.is_absolute())
            .ok_or_else(|| invalid("invalid home directory"))
    }

    /// Where `path` sits below the root, read once from the name as handed in: from the root as
    /// given when it starts there, as every relative name does, and otherwise from whichever other
    /// spelling covers most of it. None says where to act: that is `root`, as the system reads it.
    /// No existing component below the root may be a symlink.
    fn confined_relative(&self, path: &Path) -> io::Result<PathBuf> {
        let lexical_root = self.lexical_root()?;
        let escapes = || invalid("path escapes the home directory");
        let outside = || invalid("path is outside the home directory");
        let candidate = self.root.join(path);
        let relative = match candidate.strip_prefix(&self.root) {
            Ok(below) => normalize(&lexical_root.join(below))
                .ok_or_else(escapes)?
                .strip_prefix(&lexical_root)
                .map_err(|_| outside())?
                .to_path_buf(),
            Err(_) => {
                let named = normalize(&candidate).ok_or_else(escapes)?;
                let real_root = std::fs::canonicalize(&self.root).ok();
                [Some(&lexical_root), real_root.as_ref(), self.alias.as_ref()]
                    .into_iter()
                    .flatten()
                    .filter_map(|root| named.strip_prefix(root).ok())
                    .min_by_key(|relative| relative.components().count())
                    .ok_or_else(outside)?
                    .to_path_buf()
            }
        };

        let mut walked = self.root.clone();
        for component in relative.components() {
            walked.push(component);
            match std::fs::symlink_metadata(&walked) {
                Ok(meta) if meta.file_type().is_symlink() => {
                    return Err(invalid("path crosses a symlink"));
                }
                Ok(_) => {}
                Err(err) if err.kind() == io::ErrorKind::NotFound => break,
                Err(err) => return Err(err),
            }
        }
        Ok(relative)
    }

    /// The path under the root, if it stays inside the home directory.
    pub fn confine(&self, path: impl AsRef<Path>) -> io::Result<PathBuf> {
        Ok(self.root.join(self.confined_relative(path.as_ref())?))
    }

    /// Removes a directory tree without following symlinks or junctions, using handle-relative
    /// traversal when elevated so intermediate components cannot be swapped after `confine`.
    pub fn remove_dir_confined(&self, path: impl AsRef<Path>) -> io::Result<()> {
        match self.resolve(path)? {
            Resolved::Plain(confined) => match std::fs::remove_dir_all(confined) {
                Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
                result => result,
            },
            #[cfg(unix)]
            Resolved::Unix { base, names, .. } => secure::remove_dir_all(base, &names),
            #[cfg(windows)]
            Resolved::Windows { base, names, guard } => {
                win_secure::remove_dir_all(&base, &names, guard)
            }
        }
    }

    pub fn remove_dir(&self, path: impl AsRef<Path>) -> io::Result<()> {
        match self.resolve(path)? {
            Resolved::Plain(confined) => std::fs::remove_dir(confined),
            #[cfg(unix)]
            Resolved::Unix { base, names, .. } => secure::remove_dir(base, &names),
            #[cfg(windows)]
            Resolved::Windows { base, names, guard } => {
                win_secure::remove_dir(&base, &names, guard)
            }
        }
    }

    fn resolve(&self, path: impl AsRef<Path>) -> io::Result<Resolved<'_>> {
        self.resolve_relative(&self.confined_relative(path.as_ref())?)
    }

    fn resolve_relative(&self, relative: &Path) -> io::Result<Resolved<'_>> {
        #[cfg(any(unix, windows))]
        let names = || {
            relative
                .components()
                .map(|c| c.as_os_str().to_os_string())
                .collect::<Vec<OsString>>()
        };
        match &self.backend {
            Backend::Plain => Ok(Resolved::Plain(self.root.join(relative))),
            #[cfg(unix)]
            Backend::Unix(root) => Ok(Resolved::Unix {
                base: root.dir()?.as_fd(),
                names: names(),
                owner: &root.owner,
            }),
            #[cfg(windows)]
            Backend::Windows(guard) => Ok(Resolved::Windows {
                base: self.root.clone(),
                names: names(),
                guard,
            }),
        }
    }

    pub fn create_dir_all(&self, path: impl AsRef<Path>) -> io::Result<()> {
        match self.resolve(path)? {
            Resolved::Plain(confined) => std::fs::create_dir_all(confined),
            #[cfg(unix)]
            Resolved::Unix { base, names, owner } => {
                secure::open_dir(base, &names, Some(*owner))?;
                Ok(())
            }
            #[cfg(windows)]
            Resolved::Windows { base, names, guard } => {
                win_secure::create_dir_all(&base, &names, guard)
            }
        }
    }

    /// Reads a caller-supplied file of at most `limit` bytes according to `scope`.
    ///
    /// - [`CallerScope::Standalone`]: reads `path` directly.
    /// - [`CallerScope::Embedded`]: with an elevated home, confines strictly inside it via
    ///   [`Self::read_bounded`]; with an unprivileged one, reads `path` as given (external paths
    ///   and symlinks to shared stores such as `/nix/store`); without one, fails closed with
    ///   `PermissionDenied` when elevated (`elevated_uninit || Self::process_is_elevated()`) and
    ///   reads directly otherwise.
    pub fn read_scoped(
        scope: &CallerScope,
        path: impl AsRef<Path>,
        limit: u64,
    ) -> io::Result<Vec<u8>> {
        match scope {
            CallerScope::Embedded {
                home: Some(home), ..
            } if home.is_elevated() => home.read_bounded(path, limit),
            CallerScope::Embedded {
                home: None,
                elevated_uninit,
            } if *elevated_uninit || Self::process_is_elevated() => Err(invalid(
                "elevated process requires an initialized home directory",
            )),
            _ => bounded::read_file(File::open(path)?, limit),
        }
    }

    /// Opens a caller-supplied file for reading using this initialized embedded `HomeDir`:
    /// confined to the home when elevated, and otherwise wherever the path leads (external paths
    /// and symlinks to shared stores such as `/nix/store`).
    pub fn open_caller(&self, path: impl AsRef<Path>) -> io::Result<File> {
        if self.is_elevated() {
            self.open_read(path)
        } else {
            File::open(path)
        }
    }

    /// Reads a caller-supplied file using this initialized embedded `HomeDir`.
    pub fn read_caller(&self, path: impl AsRef<Path>, limit: u64) -> io::Result<Vec<u8>> {
        bounded::read_file(self.open_caller(path)?, limit)
    }

    pub fn open_read(&self, path: impl AsRef<Path>) -> io::Result<File> {
        match self.open_read_entry(path)? {
            HomeEntry::File { file, .. } => Ok(file),
            HomeEntry::Dir(_) => Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "not a regular file",
            )),
        }
    }

    pub fn open_read_entry(&self, path: impl AsRef<Path>) -> io::Result<HomeEntry> {
        match self.resolve(path)? {
            Resolved::Plain(confined) => {
                let meta = std::fs::metadata(&confined)?;
                if meta.is_dir() {
                    // Confirm readability up front without eagerly scanning entries.
                    let _ = std::fs::read_dir(&confined)?;
                    return Ok(HomeEntry::Dir(HomeReadDir {
                        meta,
                        inner: HomeReadDirInner::Path(confined),
                    }));
                }
                let file = plain::open_read(&confined)?;
                let meta = file.metadata()?;
                Ok(HomeEntry::File { file, meta })
            }
            #[cfg(unix)]
            Resolved::Unix { base, names, .. } => secure::open_read_entry(base, &names),
            #[cfg(windows)]
            Resolved::Windows { base, names, guard } => {
                win_secure::open_read_entry(&base, &names, guard)
            }
        }
    }

    pub fn read(&self, path: impl AsRef<Path>) -> io::Result<Vec<u8>> {
        let mut bytes = Vec::new();
        self.open_read(path)?.read_to_end(&mut bytes)?;
        Ok(bytes)
    }

    pub fn remove_file(&self, path: impl AsRef<Path>) -> io::Result<()> {
        match self.resolve(path)? {
            Resolved::Plain(confined) => std::fs::remove_file(confined),
            #[cfg(unix)]
            Resolved::Unix { base, names, .. } => secure::remove_file(base, &names),
            #[cfg(windows)]
            Resolved::Windows { base, names, guard } => {
                win_secure::remove_file(&base, &names, guard)
            }
        }
    }

    /// [`write_atomic`](Self::write_atomic) for a file only its owner may read; on Windows also
    /// administrators and the system, where the volume keeps file permissions.
    pub fn write_private(&self, path: impl AsRef<Path>, bytes: &[u8]) -> io::Result<()> {
        self.write_private_with(path, |file| file.write_all(bytes))
    }

    /// [`write_private`](Self::write_private) for content that is streamed.
    pub fn write_private_with(
        &self,
        path: impl AsRef<Path>,
        fill: impl FnOnce(&mut File) -> io::Result<()>,
    ) -> io::Result<()> {
        Ok(self.replace_with(path.as_ref(), true, fill)?)
    }

    /// [`write_private`](Self::write_private) that tells a failure which kept the old file
    /// from one that came after the new file was in place.
    pub fn replace_private(
        &self,
        path: impl AsRef<Path>,
        bytes: &[u8],
    ) -> Result<(), ReplaceError> {
        self.replace_with(path.as_ref(), true, |file| file.write_all(bytes))
    }

    /// [`replace_private`](Self::replace_private) for content that is streamed.
    pub fn replace_private_with(
        &self,
        path: impl AsRef<Path>,
        fill: impl FnOnce(&mut File) -> io::Result<()>,
    ) -> Result<(), ReplaceError> {
        self.replace_with(path.as_ref(), true, fill)
    }

    pub(super) fn replace_with(
        &self,
        path: &Path,
        owner_only: bool,
        fill: impl FnOnce(&mut File) -> io::Result<()>,
    ) -> Result<(), ReplaceError> {
        let kept = ReplaceError::Kept;
        let relative = self.confined_relative(path).map_err(kept)?;
        let name = relative
            .file_name()
            .ok_or_else(|| kept(invalid("path has no file name")))?
            .to_string_lossy()
            .into_owned();
        let temp = self.temp_name(&name);
        match self.resolve_relative(&relative).map_err(kept)? {
            Resolved::Plain(confined) => plain::write_file(&confined, &temp, owner_only, fill),
            #[cfg(unix)]
            Resolved::Unix { base, names, owner } => {
                secure::write_file(base, &names, &temp, *owner, owner_only, fill)
            }
            #[cfg(windows)]
            Resolved::Windows { base, names, guard } => {
                win_secure::write_file(&base, &names, &temp, guard, owner_only, fill).map_err(kept)
            }
        }
    }

    pub fn touch(&self, path: impl AsRef<Path>) -> io::Result<()> {
        match self.resolve(path)? {
            Resolved::Plain(confined) => {
                let file = plain::open_regular(&confined, OpenOptions::new().write(true))?;
                file.set_modified(std::time::SystemTime::now())
            }
            #[cfg(unix)]
            Resolved::Unix { base, names, owner } => secure::touch_file(base, &names, *owner),
            #[cfg(windows)]
            Resolved::Windows { base, names, guard } => {
                win_secure::touch_file(&base, &names, guard)
            }
        }
    }

    /// Creates a readable/writable anonymous temporary file inside `dir` under the home
    /// directory. The entry is removed on creation (Unix) or on handle close (Windows).
    pub fn create_temp_file(&self, dir: impl AsRef<Path>) -> io::Result<File> {
        let target = self.resolve(dir)?;
        let temp = self.temp_name("spill");
        match target {
            Resolved::Plain(confined) => {
                #[cfg(windows)]
                {
                    win_secure::create_unprivileged_temp_file(&confined, &temp)
                }
                #[cfg(not(windows))]
                {
                    std::fs::create_dir_all(&confined)?;
                    let temp_path = confined.join(&temp);
                    let file = plain::create_new(&temp_path, true)?;
                    std::fs::remove_file(&temp_path)?;
                    Ok(file)
                }
            }
            #[cfg(unix)]
            Resolved::Unix { base, names, owner } => {
                secure::create_temp_file(base, &names, &temp, *owner)
            }
            #[cfg(windows)]
            Resolved::Windows { base, names, guard } => {
                win_secure::create_temp_file(&base, &names, &temp, guard)
            }
        }
    }

    fn temp_name(&self, name: &str) -> OsString {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |elapsed| elapsed.subsec_nanos());
        let n = self.counter.fetch_add(1, Ordering::Relaxed);
        format!(".{name}.{}.{nanos:x}{n:x}.tmp", std::process::id()).into()
    }

    /// Hands foreign-owned entries under the home directory back to the real user,
    /// which only matters for files an earlier elevated core left behind; Unix alone has
    /// such owners.
    pub fn reclaim(&self) -> usize {
        match &self.backend {
            #[cfg(unix)]
            Backend::Unix(root) => root.dir().map_or(0, |dir| {
                reclaim::reclaim_home(dir, root.owner.uid, root.owner.gid)
            }),
            #[cfg(windows)]
            Backend::Windows(_) => 0,
            Backend::Plain => 0,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_scoped_read_stops_at_its_limit() {
        let (dir, home) = home();
        let path = dir.path().join("profile.yaml");
        std::fs::write(&path, b"12345").unwrap();
        for scope in [
            CallerScope::Standalone,
            CallerScope::embedded(Some(Arc::new(home)), false),
        ] {
            assert_eq!(HomeDir::read_scoped(&scope, &path, 5).unwrap(), b"12345");
            HomeDir::read_scoped(&scope, &path, 4).unwrap_err();
        }
    }

    #[cfg(unix)]
    #[test]
    fn an_elevated_scoped_read_stays_inside_the_home() {
        use std::os::unix::fs::MetadataExt;

        let (dir, _) = home();
        let outside = tempfile::tempdir().unwrap();
        let meta = std::fs::metadata(dir.path()).unwrap();
        let home = HomeDir::with_owner(dir.path(), meta.uid(), meta.gid());
        assert!(home.is_elevated());
        home.write_atomic("temp/profile.yaml", b"proxies: []")
            .unwrap();
        let inside = dir.path().join("temp/profile.yaml");
        let elsewhere = outside.path().join("profile.yaml");
        std::fs::write(&elsewhere, b"proxies: []").unwrap();
        let scope = CallerScope::embedded(Some(Arc::new(home)), false);

        assert_eq!(
            HomeDir::read_scoped(&scope, &inside, 64).unwrap(),
            b"proxies: []"
        );
        let refused = HomeDir::read_scoped(&scope, &elsewhere, 64).unwrap_err();
        assert_eq!(refused.kind(), io::ErrorKind::PermissionDenied);
    }

    fn home() -> (tempfile::TempDir, HomeDir) {
        let dir = tempfile::tempdir().unwrap();
        let home = HomeDir::new(dir.path());
        (dir, home)
    }

    #[test]
    fn a_relative_home_is_not_joined_a_second_time() {
        let home = HomeDir::new("relative/home");
        let file = home.join("store.json");
        assert!(file.is_absolute());
        assert_eq!(home.confine(&file).unwrap(), file);
    }

    #[test]
    fn a_home_with_no_absolute_root_confines_nothing() {
        let outside = tempfile::tempdir().unwrap();
        let file = outside.path().join("file");
        let mut home = HomeDir::new("");
        assert!(home.validate_root().is_err());
        assert!(home.write_private(&file, b"x").is_err());
        assert!(!file.exists());
    }

    #[cfg(unix)]
    #[test]
    fn every_spelling_of_a_home_reaches_the_directory_the_system_resolves() {
        let (work, data) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let (real, decoy) = (data.path().join("home"), work.path().join("home"));
        for dir in [&real, &decoy, &data.path().join("sub")] {
            std::fs::create_dir(dir).unwrap();
        }
        std::fs::write(real.join("f"), b"real").unwrap();
        std::fs::write(decoy.join("f"), b"decoy").unwrap();
        std::os::unix::fs::symlink(data.path().join("sub"), work.path().join("link")).unwrap();
        let home = HomeDir::from_backend(work.path().join("link/../home"), |_| Backend::Plain);

        let absolute = std::fs::canonicalize(&real).unwrap().join("f");
        for name in [PathBuf::from("f"), home.join("f"), absolute] {
            assert_eq!(home.read(&name).unwrap(), b"real", "{}", name.display());
            home.write_private(&name, b"real").unwrap();
            let confined = home.confine_profile_subdir(&name).unwrap();
            assert_eq!(std::fs::read(confined).unwrap(), b"real");
        }
        assert_eq!(std::fs::read(decoy.join("f")).unwrap(), b"decoy");
    }

    #[cfg(unix)]
    #[test]
    fn a_real_root_below_the_spelled_one_is_stripped_once() {
        let work = tempfile::tempdir().unwrap();
        let work = std::fs::canonicalize(work.path()).unwrap();
        let real = work.join("data");
        std::fs::create_dir_all(real.join("sub")).unwrap();
        std::os::unix::fs::symlink(real.join("sub"), work.join("link")).unwrap();
        let home = HomeDir::from_backend(work.join("link/.."), |_| Backend::Plain);

        for (name, below) in [
            (PathBuf::from("f"), "f"),
            (home.join("f"), "f"),
            (real.join("f"), "f"),
            (PathBuf::from("data/f"), "data/f"),
        ] {
            let bytes = name.to_str().unwrap().as_bytes();
            home.write_private(&name, bytes).unwrap();
            assert_eq!(std::fs::read(real.join(below)).unwrap(), bytes);
            assert_eq!(home.read(&name).unwrap(), bytes);
            let confined = home.confine_profile_subdir(&name).unwrap();
            assert_eq!(confined, home.join(below));
        }
        assert_eq!(std::fs::read_dir(real.join("data")).unwrap().count(), 1);
    }

    #[test]
    fn a_failed_atomic_write_says_whether_the_file_was_replaced() {
        let failed = || io::Error::other("failed");
        let discarded = std::cell::Cell::new(false);
        let before = settle(Err(failed()), || discarded.set(true), || Ok(()));
        assert!(matches!(before, Err(ReplaceError::Kept(_))));
        assert!(discarded.get());

        let after = settle(Ok(()), || panic!("the file is in place"), || Err(failed()));
        assert!(matches!(after, Err(ReplaceError::Unsynced(_))));
        let cause = after.as_ref().err().and_then(std::error::Error::source);
        assert_eq!(cause.map(ToString::to_string), Some(failed().to_string()));
        assert!(settle(Ok(()), || panic!("the file is in place"), || Ok(())).is_ok());
    }

    #[test]
    fn paths_must_stay_inside_the_home_directory() {
        let (dir, home) = home();
        assert_eq!(
            home.confine("a/b.yaml").unwrap(),
            dir.path().join("a/b.yaml")
        );
        assert_eq!(
            home.confine("./a/../b.yaml").unwrap(),
            dir.path().join("b.yaml")
        );
        assert_eq!(
            home.confine(dir.path().join("x")).unwrap(),
            dir.path().join("x")
        );

        for bad in ["../outside", "a/../../outside", "/etc/passwd", ".."] {
            let err = home.confine(bad).unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::PermissionDenied, "{bad}");
        }
    }

    #[test]
    fn elevation_only_applies_to_root_acting_for_another_user() {
        for (euid, uid, expected) in [
            (0, 501, true),
            (0, 0, false),
            (502, 501, false),
            (501, 501, false),
        ] {
            assert_eq!(
                is_setuid_elevated_for(euid, uid),
                expected,
                "euid={euid}, uid={uid}",
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_symlink_component_is_refused() {
        let (dir, home) = home();
        let outside = tempfile::tempdir().unwrap();
        std::os::unix::fs::symlink(outside.path(), dir.path().join("escape")).unwrap();
        std::fs::write(dir.path().join("real"), "x").unwrap();
        std::os::unix::fs::symlink(dir.path().join("real"), dir.path().join("link")).unwrap();

        assert!(home.confine("escape/secret").is_err());
        assert!(home.confine("link").is_err());
        assert!(home.write_atomic("escape/secret", b"x").is_err());
        assert!(!outside.path().join("secret").exists());
    }

    #[test]
    fn atomic_writes_replace_the_file_and_leave_no_temporary() {
        let (dir, home) = home();
        home.write_atomic("profiles/1/config.yaml", b"first")
            .unwrap();
        home.write_atomic("profiles/1/config.yaml", b"second")
            .unwrap();
        assert_eq!(
            std::fs::read(dir.path().join("profiles/1/config.yaml")).unwrap(),
            b"second"
        );
        assert_eq!(home.read("profiles/1/config.yaml").unwrap(), b"second");

        let names: Vec<_> = std::fs::read_dir(dir.path().join("profiles/1"))
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        assert_eq!(names, ["config.yaml"]);
    }

    #[test]
    fn a_failed_fill_keeps_the_old_content_and_removes_the_temporary() {
        let (dir, home) = home();
        home.write_atomic("keep.yaml", b"old").unwrap();
        let result = home.replace_atomic_with("keep.yaml", |file| {
            file.write_all(b"partial")?;
            Err(io::Error::other("download dropped"))
        });
        assert!(result.is_err());
        assert_eq!(std::fs::read(dir.path().join("keep.yaml")).unwrap(), b"old");
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
    }

    #[test]
    fn directories_and_removal_work_inside_the_home() {
        let (dir, home) = home();
        home.create_dir_all("a/b/c").unwrap();
        assert!(dir.path().join("a/b/c").is_dir());
        home.write_atomic("a/b/c/f", b"1").unwrap();
        home.remove_file("a/b/c/f").unwrap();
        assert!(!dir.path().join("a/b/c/f").exists());
        assert!(home.create_dir_all("../x").is_err());
    }

    #[cfg(unix)]
    #[test]
    fn elevated_validate_root_refuses_a_name_that_left_the_held_directory() {
        use std::os::unix::fs::{MetadataExt, symlink};

        let holder = tempfile::tempdir().unwrap();
        let [a, b, link, dir] = ["a", "b", "link", "dir"].map(|name| holder.path().join(name));
        for made in [&a, &b, &dir] {
            std::fs::create_dir(made).unwrap();
        }
        symlink(&a, &link).unwrap();
        let meta = std::fs::metadata(&a).unwrap();
        let mut by_link = HomeDir::with_owner(&link, meta.uid(), meta.gid());
        let mut by_dir = HomeDir::with_owner(&dir, meta.uid(), meta.gid());

        std::fs::remove_file(&link).unwrap();
        symlink(&b, &link).unwrap();
        std::fs::rename(&dir, holder.path().join("moved")).unwrap();
        std::fs::create_dir(&dir).unwrap();

        for (home, named) in [(&mut by_link, &link), (&mut by_dir, &dir)] {
            assert!(home.validate_root().is_err(), "{}", named.display());
            assert_eq!(home.root(), named);
        }
    }

    #[cfg(unix)]
    #[test]
    fn elevated_validate_root_accepts_owned_symlink_and_resolves_it() {
        use std::os::unix::fs::{MetadataExt, symlink};

        let real = tempfile::tempdir().unwrap();
        let holder = tempfile::tempdir().unwrap();
        let link = holder.path().join("home-link");
        symlink(real.path(), &link).unwrap();
        let meta = std::fs::metadata(real.path()).unwrap();
        let (uid, gid) = (meta.uid(), meta.gid());

        let mut home = HomeDir::with_owner(&link, uid, gid);
        home.validate_root().unwrap();
        let canonical = std::fs::canonicalize(real.path()).unwrap();
        assert_eq!(home.root(), canonical.as_path());

        home.write_atomic("profiles/1.yaml", b"proxies: []")
            .unwrap();
        assert_eq!(
            home.confine(link.join("profiles/1.yaml")).unwrap(),
            canonical.join("profiles/1.yaml")
        );
        assert_eq!(
            home.read(link.join("profiles/1.yaml")).unwrap(),
            b"proxies: []"
        );

        let mut wrong_owner = HomeDir::with_owner(&link, uid + 1, gid);
        assert!(wrong_owner.validate_root().is_err());
    }

    #[test]
    fn plain_write_file_keeps_foreign_temp_when_create_new_fails_and_cleans_owned_temp() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("target.yaml");
        std::fs::write(&target, b"old-target").unwrap();

        let foreign = dir.path().join("collision.tmp");
        std::fs::write(&foreign, b"foreign-temp").unwrap();
        let temp = std::ffi::OsStr::new("collision.tmp");
        let err = plain::write_file(&target, temp, false, |file| file.write_all(b"new-target"))
            .unwrap_err();
        assert!(
            matches!(&err, ReplaceError::Kept(io_err) if io_err.kind() == io::ErrorKind::AlreadyExists),
            "expected Kept(AlreadyExists), got {err:?}"
        );
        assert_eq!(
            std::fs::read(&foreign).unwrap(),
            b"foreign-temp",
            "pre-existing temp entry not created by this call must not be removed"
        );
        assert_eq!(std::fs::read(&target).unwrap(), b"old-target");

        let owned = dir.path().join("owned.tmp");
        let temp = std::ffi::OsStr::new("owned.tmp");
        let err = plain::write_file(&target, temp, false, |file| {
            file.write_all(b"partial")?;
            Err(io::Error::other("write failed"))
        })
        .unwrap_err();
        assert!(matches!(err, ReplaceError::Kept(_)));
        assert!(
            !owned.exists(),
            "exclusively created temp file must be removed when fill fails"
        );
        assert_eq!(std::fs::read(&target).unwrap(), b"old-target");
    }
}
