use std::collections::HashMap;
use std::fs::File;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;

use bytes::Bytes;
use concord_common::budget::{BudgetExceeded, DEFAULT_RESOURCE_LIMIT, read_to_vec_bounded};
use concord_config::mitm::text::quote;
use concord_config::mitm::{BodyActionDef, LineError, MapLocalBody, MitmDef, Read};
use concord_platform::HomeDir;
use sha2::{Digest, Sha256};

use super::LOCAL_PIECE;

/// The MITM resources directory paired with its owning [`HomeDir`], so all reads and opens stay
/// handle-relative and refuse symlinks, junctions, and hard links when elevated.
#[derive(Clone)]
pub struct ResourceDir {
    home: Arc<HomeDir>,
    dir: PathBuf,
}

impl std::fmt::Debug for ResourceDir {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ResourceDir")
            .field("dir", &self.dir)
            .finish()
    }
}

impl ResourceDir {
    pub fn new(home: Arc<HomeDir>, dir: PathBuf) -> Self {
        ResourceDir { home, dir }
    }

    #[cfg(test)]
    pub(crate) fn from_dir(dir: impl Into<PathBuf>) -> Self {
        let dir = dir.into();
        ResourceDir {
            home: Arc::new(HomeDir::new(dir.clone())),
            dir,
        }
    }

    pub fn path(&self) -> &Path {
        &self.dir
    }

    pub fn home(&self) -> &Arc<HomeDir> {
        &self.home
    }
}

type Prepared = Result<(LocalBody, ResourceSeen), LineError>;

/// Single-read snapshot of every resource file referenced by a [`MitmDef`] (scripts, jq files,
/// `map-local`, and `request-body-mock`) so unchanged checks and compilation share the exact same
/// read without touching disk a second time.
#[derive(Default)]
pub(crate) struct PreparedResources {
    files: HashMap<FileRef, Prepared>,
}

impl PreparedResources {
    pub(crate) fn read(
        def: &MitmDef,
        dir: &ResourceDir,
        inline_files: &HashMap<String, Vec<u8>>,
        pins: &Pins,
    ) -> Self {
        let mut out = Self::default();
        for file in file_refs(def) {
            out.files.entry(file).or_insert_with_key(|file| {
                match (inline_files.contains_key(&file.name), pins.0.get(file)) {
                    (false, Some(pinned)) => pinned.clone(),
                    _ => load(dir, inline_files, file),
                }
            });
        }
        out
    }

    pub(crate) fn seen(&self, file: &FileRef) -> Option<Result<ResourceSeen, LineError>> {
        self.files.get(file).map(seen_of)
    }

    /// What was read of `file`, noting in `records` that compiling consulted it.
    pub(crate) fn consult(&self, file: FileRef, records: &mut Vec<FileRecord>) -> Prepared {
        let found = self.files.get(&file).cloned().unwrap_or_else(|| {
            Err(LineError::resource(format!(
                "{} {} was not prepared",
                file.param,
                quote(&file.name)
            )))
        });
        records.push(FileRecord {
            seen: seen_of(&found),
            file,
        });
        found
    }

    /// [`Self::consult`] for a file the compile reads whole, with its digest.
    pub(crate) fn consult_whole(
        &self,
        param: &'static str,
        name: &str,
        records: &mut Vec<FileRecord>,
    ) -> Result<(Bytes, [u8; 32]), LineError> {
        match self.consult(FileRef::new(param, name, FileKind::Whole), records)? {
            (LocalBody::Bytes(bytes), ResourceSeen::Content(digest)) => Ok((bytes, digest)),
            _ => unreachable!("a file read whole is held with its digest"),
        }
    }

    #[cfg(test)]
    pub(crate) fn read_whole(dir: &ResourceDir, param: &'static str, name: &str) -> Self {
        Self::read_one(dir, FileRef::new(param, name, FileKind::Whole))
    }

    #[cfg(test)]
    pub(crate) fn read_local(dir: &ResourceDir, name: &str) -> Self {
        Self::read_one(dir, FileRef::new("data", name, FileKind::LocalRaw))
    }

    #[cfg(test)]
    fn read_one(dir: &ResourceDir, file: FileRef) -> Self {
        let found = load(dir, &HashMap::new(), &file);
        Self {
            files: HashMap::from([(file, found)]),
        }
    }
}

/// Every resource file `def` reads: jq files, `map-local` and `request-body-mock` files, scripts.
fn file_refs(def: &MitmDef) -> impl Iterator<Item = FileRef> + '_ {
    let jq = def.body_rewrite.iter().filter_map(|line| match &line.read {
        Read::Ok(rule) => match &rule.action {
            BodyActionDef::JqFile(name) => Some(FileRef::new("jq file", name, FileKind::Whole)),
            _ => None,
        },
        _ => None,
    });
    let maps = def.map_local.iter().chain(&def.request_body_mock);
    let maps = maps.filter_map(|line| match &line.read {
        Read::Ok(rule) => match rule.body {
            MapLocalBody::File { base64 } => {
                let kind = if base64 {
                    FileKind::Whole
                } else {
                    FileKind::LocalRaw
                };
                Some(FileRef::new("data", &rule.data, kind))
            }
            _ => None,
        },
        _ => None,
    });
    let scripts = def.script.iter().filter_map(|line| match &line.read {
        Read::Ok(script) => Some(FileRef::new("script-path", &script.path, FileKind::Whole)),
        _ => None,
    });
    jq.chain(maps).chain(scripts)
}

/// A local resource file an apply reads, named as its section names it.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct PinKey(FileRef);

impl PinKey {
    /// `None` for a parameter no section reads a file for.
    pub fn new(param: &str, name: &str, whole: bool) -> Option<PinKey> {
        let param = ["jq file", "data", "script-path"]
            .into_iter()
            .find(|known| *known == param)?;
        let kind = if whole {
            FileKind::Whole
        } else {
            FileKind::LocalRaw
        };
        Some(PinKey(FileRef::new(param, name, kind)))
    }

    pub fn param(&self) -> &'static str {
        self.0.param
    }

    pub fn name(&self) -> &str {
        &self.0.name
    }

    /// Whether the compile reads it whole, rather than answering with it as it is.
    pub fn whole(&self) -> bool {
        self.0.kind == FileKind::Whole
    }
}

/// What an apply's one read of a local resource file found, before it is kept.
pub enum PinRead {
    Bytes(Bytes),
    /// A `map-local` file larger than `LOCAL_PIECE`, `len` bytes long when opened; it is copied
    /// where it is kept rather than held in memory.
    File {
        file: File,
        len: u64,
    },
}

/// The local resource files an apply read, each as it was read once: every compile of that
/// apply, and a replay of it, takes these and never reads the resources directory again. A
/// file named by a URL, kept in the managed directory, is not among them.
#[derive(Clone, Default)]
pub struct Pins(HashMap<FileRef, Prepared>);

impl Pins {
    /// Whether a pinned data file of `len` bytes is answered from where it was saved rather than
    /// held in memory, as a map-local file read from disk is.
    pub fn streamed(len: u64) -> bool {
        len > LOCAL_PIECE as u64
    }

    /// Reads every local file `def` names from `dir`, those in `inline` left out.
    pub fn read(
        def: &MitmDef,
        dir: &ResourceDir,
        inline: &HashMap<String, Vec<u8>>,
    ) -> Vec<(PinKey, Result<PinRead, LineError>)> {
        let mut seen = std::collections::HashSet::new();
        file_refs(def)
            .filter(|file| !file.name.contains("://") && !inline.contains_key(&file.name))
            .filter(|file| seen.insert(file.clone()))
            .map(|file| {
                let read = match file.kind {
                    FileKind::Whole => read_resource(dir, file.param, &file.name)
                        .map(|bytes| PinRead::Bytes(bytes.into())),
                    FileKind::LocalRaw => {
                        open_resource(dir, "data", &file.name).and_then(|(_, opened, len)| {
                            if Pins::streamed(len) {
                                return Ok(PinRead::File { file: opened, len });
                            }
                            read_open_file(opened, LOCAL_PIECE as u64)
                                .map(|bytes| PinRead::Bytes(bytes.into()))
                                .map_err(|err| resource_read_error("data", &file.name, err))
                        })
                    }
                };
                (PinKey(file), read)
            })
            .collect()
    }

    pub fn bytes(&mut self, key: PinKey, bytes: Bytes) {
        let digest = ResourceSeen::Content(Sha256::digest(&bytes).into());
        self.0.insert(key.0, Ok((LocalBody::Bytes(bytes), digest)));
    }

    /// `len` bytes at `offset` of a file under `home` that never changes.
    pub fn slice(&mut self, key: PinKey, home: Arc<HomeDir>, path: PathBuf, offset: u64, len: u64) {
        let seen = ResourceSeen::Slice {
            path: path.clone(),
            offset,
            len,
        };
        let body = LocalBody::File {
            home,
            path,
            range: Some((offset, len)),
        };
        self.0.insert(key.0, Ok((body, seen)));
    }

    /// A file that could not be read, failing every compile with `message` as it did the first.
    pub fn missing(&mut self, key: PinKey, message: String) {
        self.0.insert(key.0, Err(LineError::resource(message)));
    }
}

fn seen_of(found: &Prepared) -> Result<ResourceSeen, LineError> {
    found
        .as_ref()
        .map(|(_, seen)| seen.clone())
        .map_err(Clone::clone)
}

fn load(dir: &ResourceDir, inline_files: &HashMap<String, Vec<u8>>, file: &FileRef) -> Prepared {
    if let Some(bytes) = inline_files.get(&file.name) {
        let digest = ResourceSeen::Content(Sha256::digest(bytes).into());
        return Ok((LocalBody::Bytes(Bytes::copy_from_slice(bytes)), digest));
    }
    match file.kind {
        FileKind::LocalRaw => local_file(dir, &file.name),
        FileKind::Whole => read_resource_seen(dir, file.param, &file.name)
            .map(|(bytes, seen)| (LocalBody::Bytes(bytes.into()), seen)),
    }
}

/// A `map-local` or `request-body-mock` body.
#[derive(Debug, Clone)]
pub enum LocalBody {
    Bytes(Bytes),
    /// A file larger than [LOCAL_PIECE], read at each answer through its owning [`HomeDir`]: a
    /// file in the resources directory, or the `(offset, len)` of a file that never changes.
    File {
        home: Arc<HomeDir>,
        path: PathBuf,
        range: Option<(u64, u64)>,
    },
}

#[cfg(test)]
impl LocalBody {
    pub(crate) fn bytes(&self) -> &[u8] {
        match self {
            LocalBody::Bytes(bytes) => bytes,
            LocalBody::File { .. } => &[],
        }
    }
}

fn is_local(name: &str) -> bool {
    if name.is_empty() || name.contains('\\') {
        return false;
    }
    let mut depth: i32 = 0;
    for component in Path::new(name).components() {
        match component {
            Component::Normal(_) => depth += 1,
            Component::ParentDir => {
                depth -= 1;
                if depth < 0 {
                    return false;
                }
            }
            Component::CurDir => {}
            _ => return false,
        }
    }
    depth > 0
}

fn resource_read_error(param: &str, name: &str, err: std::io::Error) -> LineError {
    if let Some(exceeded) = BudgetExceeded::from_io(&err) {
        return LineError::resource(format!("{param} {}: {exceeded}", quote(name)));
    }
    LineError::resource(format!("{param} {} cannot be read", quote(name)))
}

fn open_resource_bounded(
    dir: &ResourceDir,
    param: &str,
    name: &str,
    limit: u64,
) -> Result<File, LineError> {
    let (_, file, len) = open_resource(dir, param, name)?;
    if len > limit {
        return Err(resource_read_error(
            param,
            name,
            BudgetExceeded {
                limit,
                attempted: len,
            }
            .into_io(),
        ));
    }
    Ok(file)
}

pub(crate) fn read_resource(
    dir: &ResourceDir,
    param: &str,
    name: &str,
) -> Result<Vec<u8>, LineError> {
    let file = open_resource_bounded(dir, param, name, DEFAULT_RESOURCE_LIMIT)?;
    read_open_file(file, DEFAULT_RESOURCE_LIMIT)
        .map_err(|err| resource_read_error(param, name, err))
}

fn read_open_file(file: File, limit: u64) -> std::io::Result<Vec<u8>> {
    read_to_vec_bounded(file, limit)
}

pub(crate) fn read_resource_seen(
    dir: &ResourceDir,
    param: &str,
    name: &str,
) -> Result<(Vec<u8>, ResourceSeen), LineError> {
    let bytes = read_resource(dir, param, name)?;
    let digest = ResourceSeen::Content(Sha256::digest(&bytes).into());
    Ok((bytes, digest))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum FileKind {
    Whole,
    LocalRaw,
}

/// A resource file that compiling a section consulted.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(crate) struct FileRef {
    pub(crate) param: &'static str,
    pub(crate) name: String,
    pub(crate) kind: FileKind,
}

impl FileRef {
    pub(crate) fn new(param: &'static str, name: &str, kind: FileKind) -> Self {
        FileRef {
            param,
            name: name.to_string(),
            kind,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct FileRecord {
    pub(crate) file: FileRef,
    pub(crate) seen: Result<ResourceSeen, LineError>,
}

/// What compiling a section took from one of its files.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum ResourceSeen {
    /// The SHA-256 of a file the compile reads whole.
    Content([u8; 32]),
    /// A `map-local` file larger than [LOCAL_PIECE]: each answer reads it from disk, so its
    /// content is not part of what the compile made.
    ReadAtAnswer,
    /// The `(offset, len)` of a file that never changes, which each answer reads: a compile
    /// over another file or range answers with other bytes.
    Slice {
        path: PathBuf,
        offset: u64,
        len: u64,
    },
}

/// Opens a regular file inside the resources directory via [`HomeDir::open_read`].
fn open_resource(
    dir: &ResourceDir,
    param: &str,
    name: &str,
) -> Result<(PathBuf, File, u64), LineError> {
    if name.contains("://") {
        return Err(LineError::resource(format!(
            "{param} {} has not been downloaded",
            quote(name)
        )));
    }
    if !is_local(name) {
        return Err(LineError::resource(format!(
            "{param} {} is not a file in the resources directory",
            quote(name)
        )));
    }
    let map_io = |err: std::io::Error| {
        let reason = match err.kind() {
            std::io::ErrorKind::NotFound => "no such file or directory".to_string(),
            std::io::ErrorKind::PermissionDenied => "permission denied".to_string(),
            _ => "cannot be read".to_string(),
        };
        LineError::resource(format!("{param} {}: {reason}", quote(name)))
    };
    let path = dir.path().join(name);
    let file = dir.home().open_read(&path).map_err(map_io)?;
    let info = file.metadata().map_err(map_io)?;
    if !info.is_file() {
        return Err(LineError::resource(format!(
            "{param} {} is not a regular file",
            quote(name)
        )));
    }
    Ok((path, file, info.len()))
}

pub(super) fn local_file(dir: &ResourceDir, name: &str) -> Prepared {
    let (path, file, len) = open_resource(dir, "data", name)?;
    if Pins::streamed(len) {
        let home = dir.home().clone();
        let body = LocalBody::File {
            home,
            path,
            range: None,
        };
        return Ok((body, ResourceSeen::ReadAtAnswer));
    }
    let bytes = read_open_file(file, LOCAL_PIECE as u64)
        .map_err(|err| resource_read_error("data", name, err))?;
    let digest = ResourceSeen::Content(Sha256::digest(&bytes).into());
    Ok((LocalBody::Bytes(bytes.into()), digest))
}

#[cfg(test)]
mod tests {
    use concord_common::budget::DEFAULT_RESOURCE_LIMIT;

    use super::*;

    #[test]
    fn read_resource_rejects_files_over_default_64_mib_limit() {
        let dir = tempfile::tempdir().unwrap();
        let home = std::sync::Arc::new(concord_platform::HomeDir::new(dir.path()));
        let res_dir = ResourceDir::new(home, std::path::PathBuf::from("resources"));
        std::fs::create_dir_all(dir.path().join("resources")).unwrap();
        let big = dir.path().join("resources").join("huge.js");
        let file = std::fs::File::create(&big).unwrap();
        file.set_len(DEFAULT_RESOURCE_LIMIT + 1).unwrap();
        drop(file);

        let err = read_resource(&res_dir, "script-path", "huge.js").unwrap_err();
        let text = err.to_string();
        assert!(
            text.contains("length limit exceeded")
                && text.contains(&DEFAULT_RESOURCE_LIMIT.to_string()),
            "{text}"
        );

        // Descriptor-level enforcement bypassing metadata pre-check (catches removing BoundedReader).
        let grown = dir.path().join("resources").join("grown.js");
        std::fs::write(&grown, vec![b'x'; 4096]).unwrap();
        let read_fd_err = read_open_file(File::open(&grown).unwrap(), 1024).unwrap_err();
        assert_eq!(BudgetExceeded::from_io(&read_fd_err).unwrap().limit, 1024);
    }

    #[test]
    fn a_pinned_slice_is_the_same_resource_only_as_the_same_range_of_the_same_file() {
        let dir = tempfile::tempdir().unwrap();
        let home = std::sync::Arc::new(concord_platform::HomeDir::new(dir.path()));
        let seen = |path: &str, offset: u64| {
            let mut pins = Pins::default();
            let key = PinKey::new("data", "big.bin", false).unwrap();
            let file = key.0.clone();
            pins.slice(key, home.clone(), PathBuf::from(path), offset, 40_000);
            seen_of(&pins.0[&file])
        };
        assert_eq!(seen("accepted/a.body", 10), seen("accepted/a.body", 10));
        assert_ne!(seen("accepted/a.body", 10), seen("accepted/b.body", 10));
        assert_ne!(seen("accepted/a.body", 10), seen("accepted/a.body", 20));
    }
}
