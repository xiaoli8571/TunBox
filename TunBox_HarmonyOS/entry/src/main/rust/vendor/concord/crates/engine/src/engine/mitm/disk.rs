//! Opening a home's module resources: the index, and the `managed/` files it names.

use std::collections::HashSet;
use std::io;

use concord_config::mitm::modules::{MANAGED_DIR, MITM_DIR, is_managed_file_name};
use concord_platform::{HomeDir, HomeEntry};

use super::index::{INDEX_FILE, Index, index_path, managed_path, staging_dir};

/// Reads the index, keeps the entries whose file is in place, and removes what no entry names.
/// Files are removed only here, so an engine in force never loses one it reads.
pub(super) fn open(home: &HomeDir) -> Index {
    let mut index = load(home);
    for entry in index.urls.values_mut() {
        if let Some(file) = &entry.file
            && !in_place(home, file, entry.size)
        {
            entry.file = None;
            entry.fetched_at = None;
            entry.size = None;
        }
    }
    sweep(home, &index);
    index
}

/// The index only caches what was fetched, so one that cannot be read, or is of another
/// version, is an empty one.
fn load(home: &HomeDir) -> Index {
    let problem = match home.read(home.join(index_path())) {
        Ok(bytes) => match Index::decode(&bytes) {
            Some(index) => return index,
            None => "it cannot be decoded".to_string(),
        },
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Index::default(),
        Err(err) => err.to_string(),
    };
    tracing::warn!("[MITM] starting with an empty resource index: {problem}");
    Index::default()
}

pub(super) fn write_index(home: &HomeDir, index: &Index) -> io::Result<()> {
    let bytes = serde_json::to_vec_pretty(index).map_err(io::Error::other)?;
    home.write_private(home.join(index_path()), &bytes)
}

/// Whether `file` is there as the index records it. An entry written before sizes were recorded
/// has none, and only an empty file gives it away.
fn in_place(home: &HomeDir, file: &str, size: Option<u64>) -> bool {
    let path = home.join(managed_path(file));
    is_managed_file_name(file)
        && home.is_regular_file(&path).unwrap_or(false)
        && home
            .open_read(&path)
            .and_then(|file| file.metadata())
            .is_ok_and(|meta| match size {
                Some(size) => meta.len() == size,
                None => meta.len() > 0,
            })
}

fn sweep(home: &HomeDir, index: &Index) {
    let _ = home.remove_dir_confined(home.join(staging_dir()));
    remove_files(home, MITM_DIR, |name| temp_of(name) == Some(INDEX_FILE));
    // A volume that ignores case lists a file under the spelling it was first written with.
    let used: HashSet<String> = index
        .urls
        .values()
        .filter_map(|entry| entry.file.as_deref())
        .map(str::to_ascii_lowercase)
        .collect();
    remove_files(home, MANAGED_DIR, |name| {
        temp_of(name).is_some_and(is_managed_file_name)
            || (is_managed_file_name(name) && !used.contains(&name.to_ascii_lowercase()))
    });
}

/// Removes the regular files of `dir` that `unwanted` picks. `HomeDir` follows no link, in `dir`
/// or in an entry.
fn remove_files(home: &HomeDir, dir: &str, unwanted: impl Fn(&str) -> bool) {
    let Ok(HomeEntry::Dir(entries)) = home.open_read_entry(home.join(dir)) else {
        return;
    };
    let Ok(entries) = entries.read_entries() else {
        return;
    };
    for (name, _) in entries {
        let path = home.join(dir).join(&name);
        if unwanted(&name) && home.is_regular_file(&path).unwrap_or(false) {
            let _ = home.remove_file(&path);
        }
    }
}

/// The file a leftover of `HomeDir`'s atomic writes was going to be: `.<file>.<pid>.<hex>.tmp`.
fn temp_of(name: &str) -> Option<&str> {
    let (rest, unique) = name
        .strip_prefix('.')?
        .strip_suffix(".tmp")?
        .rsplit_once('.')?;
    let (file, pid) = rest.rsplit_once('.')?;
    let digits =
        |text: &str, radix: u32| !text.is_empty() && text.chars().all(|c| c.is_digit(radix));
    (digits(pid, 10) && digits(unique, 16)).then_some(file)
}
