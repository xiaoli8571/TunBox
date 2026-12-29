//! The seed corpora under `fuzz/seeds/<target>/`, written by the tests that build them.

use std::collections::BTreeMap;
use std::path::PathBuf;

/// The inputs under `fuzz/findings/<target>/`: each failed a run once and is named for what
/// it found, so its target's tests replay it.
pub fn findings(target: &str) -> Vec<(String, Vec<u8>)> {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../fuzz/findings")
        .join(target);
    let mut found: Vec<(String, Vec<u8>)> = std::fs::read_dir(&dir)
        .unwrap()
        .map(|entry| {
            let entry = entry.unwrap();
            let name = entry.file_name().into_string().unwrap();
            (name, std::fs::read(entry.path()).unwrap())
        })
        .collect();
    found.sort();
    assert!(!found.is_empty(), "{} holds no findings", dir.display());
    found
}

pub fn dir(target: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../fuzz/seeds")
        .join(target)
}

/// Holds `fuzz/seeds/<target>/` to exactly `seeds`; `CONCORD_BLESS=1` writes them first.
pub fn check<N: Into<String>>(target: &str, seeds: impl IntoIterator<Item = (N, Vec<u8>)>) {
    let written: BTreeMap<String, Vec<u8>> = seeds
        .into_iter()
        .map(|(name, bytes)| (name.into(), bytes))
        .collect();
    let dir = dir(target);
    if std::env::var("CONCORD_BLESS").as_deref() == Ok("1") {
        std::fs::create_dir_all(&dir).unwrap();
        for (name, bytes) in &written {
            std::fs::write(dir.join(name), bytes).unwrap();
        }
    }
    let mut stored = BTreeMap::new();
    for entry in std::fs::read_dir(&dir).unwrap() {
        let entry = entry.unwrap();
        let name = entry.file_name().into_string().unwrap();
        stored.insert(name, std::fs::read(entry.path()).unwrap());
    }
    assert!(
        stored == written,
        "{} differs from the scripts; CONCORD_BLESS=1 rewrites what they write after checking \
         the change, and a file no script writes is removed by hand",
        dir.display()
    );
}
