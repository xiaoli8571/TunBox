//! The vendored gotatun is kept on the RustCrypto and rand releases the workspace uses. `deny.toml` allows duplicate
//! versions, and cargo-deny reads neither `fuzz/` nor the vendored crates' test lockfiles.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

const ONE_VERSION: &[&str] = &[
    "aead",
    "blake2",
    "chacha20poly1305",
    "cipher",
    "curve25519-dalek",
    "digest",
    "hmac",
    "rand",
    "rand_core",
    "x25519-dalek",
];

fn check(lockfile: &str, allowed_besides: &[(&str, &str)]) {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let text = std::fs::read_to_string(root.join(lockfile)).unwrap();
    let lock: toml_edit::DocumentMut = text.parse().unwrap();
    let mut versions: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
    for package in lock["package"].as_array_of_tables().unwrap() {
        let name = package["name"].as_str().unwrap();
        let version = package["version"].as_str().unwrap();
        let allowed = allowed_besides
            .iter()
            .any(|(crate_name, series)| *crate_name == name && version.starts_with(series));
        if ONE_VERSION.contains(&name) && !allowed {
            versions.entry(name).or_default().insert(version);
        }
    }
    let missing: Vec<_> = ONE_VERSION
        .iter()
        .filter(|name| !versions.contains_key(*name))
        .collect();
    assert!(
        missing.is_empty(),
        "{lockfile} does not resolve {missing:?}"
    );
    versions.retain(|_, found| found.len() > 1);
    assert!(
        versions.is_empty(),
        "{lockfile} resolves more than one version: {versions:?}"
    );
}

#[test]
fn the_workspace_lockfile_has_one_generation() {
    check("Cargo.lock", &[]);
}

#[test]
fn the_fuzz_lockfile_has_one_generation() {
    check("fuzz/Cargo.lock", &[]);
}

#[test]
fn the_gotatun_test_lockfile_has_one_generation_outside_daita() {
    // The lockfile resolves gotatun's optional `daita` feature: maybenot 2.2 takes rand 0.9 and, through sha256,
    // digest 0.10.
    check(
        "vendor/test-locks/gotatun/Cargo.lock",
        &[("digest", "0.10."), ("rand", "0.9."), ("rand_core", "0.9.")],
    );
}
