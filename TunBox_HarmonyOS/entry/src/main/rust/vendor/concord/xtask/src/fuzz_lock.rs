//! `fuzz/` is a workspace with a lockfile of its own, which no build of this one reads: a dependency added to a crate
//! the targets link leaves it stale, and only `--locked` says so.

use std::path::Path;
use std::process::Command;

#[test]
fn the_fuzz_lockfile_is_current() {
    let output = Command::new(env!("CARGO"))
        .args([
            "tree",
            "--locked",
            "--depth=0",
            "--manifest-path=fuzz/Cargo.toml",
        ])
        .current_dir(Path::new(env!("CARGO_MANIFEST_DIR")).join(".."))
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}
