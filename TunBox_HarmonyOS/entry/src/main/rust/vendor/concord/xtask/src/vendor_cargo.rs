//! Running cargo on a vendored crate outside the workspace, as `test-h2` and `test-vendor` do.

use std::ffi::{OsStr, OsString};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use tempfile::TempDir;

/// A copy of `vendor/<name>` with a committed lockfile as its `Cargo.lock`, in a temporary
/// directory removed when dropped, so a run never writes into `vendor/`. `siblings` are the other
/// `vendor/` directories its sources reach with `../`, copied alongside it.
pub struct TempCopy {
    dir: TempDir,
    name: String,
}

impl TempCopy {
    pub fn new(root: &Path, name: &str, siblings: &[&str], lock: &str) -> Result<Self, String> {
        let dir = tempfile::Builder::new()
            .prefix(&format!("concord-vendor-{name}-"))
            .tempdir()
            .map_err(|err| format!("temporary copy of vendor/{name}: {err}"))?;
        for each in std::iter::once(&name).chain(siblings) {
            let dest = dir.path().join(each);
            std::fs::create_dir(&dest).map_err(|err| format!("{}: {err}", dest.display()))?;
            copy_tree(&root.join("vendor").join(each), &dest)?;
        }
        let copy = Self {
            dir,
            name: name.to_string(),
        };
        std::fs::copy(root.join(lock), copy.crate_dir().join("Cargo.lock"))
            .map_err(|err| format!("{lock}: {err}"))?;
        Ok(copy)
    }

    pub fn crate_dir(&self) -> PathBuf {
        self.dir.path().join(&self.name)
    }

    pub fn manifest(&self) -> PathBuf {
        self.crate_dir().join("Cargo.toml")
    }
}

fn copy_tree(from: &Path, to: &Path) -> Result<(), String> {
    let entries = std::fs::read_dir(from).map_err(|err| format!("{}: {err}", from.display()))?;
    for entry in entries {
        let entry = entry.map_err(|err| format!("{}: {err}", from.display()))?;
        let (source, dest) = (entry.path(), to.join(entry.file_name()));
        if source.is_dir() {
            std::fs::create_dir(&dest).map_err(|err| format!("{}: {err}", dest.display()))?;
            copy_tree(&source, &dest)?;
        } else {
            std::fs::copy(&source, &dest).map_err(|err| format!("{}: {err}", dest.display()))?;
        }
    }
    Ok(())
}

pub fn push_skips<'a>(args: &mut Vec<&'a str>, skips: &[&'a str]) {
    for name in skips {
        args.push("--skip");
        args.push(name);
    }
}

/// `--target-dir` is explicit so a vendored crate always builds into the shared target.
fn cargo<S: AsRef<OsStr>>(root: &Path, cargo_args: &[S], test_args: &[&str]) -> Command {
    let cargo: OsString = std::env::var_os("CARGO").unwrap_or_else(|| OsString::from("cargo"));
    let target = std::env::var_os("CARGO_TARGET_DIR")
        .unwrap_or_else(|| root.join("target").into_os_string());
    let mut cmd = Command::new(cargo);
    cmd.args(cargo_args)
        .arg("--target-dir")
        .arg(target)
        .current_dir(root);
    if !test_args.is_empty() {
        cmd.arg("--").args(test_args);
    }
    cmd
}

pub fn run_cargo<S: AsRef<OsStr>>(
    root: &Path,
    cargo_args: &[S],
    test_args: &[&str],
    label: &str,
) -> Result<(), String> {
    let status = cargo(root, cargo_args, test_args)
        .status()
        .map_err(|err| format!("{label}: {err}"))?;
    if status.success() {
        Ok(())
    } else {
        Err(format!("{label} failed"))
    }
}

/// The full names of the tests the same build would run.
pub fn list_tests<S: AsRef<OsStr>>(
    root: &Path,
    cargo_args: &[S],
    label: &str,
) -> Result<Vec<String>, String> {
    let output = cargo(root, cargo_args, &["--list", "--format", "terse"])
        .stderr(Stdio::inherit())
        .output()
        .map_err(|err| format!("{label}: {err}"))?;
    if !output.status.success() {
        return Err(format!("{label}: listing the tests failed"));
    }
    Ok(String::from_utf8_lossy(&output.stdout)
        .lines()
        .filter_map(|line| line.strip_suffix(": test"))
        .map(str::to_string)
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn write(path: &Path, contents: &str) {
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, contents).unwrap();
    }

    #[test]
    fn a_copy_takes_the_suite_lock_and_leaves_the_vendored_sources_as_they_were() {
        let root = TempDir::new().unwrap();
        let root = root.path();
        write(&root.join("vendor/h2/Cargo.toml"), "[package]\n");
        write(&root.join("vendor/h3/Cargo.toml"), "[package]\n");
        write(&root.join("vendor/h3/Cargo.lock"), "h3's own lock\n");
        write(&root.join("vendor/h3-quinn/src/lib.rs"), "\n");
        write(&root.join("locks/h2/Cargo.lock"), "h2 suite lock\n");
        write(&root.join("locks/h3/Cargo.lock"), "h3 suite lock\n");

        let h2 = TempCopy::new(root, "h2", &[], "locks/h2/Cargo.lock").unwrap();
        let h3 = TempCopy::new(root, "h3", &["h3-quinn"], "locks/h3/Cargo.lock").unwrap();

        assert!(!root.join("vendor/h2/Cargo.lock").exists());
        assert_eq!(
            fs::read_to_string(root.join("vendor/h3/Cargo.lock")).unwrap(),
            "h3's own lock\n"
        );
        assert_eq!(
            fs::read_to_string(h2.crate_dir().join("Cargo.lock")).unwrap(),
            "h2 suite lock\n"
        );
        assert_eq!(
            fs::read_to_string(h3.crate_dir().join("Cargo.lock")).unwrap(),
            "h3 suite lock\n"
        );
        assert!(h3.crate_dir().join("../h3-quinn/src/lib.rs").is_file());
        assert!(!h2.crate_dir().starts_with(root));

        let copies = [h2.crate_dir(), h3.crate_dir()];
        drop((h2, h3));
        for copy in copies {
            assert!(!copy.exists(), "{}", copy.display());
        }
    }
}
