//! `xtask check-go`: the checks of the Go half of `concord-tsnet` (`crates/tsnet/go`) that
//! building it does not run: `gofmt`, `go vet` with and without the `ctstest` tag, and its tests,
//! which drive the library through cgo, with those of the vendored port mapper, all under the `omit-tags.txt` the shipped library is built
//! with. A machine without `go` skips them and says so.

use std::io;
use std::path::Path;
use std::process::Command;

const DIR: &str = "crates/tsnet/go";
const PORT_MAPPER: &str = "github.com/sagernet/tailscale/net/portmapper";
const FFI_EXIT_NODE_TEST: &str =
    "engine::mesh_tests::exit_node_filtered_split_route_hands_back_to_concord_dns";

pub fn check() -> Result<(), String> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let dir = root.join(DIR);
    let version = match go(&dir).arg("version").output() {
        Ok(out) => String::from_utf8_lossy(&out.stdout).trim().to_string(),
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            println!("check-go: skipped, no `go` on PATH, so {DIR} was neither vetted nor tested");
            return Ok(());
        }
        Err(err) => return Err(format!("go version: {err}")),
    };
    println!("check-go: {version}");
    let unformatted = Command::new("gofmt")
        .args(["-l", "."])
        .current_dir(&dir)
        .output()
        .map_err(|err| format!("gofmt: {err}"))?;
    let unformatted = String::from_utf8_lossy(&unformatted.stdout);
    if !unformatted.trim().is_empty() {
        return Err(format!("gofmt would change: {}", unformatted.trim()));
    }
    let omit = std::fs::read_to_string(dir.join("omit-tags.txt"))
        .map_err(|err| format!("{DIR}/omit-tags.txt: {err}"))?;
    let shipped = omit.split_whitespace().collect::<Vec<_>>().join(" ");
    let tested = format!("ctstest {shipped}");
    run(&dir, &["vet", "-tags", &shipped, "."])?;
    run(&dir, &["vet", "-tags", &tested, "."])?;
    run(&dir, &["test", "-count=1", "-tags", &tested, "."])?;
    run(&dir, &["test", "-count=1", "-tags", &shipped, PORT_MAPPER])?;
    run_ffi_test(&root, FFI_EXIT_NODE_TEST)?;
    run_ffi_test(
        &root,
        "engine::mesh_tests::direct_system_dials_query_only_the_requested_family",
    )
}

fn run_ffi_test(root: &Path, test: &str) -> Result<(), String> {
    let output = Command::new(env!("CARGO"))
        .current_dir(root)
        .args([
            "test",
            "--locked",
            "-p",
            "concord-engine",
            "--lib",
            test,
            "--",
            "--ignored",
            "--exact",
        ])
        .output()
        .map_err(|err| format!("cargo test {test}: {err}"))?;
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    if !stdout.is_empty() {
        print!("{stdout}");
    }
    if !output.status.success() {
        if !stderr.is_empty() {
            eprint!("{stderr}");
        }
        return Err(format!("FFI test {test} failed"));
    }
    verify_ffi_test_output(test, &stdout)
}

fn verify_ffi_test_output(test_name: &str, stdout: &str) -> Result<(), String> {
    let expected = format!("test {test_name} ... ok");
    if stdout.lines().any(|line| line.trim() == expected) {
        Ok(())
    } else {
        Err(format!(
            "FFI test {test_name} did not run (missing `{expected}` in cargo test output)"
        ))
    }
}

/// `go` as found on PATH: go.mod's `toolchain` line would otherwise have it download that
/// release first.
fn go(dir: &Path) -> Command {
    let mut command = Command::new("go");
    command.current_dir(dir).env("GOTOOLCHAIN", "local");
    command
}

fn run(dir: &Path, args: &[&str]) -> Result<(), String> {
    let status = go(dir)
        .args(args)
        .status()
        .map_err(|err| format!("go {}: {err}", args.join(" ")))?;
    if status.success() {
        Ok(())
    } else {
        Err(format!("go {} failed in {DIR}", args.join(" ")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verify_ffi_test_output_fails_on_zero_match_or_wrong_test() {
        let zero_match = "\nrunning 0 tests\n\ntest result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 186 filtered out; finished in 0.00s\n";
        assert!(verify_ffi_test_output(FFI_EXIT_NODE_TEST, zero_match).is_err());

        let wrong_name = "\nrunning 1 test\ntest engine::mesh_tests::other_test ... ok\n\ntest result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 185 filtered out\n";
        assert!(verify_ffi_test_output(FFI_EXIT_NODE_TEST, wrong_name).is_err());

        let ignored_not_run = format!(
            "\nrunning 1 test\ntest {FFI_EXIT_NODE_TEST} ... ignored\n\ntest result: ok. 0 passed; 0 failed; 1 ignored\n"
        );
        assert!(verify_ffi_test_output(FFI_EXIT_NODE_TEST, &ignored_not_run).is_err());

        let matched = format!(
            "\nrunning 1 test\ntest {FFI_EXIT_NODE_TEST} ... ok\n\ntest result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 185 filtered out; finished in 1.20s\n"
        );
        assert!(verify_ffi_test_output(FFI_EXIT_NODE_TEST, &matched).is_ok());
    }
}
