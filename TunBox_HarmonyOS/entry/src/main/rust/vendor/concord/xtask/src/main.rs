mod bench;
mod comments;
mod commits;
#[cfg(test)]
mod default_features;
mod dist;
#[cfg(test)]
mod doc_paths;
#[cfg(test)]
mod fuzz_lock;
mod go;
mod h2_tests;
mod internal_marks;
mod interop_peers;
mod layers;
#[cfg(test)]
mod lockfile_generations;
mod mihomo_keys;
#[cfg(test)]
mod mitm_fixtures;
mod module_corpus;
mod module_marks;
mod public_suffix;
#[cfg(test)]
mod public_tree;
#[cfg(test)]
mod ratchets;
#[cfg(test)]
mod reference_choices;
mod schema;
mod size;
#[cfg(test)]
mod stream_policy;
#[cfg(test)]
mod task_owner;
mod test_vendor;
#[cfg(test)]
mod tunables;
#[cfg(test)]
mod unsafe_policy;
mod vendor_advisories;
mod vendor_cargo;
#[cfg(test)]
mod vendor_patches;

use std::process::ExitCode;

fn main() -> ExitCode {
    let mut args = std::env::args().skip(1);
    let result = match args.next().as_deref() {
        Some("check-layers") => layers::check(),
        Some("schema") => schema::run(args.next().as_deref() == Some("--check")),
        Some("check-size") => size::check(args.next().as_deref(), args.next().as_deref()),
        Some("bench") => bench::run(args.collect()),
        Some("check-commits") => commits::check(&args.collect::<Vec<_>>()),
        Some("check-comments") => comments::check(&args.collect::<Vec<_>>()),
        Some("mihomo-keys") => mihomo_keys::run(args.next().as_deref()),
        Some("check-interop-peers") => interop_peers::check(),
        Some("check-go") => go::check(),
        Some("dist") => dist::run(args.collect()),
        Some("test-h2") => h2_tests::run(),
        Some("test-vendor") => test_vendor::run(&args.collect::<Vec<_>>()),
        Some("check-vendor-advisories") => vendor_advisories::check(),
        Some("public-suffix") => public_suffix::run(),
        Some("module-corpus") => module_corpus::run(),
        _ => Err(
            "usage: xtask check-layers | schema [--check] | check-size <file> <max-bytes> \
             | check-commits <git log revisions> | check-comments [git diff revisions] | mihomo-keys <mihomo checkout> | check-interop-peers | check-go \
             | test-h2 | test-vendor [crate...] | check-vendor-advisories | public-suffix | module-corpus | dist --target <triple> --out <dir> | bench [--quick|--full] [--base <rev>|--no-baseline] [--mihomo <path>] [concord-bench run options]"
                .to_string(),
        ),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("{message}");
            ExitCode::FAILURE
        }
    }
}
