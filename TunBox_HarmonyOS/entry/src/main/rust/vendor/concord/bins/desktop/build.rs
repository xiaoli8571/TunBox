//! Links the `Info.plist` a macOS host names into the executable: a non-root core sees other
//! processes' sockets on macOS 27 only under a dotted bundle identifier.

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-env-changed=CONCORD_MACOS_INFO_PLIST");
    println!("cargo:rerun-if-env-changed=CONCORD_DIST_RELEASE");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("macos") {
        return;
    }
    // `xtask dist` sets the first, to its plist or to nothing, and the host's own is then not read.
    let Some(plist) = std::env::var_os("CONCORD_DIST_RELEASE")
        .or_else(|| std::env::var_os("CONCORD_MACOS_INFO_PLIST"))
        .filter(|value| !value.is_empty())
    else {
        return;
    };
    let plist = std::path::PathBuf::from(plist);
    // The linker and cargo resolve a relative path against different directories.
    assert!(plist.is_absolute(), "the Info.plist path must be absolute");
    let plist = plist
        .to_str()
        .filter(|text| text.trim() == *text && !text.contains(['\n', '\r']))
        .expect("the Info.plist path must fit on one line of cargo's output");
    println!("cargo:rerun-if-changed={plist}");
    for argument in ["-sectcreate", "__TEXT", "__info_plist", plist] {
        println!("cargo:rustc-link-arg-bin=concord=-Xlinker");
        println!("cargo:rustc-link-arg-bin=concord={argument}");
    }
}
