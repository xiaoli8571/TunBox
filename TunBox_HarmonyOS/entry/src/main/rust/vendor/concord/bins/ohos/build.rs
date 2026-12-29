fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    if std::env::var("CARGO_CFG_TARGET_ENV").as_deref() == Ok("ohos") {
        println!("cargo:rustc-link-lib=c++abi");
        println!("cargo:rustc-cdylib-link-arg=-Wl,-soname,libconcord.so");
        println!("cargo:rustc-cdylib-link-arg=-Wl,-z,defs");
    }
}
