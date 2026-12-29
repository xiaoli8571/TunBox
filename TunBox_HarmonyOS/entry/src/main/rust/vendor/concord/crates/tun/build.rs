fn main() {
    println!("cargo::rerun-if-changed=build.rs");
    println!("cargo::rustc-check-cfg=cfg(linux_host)");
    let var = |name: &str| std::env::var(name).unwrap_or_default();
    // HarmonyOS reports `target_os = "linux"`, but there the host owns the interface and routes.
    if var("CARGO_CFG_TARGET_OS") == "linux" && var("CARGO_CFG_TARGET_ENV") != "ohos" {
        println!("cargo::rustc-cfg=linux_host");
    }
}
