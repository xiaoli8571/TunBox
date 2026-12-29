//! Host-only controller fixture for verify-{provider,startup}-selection-runtime.mjs.
//! No TUN, system routing, or real subscriptions. Only accepts a temporary test home.
use concord_api::{Origin, Reload};
use concord_embed::{Core, EmbedOptions};
use concord_engine::HostProfile;
use concord_platform::NativePlatform;
use std::{env, fs, path::PathBuf};

fn main() {
    let home = PathBuf::from(env::args_os().nth(1).expect("fixture directory"))
        .canonicalize().expect("fixture directory");
    let tmp = env::temp_dir().canonicalize().unwrap();
    assert_eq!(home.parent(), Some(tmp.as_path()));
    assert!(home.file_name().unwrap().to_string_lossy().starts_with("tunbox-probe-"));
    let text = fs::read_to_string(home.join("config.yaml")).expect("fixture profile");
    assert!(text.contains("external-controller: 127.0.0.1:"));
    let options = EmbedOptions {
        host: HostProfile::ohos(),
        capabilities: &[],
        workers: std::num::NonZeroUsize::new(2),
        profile_controller: true,
    };
    let (core, _) = Core::new(options, None, NativePlatform::new, |_, _| {}).unwrap();
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    rt.block_on(async {
        let engine = core.control().engine();
        engine.init_async(&home.to_string_lossy(), 26).await.unwrap();
        core.control().reload_profile_as(Origin::Host, Reload::Text(text)).await.unwrap();
        engine.start_listeners().await;
        tokio::time::sleep(std::time::Duration::from_secs(90)).await;
    });
}
