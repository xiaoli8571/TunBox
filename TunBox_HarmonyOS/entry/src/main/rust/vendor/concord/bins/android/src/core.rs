use std::sync::Arc;

use concord_embed::{EmbedOptions, ThreadHook};
use concord_engine::HostProfile;

use crate::platform::{AndroidPlatform, PlatformHost};

const CAPABILITIES: &[&str] = &["tun.inherited", "host.protect", "host.resolveUid"];

/// Everything one `libconcord.so` holds: the embedded core, and the platform through which it
/// asks the `VpnService`.
pub struct Core<C: PlatformHost> {
    embedded: concord_embed::Core,
    platform: Arc<AndroidPlatform<C>>,
}

impl<C: PlatformHost> Core<C> {
    /// `on_thread_start` runs on every runtime thread, so the JVM attachment happens once per thread.
    pub fn new(on_thread_start: Option<ThreadHook>) -> std::io::Result<Self> {
        let options = EmbedOptions {
            host: HostProfile::android(),
            capabilities: CAPABILITIES,
            workers: None,
        };
        let (embedded, platform) = concord_embed::Core::new(
            options,
            on_thread_start,
            AndroidPlatform::<C>::new,
            |platform, engine| {
                let weak = Arc::downgrade(engine);
                platform.bind_sdk_version(move || {
                    weak.upgrade().map_or(0, |engine| engine.sdk_version())
                });
            },
        )?;
        Ok(Core { embedded, platform })
    }

    /// The `VpnService` side that answers `protect` and the owner lookups, or none once it is gone.
    pub fn set_platform_host(&self, host: Option<Arc<C>>) {
        self.platform.set_host(host);
    }
}

impl<C: PlatformHost> AsRef<concord_embed::Core> for Core<C> {
    fn as_ref(&self) -> &concord_embed::Core {
        &self.embedded
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;
    use std::sync::mpsc::{Receiver as Inbox, channel};
    use std::time::Duration;

    use concord_ffi::Receiver;
    use serde_json::{Value, json};

    use super::*;

    use concord_common::sync::lock;

    struct Silent;

    impl PlatformHost for Silent {
        fn protect(&self, _fd: i32) -> bool {
            true
        }
        fn resolve_uid(&self, _protocol: i32, _source: &str, _target: &str) -> i32 {
            -1
        }
        fn resolve_package(&self, _uid: i32) -> String {
            String::new()
        }
    }

    struct Tap(Mutex<std::sync::mpsc::Sender<Vec<u8>>>);

    impl Receiver for Tap {
        fn deliver(&mut self, message: Vec<u8>) -> bool {
            lock(&self.0).send(message).is_ok()
        }
    }

    fn open(core: &Core<Silent>) -> (u64, Inbox<Vec<u8>>) {
        let (sender, inbox) = channel();
        (
            core.embedded.hub().open(Box::new(Tap(Mutex::new(sender)))),
            inbox,
        )
    }

    fn call(core: &Core<Silent>, session: u64, inbox: &Inbox<Vec<u8>>, message: &Value) -> Value {
        assert!(
            core.embedded
                .hub()
                .send(session, message.to_string().as_bytes())
        );
        serde_json::from_slice(&inbox.recv_timeout(Duration::from_secs(10)).unwrap()).unwrap()
    }

    fn hello(core: &Core<Silent>, session: u64, inbox: &Inbox<Vec<u8>>) -> Value {
        call(
            core,
            session,
            inbox,
            &json!({"id": 1, "method": "core.hello", "params": {
                "protocol": {"min": 1, "max": 1},
                "client": {"name": "test", "version": "0"}}}),
        )
    }

    #[test]
    fn hello_names_the_android_platform_and_the_hooks_the_service_provides() {
        let core = Core::<Silent>::new(None).unwrap();
        let (session, inbox) = open(&core);
        let reply = hello(&core, session, &inbox);
        assert_eq!(reply["result"]["server"]["implementation"], "concord");
        assert_eq!(reply["result"]["platform"]["os"], "android");
        assert_eq!(reply["result"]["platform"]["privileged"], false);
        assert_eq!(
            reply["result"]["platform"]["capabilities"],
            json!(["tun.inherited", "host.protect", "host.resolveUid"])
        );
    }

    #[test]
    fn two_sessions_stream_traffic_independently() {
        let core = Core::<Silent>::new(None).unwrap();
        let (first, first_inbox) = open(&core);
        let (second, second_inbox) = open(&core);
        hello(&core, first, &first_inbox);
        hello(&core, second, &second_inbox);

        let watch = call(
            &core,
            first,
            &first_inbox,
            &json!({"id": 2, "method": "traffic.watch", "params": {"intervalMs": 50}}),
        );
        assert_eq!(watch["result"]["snapshot"]["totalUp"], 0);
        assert!(
            second_inbox
                .recv_timeout(Duration::from_millis(200))
                .is_err()
        );
        let sub = watch["result"]["sub"].clone();
        assert!(
            core.embedded.hub().send(
                first,
                json!({"method": "$/credit", "params": {"sub": sub, "n": 4}})
                    .to_string()
                    .as_bytes()
            )
        );
        let event: Value =
            serde_json::from_slice(&first_inbox.recv_timeout(Duration::from_secs(10)).unwrap())
                .unwrap();
        assert_eq!(event["method"], "$/event");
    }

    #[test]
    fn a_host_set_for_the_platform_is_cleared_with_none() {
        let core = Core::<Silent>::new(None).unwrap();
        core.set_platform_host(Some(Arc::new(Silent)));
        assert!(core.platform.has_host());
        core.set_platform_host(None);
        assert!(!core.platform.has_host());
    }
}
