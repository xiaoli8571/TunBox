use std::sync::Arc;

use concord_easytier_abi as abi;

use crate::Notifier;

impl Notifier {
    /// A notifier of no instance, for tests of a [`Host`](crate::Host). `woken` sees each
    /// [`Notifier::ready`]: the handle, then whether it may read and whether it may write.
    pub fn observed(woken: impl Fn(i64, bool, bool) + Send + Sync + 'static) -> Notifier {
        type Woken = Arc<dyn Fn(i64, bool, bool) + Send + Sync>;
        static OBSERVERS: std::sync::Mutex<Vec<Woken>> = std::sync::Mutex::new(Vec::new());

        #[allow(clippy::disallowed_methods, reason = "poisoning is recovered here")]
        fn observers() -> std::sync::MutexGuard<'static, Vec<Woken>> {
            OBSERVERS
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
        }
        unsafe extern "C" fn ready(id: i64, handle: i64, direction: i32) {
            let woken = usize::try_from(id)
                .ok()
                .and_then(|id| observers().get(id).cloned());
            if let Some(woken) = woken {
                woken(
                    handle,
                    direction & abi::READ != 0,
                    direction & abi::WRITE != 0,
                );
            }
        }
        unsafe extern "C" fn answer(_: i64, _: i64, _: *const u8, _: usize, _: i32) {}
        unsafe extern "C" fn send(_: i64, _: *const *const u8, _: *const usize, _: usize) -> i64 {
            abi::CLOSED
        }

        let mut all = observers();
        all.push(Arc::new(woken));
        Notifier {
            id: i64::try_from(all.len() - 1).unwrap_or(i64::MAX),
            ready,
            answer,
            send,
        }
    }

    #[must_use]
    pub fn detached() -> Notifier {
        Notifier::observed(|_, _, _| {})
    }
}
