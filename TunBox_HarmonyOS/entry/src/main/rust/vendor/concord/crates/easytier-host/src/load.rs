//! Where the library may be loaded from. A release build loads only bytes matching the hash it
//! was built with; a development build without one loads only the file named to it.

use std::ffi::c_void;
use std::path::{Path, PathBuf};

use concord_easytier_abi as abi;

use crate::{Functions, Library};

pub const LIBRARY_NAME: &str = if cfg!(target_os = "windows") {
    "concord_easytier.dll"
} else if cfg!(target_vendor = "apple") {
    "libconcord_easytier.dylib"
} else {
    "libconcord_easytier.so"
};

const PINNED: Option<&str> = concord_dylib::pin(option_env!("CONCORD_EASYTIER_SHA256"));

const PATH_VARIABLE: &str = "CONCORD_EASYTIER_LIB";

const SPEC: concord_dylib::Spec = concord_dylib::Spec {
    file_name: LIBRARY_NAME,
    stage_prefix: "concord-easytier-",
    memfd_name: c"concord-easytier",
};

const WHERE: &str = if cfg!(target_os = "android") {
    "an easytier node needs it among the app's native libraries"
} else {
    "an easytier node needs it next to Concord"
};

#[derive(Debug, thiserror::Error)]
pub enum LoadError {
    #[error("the EasyTier library {LIBRARY_NAME} was not found ({cause}); {WHERE}")]
    NotFound { cause: String },
    #[error(
        "this Concord was built without a hash for the EasyTier library {LIBRARY_NAME}, so it does not load one"
    )]
    Unpinned,
    #[error("the EasyTier library {LIBRARY_NAME} lacks {symbol}: {cause}")]
    Symbol { symbol: &'static str, cause: String },
    #[error(
        "the EasyTier library speaks ABI {found}, this Concord needs {}",
        abi::ABI_VERSION
    )]
    Version { found: i32 },
    #[error(
        "the EasyTier library {path} failed verification: {}this Concord was built for {pinned}",
        found.as_ref().map(|found| format!("its SHA-256 is {found}, ")).unwrap_or_default()
    )]
    Mismatch {
        path: String,
        found: Option<String>,
        pinned: &'static str,
    },
    #[error("the checked EasyTier library could not be loaded: {0}")]
    Stage(String),
}

impl From<concord_dylib::Error> for LoadError {
    fn from(err: concord_dylib::Error) -> Self {
        match err {
            concord_dylib::Error::Mismatch {
                path,
                found,
                pinned,
            } => LoadError::Mismatch {
                path,
                found,
                pinned,
            },
            concord_dylib::Error::Stage(why) => LoadError::Stage(why),
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Platform {
    Android,
    Windows,
    Apple,
    Other,
}

const PLATFORM: Platform = if cfg!(target_os = "android") {
    Platform::Android
} else if cfg!(target_os = "windows") {
    Platform::Windows
} else if cfg!(target_vendor = "apple") {
    Platform::Apple
} else {
    Platform::Other
};

/// What the choice of paths depends on. `variable` and `beside` are asked for only where the
/// build may use them.
struct Build<V, B> {
    platform: Platform,
    pinned: bool,
    debug: bool,
    elevated: bool,
    variable: V,
    beside: B,
}

fn candidates(
    build: Build<impl FnOnce() -> Option<PathBuf>, impl FnOnce() -> Option<PathBuf>>,
) -> Result<Vec<PathBuf>, LoadError> {
    if build.platform == Platform::Android {
        return Ok(vec![PathBuf::from(LIBRARY_NAME)]);
    }
    let named = if build.elevated || !(build.pinned || build.debug) {
        None
    } else {
        (build.variable)()
    };
    if !build.pinned {
        return match named {
            _ if !build.debug => Err(LoadError::Unpinned),
            Some(path) => Ok(vec![path]),
            None => Err(LoadError::NotFound {
                cause: format!("a development build loads only the file {PATH_VARIABLE} names"),
            }),
        };
    }
    let mut out: Vec<PathBuf> = named.into_iter().collect();
    if let Some(dir) = (build.beside)() {
        out.push(dir.join(LIBRARY_NAME));
        if build.platform == Platform::Apple {
            out.push(dir.join("../Frameworks").join(LIBRARY_NAME));
        }
    }
    // Windows looks a bare name up along PATH too, where anyone may put a DLL of that name.
    if build.platform != Platform::Windows && !build.elevated {
        out.push(PathBuf::from(LIBRARY_NAME));
    }
    Ok(out)
}

pub(crate) fn load() -> Result<Library, LoadError> {
    let elevated = concord_platform::is_setuid_elevated();
    let paths = candidates(Build {
        platform: PLATFORM,
        pinned: PINNED.is_some(),
        debug: cfg!(debug_assertions),
        elevated,
        variable: || std::env::var_os(PATH_VARIABLE).map(PathBuf::from),
        beside: || Some(std::env::current_exe().ok()?.parent()?.to_path_buf()),
    })?;
    let mut causes = Vec::new();
    for path in paths {
        match open(&path, elevated)? {
            Opened::Loaded(library) => return Ok(library),
            Opened::Missing(why) => causes.push(why),
        }
    }
    Err(LoadError::NotFound {
        cause: causes.join("; "),
    })
}

enum Opened {
    Loaded(Library),
    /// Nothing loadable at this path; the next candidate may have it.
    Missing(String),
}

fn open(path: &Path, elevated: bool) -> Result<Opened, LoadError> {
    // SAFETY: `path` is one of `candidates`: held to the pin of the library this build was made
    // with, named by whoever runs a debug build, or the APK's own.
    let lib = match unsafe { concord_dylib::open(&SPEC, path, PINNED, elevated) }? {
        concord_dylib::Opened::Loaded(lib) => lib,
        concord_dylib::Opened::Missing(why) => return Ok(Opened::Missing(why)),
    };
    let bound = bind(|name| {
        // SAFETY: only the address is taken here; `bind` gives each one its ABI signature.
        unsafe { lib.get::<*const c_void>(name.as_bytes()) }
            .map(|found| *found)
            .map_err(|err| LoadError::Symbol {
                symbol: name,
                cause: err.to_string(),
            })
    });
    match bound {
        Ok(fns) => Ok(Opened::Loaded(Library {
            fns,
            _lib: Some(lib),
        })),
        Err(err) => {
            // Loading ran the library's initialisers, so its code stays mapped.
            std::mem::forget(lib);
            Err(err)
        }
    }
}

fn bind(
    mut symbol: impl FnMut(&'static str) -> Result<*const c_void, LoadError>,
) -> Result<Functions, LoadError> {
    let version = symbol("cet_abi_version")?;
    // SAFETY: `cet_abi_version` has this signature in every ABI version.
    let version = unsafe { std::mem::transmute::<*const c_void, abi::AbiVersionFn>(version) };
    // SAFETY: it takes nothing and returns a constant.
    let found = unsafe { version() };
    if found != abi::ABI_VERSION {
        return Err(LoadError::Version { found });
    }
    let start = symbol("cet_start")?;
    let stop = symbol("cet_stop")?;
    let send = symbol("cet_send")?;
    let ready = symbol("cet_ready")?;
    let answer = symbol("cet_dns_answer")?;
    // SAFETY: the ABI version matched, so each symbol has the signature `concord-easytier-abi`
    // names for it.
    Ok(unsafe {
        Functions {
            start: std::mem::transmute::<*const c_void, abi::StartFn>(start),
            stop: std::mem::transmute::<*const c_void, abi::StopFn>(stop),
            send: std::mem::transmute::<*const c_void, abi::SendFn>(send),
            ready: std::mem::transmute::<*const c_void, abi::ReadyFn>(ready),
            answer: std::mem::transmute::<*const c_void, abi::DnsAnswerFn>(answer),
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn paths(
        platform: Platform,
        pinned: bool,
        debug: bool,
        elevated: bool,
        variable: Option<&str>,
    ) -> Result<Vec<PathBuf>, LoadError> {
        candidates(Build {
            platform,
            pinned,
            debug,
            elevated,
            variable: || variable.map(PathBuf::from),
            beside: || Some(PathBuf::from("/app")),
        })
    }

    #[test]
    fn a_release_build_without_a_hash_opens_nothing() {
        for platform in [Platform::Windows, Platform::Apple, Platform::Other] {
            for elevated in [false, true] {
                let refused = paths(platform, false, false, elevated, Some("/tmp/any"));
                assert!(matches!(refused, Err(LoadError::Unpinned)));
            }
        }
    }

    #[test]
    fn a_development_build_without_a_hash_opens_only_the_named_file() {
        let named = paths(Platform::Other, false, true, false, Some("/build/lib")).unwrap();
        assert_eq!(named, [PathBuf::from("/build/lib")]);
        let unset = paths(Platform::Other, false, true, false, None);
        assert!(matches!(unset, Err(LoadError::NotFound { .. })));
        let elevated = paths(Platform::Other, false, true, true, Some("/build/lib"));
        assert!(matches!(elevated, Err(LoadError::NotFound { .. })));
    }

    #[test]
    fn a_pinned_build_tries_the_named_file_then_beside_itself_then_the_loader() {
        let found = paths(Platform::Other, true, false, false, Some("/x/lib")).unwrap();
        let beside = Path::new("/app").join(LIBRARY_NAME);
        assert_eq!(
            found,
            [PathBuf::from("/x/lib"), beside.clone(), LIBRARY_NAME.into()]
        );
        let elevated = paths(Platform::Other, true, false, true, Some("/x/lib")).unwrap();
        assert_eq!(elevated, std::slice::from_ref(&beside));
        let windows = paths(Platform::Windows, true, false, false, None).unwrap();
        assert_eq!(windows, [beside]);
    }

    #[test]
    fn android_asks_neither_the_environment_nor_the_executable() {
        for pinned in [false, true] {
            let found = candidates(Build {
                platform: Platform::Android,
                pinned,
                debug: false,
                elevated: false,
                variable: || -> Option<PathBuf> { panic!("the environment was read") },
                beside: || -> Option<PathBuf> { panic!("the executable was asked for") },
            });
            assert_eq!(found.unwrap(), [PathBuf::from(LIBRARY_NAME)]);
        }
    }

    #[test]
    fn a_library_of_another_abi_is_refused_before_its_other_symbols_are_looked_up() {
        extern "C" fn other() -> i32 {
            abi::ABI_VERSION + 1
        }
        let mut asked = Vec::new();
        let refused = bind(|name| {
            asked.push(name);
            Ok((other as extern "C" fn() -> i32) as *const c_void)
        });
        assert!(
            matches!(refused, Err(LoadError::Version { found }) if found == abi::ABI_VERSION + 1)
        );
        assert_eq!(asked, ["cet_abi_version"]);
    }
}
