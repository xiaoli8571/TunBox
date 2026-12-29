use std::ffi::{OsStr, OsString};
use std::fmt;
use std::io;
use std::path::{Component, Path, PathBuf};
use std::process::Command;

/// The caller's variables go reads as the caller set them. The first three shape the library, so
/// the script also declares them to cargo.
const OUTPUT: &[&str] = &["SDKROOT", "DEVELOPER_DIR", "MACOSX_DEPLOYMENT_TARGET"];
const INHERITED: &[&str] = &[
    // Where go finds the user's telemetry mode, and git its configuration.
    "HOME",
    "XDG_CONFIG_HOME",
    "APPDATA",
    // Fetching modules, whose contents go.sum then verifies. Variables that point git at a
    // repository, an object store or a trace file stay out.
    "GIT_CONFIG_GLOBAL",
    "GIT_CONFIG_SYSTEM",
    "GIT_CONFIG_NOSYSTEM",
    "GIT_SSH",
    "GIT_SSH_COMMAND",
    "GIT_SSH_VARIANT",
    "GIT_ASKPASS",
    "GIT_TERMINAL_PROMPT",
    "GIT_SSL_CAINFO",
    "GIT_SSL_CAPATH",
    "GIT_PROXY_COMMAND",
    "GIT_ALLOW_PROTOCOL",
    "SSH_AUTH_SOCK",
    "SSH_ASKPASS",
    "NETRC",
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "NO_PROXY",
    "ALL_PROXY",
    "http_proxy",
    "https_proxy",
    "no_proxy",
    "all_proxy",
    "SSL_CERT_FILE",
    "SSL_CERT_DIR",
    "PATH",
    "USERPROFILE",
    "LOCALAPPDATA",
    "SystemRoot",
];

/// Settings that decide where modules and build results come from and are kept. Read with
/// `go env -json`, which also sees what `go env -w` wrote, since the build itself ignores that file.
pub const FETCH_SETTINGS: &[&str] = &[
    "GOCACHE",
    "GOMODCACHE",
    "GOPATH",
    "GOPROXY",
    "GOSUMDB",
    "GOPRIVATE",
    "GONOPROXY",
    "GONOSUMDB",
    "GOVCS",
    "GOAUTH",
    "GOINSECURE",
];

pub const TEMPORARY: &[&str] = &["TMPDIR", "TMP", "TEMP", "GOTMPDIR"];

/// Why the library is not built: an input that cannot be used, or a step that failed.
#[derive(Debug, PartialEq, Eq)]
pub struct Refusal(pub String);

impl From<io::Error> for Refusal {
    fn from(err: io::Error) -> Self {
        Self(err.to_string())
    }
}

impl fmt::Display for Refusal {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.write_str(&self.0)
    }
}

impl From<String> for Refusal {
    fn from(why: String) -> Self {
        Self(why)
    }
}

impl From<&str> for Refusal {
    fn from(why: &str) -> Self {
        Self(why.to_string())
    }
}

pub fn watched_variables(target: &str) -> Vec<String> {
    let mut names = vec![
        "CONCORD_DIST_RELEASE".to_string(),
        "CONCORD_TSNET_REQUIRED".to_string(),
        "CONCORD_TSNET_SHA256".to_string(),
        "GO".to_string(),
        compiler_variable(target),
    ];
    names.extend(OUTPUT.iter().map(ToString::to_string));
    names
}

pub fn compiler_variable(target: &str) -> String {
    format!("CC_{}", target.replace('-', "_"))
}

pub fn library_name(os: &str) -> &'static str {
    match os {
        "windows" => "concord_tsnet.dll",
        "macos" | "ios" => "libconcord_tsnet.dylib",
        _ => "libconcord_tsnet.so",
    }
}

#[derive(Debug, PartialEq, Eq)]
pub struct GoTarget {
    pub os: &'static str,
    pub arch: &'static str,
    pub arm: Option<&'static str>,
}

pub fn go_target(os: &str, env: &str, arch: &str) -> Option<GoTarget> {
    let os = match os {
        // Go has no HarmonyOS port, and its Linux one assumes glibc or musl's ABI.
        _ if env == "ohos" => return None,
        "macos" => "darwin",
        "windows" => "windows",
        "linux" => "linux",
        "android" => "android",
        _ => return None,
    };
    let (arch, arm) = match (arch, os) {
        ("aarch64", _) => ("arm64", None),
        ("x86_64", _) => ("amd64", None),
        ("arm", "android") => ("arm", Some("7")),
        _ => return None,
    };
    Some(GoTarget { os, arch, arm })
}

/// `command` and `link_flags` are what cgo reads, in Go's own quoting.
#[derive(Debug, PartialEq, Eq)]
pub struct Compiler {
    pub program: PathBuf,
    pub command: String,
    pub link_flags: Option<String>,
}

/// `named` is `CC_<target>`, which is one program. Windows ignores it: there it names the MSVC
/// compiler of the Rust build, while cgo needs MinGW. `path` is the `PATH` the program is
/// looked up on.
pub fn c_compiler(
    target: &GoTarget,
    native: bool,
    named: Option<&OsStr>,
    macos_minimum: Option<&str>,
    path: Option<&OsStr>,
) -> Result<Compiler, Refusal> {
    let mut link_flags = None;
    let (first, rest): (OsString, Vec<String>) = match target.os {
        "darwin" => {
            let arch = if target.arch == "amd64" {
                "x86_64"
            } else {
                "arm64"
            };
            let mut rest = ["-arch", arch].map(String::from).to_vec();
            if let Some(version) = macos_minimum {
                let flag = format!("-mmacosx-version-min={version}");
                link_flags = Some(join_command(std::slice::from_ref(&flag))?);
                rest.push(flag);
            }
            ("clang".into(), rest)
        }
        "windows" if target.arch == "arm64" => ("aarch64-w64-mingw32-clang".into(), Vec::new()),
        "windows" => ("gcc".into(), Vec::new()),
        _ => match named {
            Some(program) => (program.to_os_string(), Vec::new()),
            None if native => ("cc".into(), Vec::new()),
            None => return Err("it names no C compiler for cgo".into()),
        },
    };
    let program = find(Path::new(&first), path).ok_or_else(|| {
        let name = first.to_string_lossy();
        if name.contains(SPACES) || name.contains(['\'', '"']) {
            "it must name one program, by its path or its name on PATH: cgo splits a command at \
             spaces and quotes, which this build does not reproduce. Put arguments in a wrapper \
             script and name that"
                .to_string()
        } else {
            format!("cgo needs the C compiler {name}")
        }
    })?;
    let text = program.to_str().ok_or(
        "the C compiler's path is not UTF-8, which cgo's CC cannot carry: name a program whose path is",
    )?;
    let words: Vec<String> = [text.to_string()].into_iter().chain(rest).collect();
    Ok(Compiler {
        program,
        command: join_command(&words)?,
        link_flags,
    })
}

/// The file a name or a path stands for as a program to start, searched for along `path` when
/// `program` is a bare name. On Unix it is one this process may execute, by its effective user as
/// Go's `os/exec` asks, whatever its mode bits say. On Windows it is the `.exe` of that name, the
/// one `std::process::Command` adds when it starts a bare name, so that what cargo watches is what
/// starts; a plain file beside it is not a program, and nor is the `.bat` or `.cmd` wrapper Go
/// would take through `PATHEXT`.
pub fn find(program: &Path, path: Option<&OsStr>) -> Option<PathBuf> {
    if program.components().count() > 1 {
        return startable(std::path::absolute(program).ok()?);
    }
    std::env::split_paths(path?)
        .find_map(|dir| startable(std::path::absolute(dir.join(program)).ok()?))
}

#[cfg(unix)]
fn startable(file: PathBuf) -> Option<PathBuf> {
    use rustix::fs::{Access, AtFlags, CWD, accessat};
    let allowed = accessat(CWD, &file, Access::EXEC_OK, AtFlags::EACCESS).is_ok();
    (allowed && file.is_file()).then_some(file)
}

#[cfg(windows)]
fn startable(file: PathBuf) -> Option<PathBuf> {
    let program = if file
        .extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("exe"))
    {
        file
    } else {
        let mut named = file.into_os_string();
        named.push(".exe");
        named.into()
    };
    program.is_file().then_some(program)
}

const SPACES: [char; 4] = [' ', '\t', '\n', '\r'];

/// go's `quoted.Join`, which cgo's reading of `CC` undoes into the same words.
pub fn join_command(words: &[String]) -> Result<String, Refusal> {
    let quoted = |word: &String| {
        let (single, double) = (word.contains('\''), word.contains('"'));
        match (word.contains(SPACES) || single || double, single, double) {
            (false, ..) => Ok(word.clone()),
            (true, false, _) => Ok(format!("'{word}'")),
            (true, true, false) => Ok(format!("\"{word}\"")),
            (true, true, true) => Err(Refusal(format!("{word} holds both kinds of quote"))),
        }
    };
    Ok(words
        .iter()
        .map(quoted)
        .collect::<Result<Vec<_>, _>>()?
        .join(" "))
}

/// A release build of a host's package, which only `xtask dist` asks for by setting
/// `CONCORD_DIST_RELEASE`, and any other build that sets `CONCORD_TSNET_REQUIRED=1`.
pub fn required(dist: Option<&OsStr>, public: Option<&OsStr>) -> bool {
    dist.is_some() || public.is_some_and(|value| value == "1")
}

/// A pin the build did not produce, which only a build that pins nothing may take from its
/// caller: the loader reads an empty one as no pin, so an empty one given here would switch the
/// check off.
pub fn host_pin(required: bool, given: Option<&OsStr>) -> Result<(), Refusal> {
    match given {
        Some(pin) if !required && pin.is_empty() => Err(Refusal(
            "CONCORD_TSNET_SHA256 is set but empty: unset it, or give the library's sha256"
                .to_string(),
        )),
        _ => Ok(()),
    }
}

/// The whole environment of the version check and of `go build`.
pub fn go_environment(
    caller: impl Fn(&str) -> Option<OsString>,
    fetched: &[(&str, String)],
    target: &GoTarget,
    compiler: &Compiler,
    temporary: &Path,
) -> Vec<(String, OsString)> {
    let mut environment: Vec<(String, OsString)> = INHERITED
        .iter()
        .chain(OUTPUT)
        .filter_map(|name| Some(((*name).to_string(), caller(name)?)))
        .collect();
    let mut set = |name: &str, value: OsString| environment.push((name.to_string(), value));
    for (name, value) in fetched.iter().filter(|(_, value)| !value.is_empty()) {
        set(name, value.into());
    }
    for name in TEMPORARY {
        set(name, temporary.into());
    }
    for (name, value) in [
        ("CGO_ENABLED", "1"),
        ("GOOS", target.os),
        ("GOARCH", target.arch),
        ("CC", &compiler.command),
        ("GOTOOLCHAIN", "local"),
        ("GOENV", "off"),
        ("GOWORK", "off"),
        ("GOFLAGS", "-mod=readonly"),
    ] {
        set(name, value.into());
    }
    if let Some(arm) = target.arm {
        set("GOARM", arm.into());
    }
    // go holds its own code to GOAMD64=v1, but cgo's C compiler takes its distribution's default.
    // `-O2 -g` is what go uses when the variable is unset.
    if (target.os, target.arch) == ("linux", "amd64") {
        set("CGO_CFLAGS", "-march=x86-64 -O2 -g".into());
    }
    if let Some(flags) = &compiler.link_flags {
        set("CGO_LDFLAGS", flags.into());
    }
    environment
}

pub fn go_command(go: &Path, directory: &Path, environment: &[(String, OsString)]) -> Command {
    let mut command = Command::new(go);
    command
        .current_dir(directory)
        .env_clear()
        .envs(environment.iter().map(|(name, value)| (name, value)));
    command
}

/// What go reads from go.mod, as `go mod edit -json` prints it: go also decides what its quoting
/// and comments mean.
#[derive(Debug, PartialEq, Eq)]
pub struct Module {
    pub toolchain: Option<String>,
    /// The directories `replace` lines point at, resolved against the module's own directory.
    pub local_replacements: Vec<PathBuf>,
}

pub fn module(json: &str, directory: &Path) -> Result<Module, Refusal> {
    let module: serde_json::Value =
        serde_json::from_str(json).map_err(|err| Refusal(format!("go mod edit printed: {err}")))?;
    let local_replacements = module["Replace"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|replace| &replace["New"])
        .filter(|new| new["Version"].as_str().unwrap_or_default().is_empty())
        .filter_map(|new| new["Path"].as_str())
        .map(|path| normalize(&directory.join(path)))
        .collect();
    Ok(Module {
        toolchain: module["Toolchain"].as_str().map(str::to_string),
        local_replacements,
    })
}

/// Asks go for `FETCH_SETTINGS` in the caller's environment, so the user's own settings answer.
/// `GOFLAGS` is set because go applies the caller's before the command's own arguments, and `-u`
/// or `-json` there would change what `go env` does with them.
pub fn settings_command(go: &Path, directory: &Path, temporary: &Path) -> Command {
    let mut command = Command::new(go);
    command
        .current_dir(directory)
        .env("GOTOOLCHAIN", "local")
        .env("GOFLAGS", "-mod=readonly")
        .envs(TEMPORARY.iter().map(|name| (name, temporary)))
        .args(["env", "-json"])
        .args(FETCH_SETTINGS);
    command
}

/// The values `go env -json` printed for `FETCH_SETTINGS`.
pub fn settings(json: &str) -> Result<Vec<(&'static str, String)>, Refusal> {
    let settings: serde_json::Value =
        serde_json::from_str(json).map_err(|err| Refusal(format!("go env printed: {err}")))?;
    FETCH_SETTINGS
        .iter()
        .map(|name| match settings[*name].as_str() {
            Some(value) => Ok((*name, value.to_string())),
            None => Err(Refusal(format!("go env printed no {name}"))),
        })
        .collect()
}

/// A value of a `cargo:` line, which cannot carry what does not fit in one line unchanged.
pub fn cargo_path(path: &Path) -> Result<&str, Refusal> {
    path.to_str()
        .filter(|text| text.trim() == *text && !text.contains(['\n', '\r']))
        .ok_or_else(|| {
            Refusal(format!(
                "{} cannot be given to cargo on one line",
                path.display()
            ))
        })
}

fn normalize(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for component in path.components() {
        match component {
            Component::ParentDir => {
                out.pop();
            }
            Component::CurDir => {}
            other => out.push(other),
        }
    }
    out
}

/// A release build pins the library it ships beside. Android's is inside the signed package,
/// where nothing can be swapped beside it.
pub fn pins(required: bool, os: &str) -> bool {
    required && os != "android"
}
