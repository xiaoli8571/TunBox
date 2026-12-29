//! `concord run`: the core on its own, driven through the same calls an embedding app makes
//! over the control connection (`config.validate`, `core.init`, `config.apply`, `engine.start`).

use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::process::ExitCode;
use std::sync::Arc;

use concord_api::{Control, ControlService, Delivery, EventStream};
use concord_proto::types::{CoreInitParams, Empty, LogEntry, LogLevel, LogWatchParams};
use concord_proto::{ApiError, ErrorData};
use futures_util::StreamExt;
use tokio_util::sync::CancellationToken;

pub const USAGE: &str = "\
Usage: concord run [-c <file>] [-d <directory>] [options]

  -c, -f, --config <file>             The Clash profile to run [default: <directory>/config.yaml]
      --compose <file>                A recipe that makes the profile, set over one the profile
                                      file holds; its source defaults to that file
  -d, --directory <directory>         Home of the working config, geo data and provider caches
                                      [default: ~/.config/concord]
      --memory-watchdog               Enable the process memory watchdog (Available mode)
      --memory-limit <bytes>          Enable the watchdog with a process memory limit in bytes
      --memory-safety-margin <bytes>  Safety margin in bytes for the memory watchdog
      --memory-report-only            Log memory pressure without closing connections
  -h, --help                          Print this help

The profile is copied to <directory>/config.yaml, which the core owns. SIGHUP re-reads it.
";

const CONFIG_FILE: &str = "config.yaml";

#[derive(Debug, PartialEq)]
pub enum Command {
    Run(Options),
    Help,
}

#[derive(Debug, PartialEq)]
pub struct Options {
    pub config: Option<PathBuf>,
    pub compose: Option<PathBuf>,
    pub home: PathBuf,
    pub memory_watchdog: Option<bool>,
    pub memory_limit: Option<u64>,
    pub memory_safety_margin: Option<u64>,
    pub memory_report_only: Option<bool>,
}

pub fn parse(args: impl IntoIterator<Item = String>) -> Result<Command, String> {
    let mut config = None;
    let mut compose = None;
    let mut home = None;
    let mut memory_watchdog = None;
    let mut memory_limit = None;
    let mut memory_safety_margin = None;
    let mut memory_report_only = None;
    let mut args = args.into_iter();
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "-h" | "--help" => return Ok(Command::Help),
            "-c" | "-f" | "--config" => {
                let value = args.next().ok_or_else(|| format!("{arg} needs a value"))?;
                config = Some(PathBuf::from(value));
            }
            "--compose" => {
                let value = args.next().ok_or_else(|| format!("{arg} needs a value"))?;
                compose = Some(PathBuf::from(value));
            }
            "-d" | "--directory" => {
                let value = args.next().ok_or_else(|| format!("{arg} needs a value"))?;
                home = Some(PathBuf::from(value));
            }
            "--memory-watchdog" => memory_watchdog = Some(true),
            "--memory-report-only" => memory_report_only = Some(true),
            "--memory-limit" => {
                let value = args.next().ok_or_else(|| format!("{arg} needs a value"))?;
                memory_limit = Some(
                    value
                        .parse::<u64>()
                        .map_err(|_| format!("{arg}: invalid byte count {value}"))?,
                );
            }
            "--memory-safety-margin" => {
                let value = args.next().ok_or_else(|| format!("{arg} needs a value"))?;
                memory_safety_margin = Some(
                    value
                        .parse::<u64>()
                        .map_err(|_| format!("{arg}: invalid byte count {value}"))?,
                );
            }
            _ => return Err(format!("unexpected argument {arg}")),
        }
    }
    let home = match home {
        Some(home) => home,
        None => default_home().ok_or("no home directory is known; pass -d")?,
    };
    Ok(Command::Run(Options {
        config,
        compose,
        home,
        memory_watchdog,
        memory_limit,
        memory_safety_margin,
        memory_report_only,
    }))
}

fn default_home() -> Option<PathBuf> {
    let home = std::env::var_os(if cfg!(windows) { "USERPROFILE" } else { "HOME" })?;
    Some(PathBuf::from(home).join(".config").join("concord"))
}

pub async fn run(control: Arc<Control>, options: Options) -> ExitCode {
    let controller_stop = CancellationToken::new();
    let controller = tokio::spawn(concord_controller::serve(
        Arc::clone(&control),
        controller_stop.clone(),
    ));
    let terminated = super::termination();
    tokio::pin!(terminated);
    let mut hangup = Hangup::new();
    // `start` can be dropped at any await: what it has begun to put in force finishes on the engine's own task,
    // which `shut_down` waits for before undoing it.
    let started = tokio::select! {
        // `termination` installs its handlers when first polled, which has to be before `start` sets anything up.
        biased;
        () = &mut terminated => None,
        () = hangup.recv() => Some(Err("SIGHUP before the core had started".to_owned())),
        started = start(&control, &options) => Some(started),
    };
    let code = match started {
        None => ExitCode::SUCCESS,
        Some(Ok(home)) => {
            eprintln!("[INFO] started");
            serve(&control, &options, &home, terminated, hangup).await;
            ExitCode::SUCCESS
        }
        Some(Err(message)) => {
            eprintln!("[ERROR] {message}");
            ExitCode::FAILURE
        }
    };
    controller_stop.cancel();
    let _ = controller.await;
    super::shut_down(&control).await;
    code
}

async fn start(control: &Arc<Control>, options: &Options) -> Result<PathBuf, String> {
    let home = std::path::absolute(&options.home)
        .map_err(|err| format!("{}: {err}", options.home.display()))?;
    std::fs::create_dir_all(&home).map_err(|err| format!("{}: {err}", home.display()))?;
    let logs = watch_logs(control).await.map_err(|err| err.to_string())?;
    tokio::spawn(print_logs(Arc::clone(control), logs));
    control
        .core_init(CoreInitParams {
            home: home.to_string_lossy().into_owned(),
            sdk_int: None,
        })
        .await
        .map_err(|err| err.to_string())?;
    control.set_cli_watchdog_options(concord_proto::types::Options {
        memory_watchdog: options.memory_watchdog,
        memory_limit: options.memory_limit,
        memory_safety_margin: options.memory_safety_margin,
        memory_report_only: options.memory_report_only,
        ..Default::default()
    });
    point(control, options).map_err(|err| err.to_string())?;
    load(control, options, &home).await?;
    control
        .engine_start(Empty {})
        .await
        .map_err(|err| err.to_string())?;
    Ok(home)
}

/// Tells the core which files a reload reads, so that it, not each reload, picks among them.
fn point(control: &Control, options: &Options) -> std::io::Result<()> {
    let config = options.config.as_deref().map(absolute).transpose()?;
    let compose = options.compose.as_deref().map(absolute).transpose()?;
    control.set_started_from(config, compose);
    Ok(())
}

fn absolute(path: &Path) -> std::io::Result<PathBuf> {
    std::path::absolute(path)
        .map_err(|err| std::io::Error::new(err.kind(), format!("{}: {err}", path.display())))
}

/// Applies the profile `-f` names, which the working copy takes once it is installed, or the
/// working copy itself, which is read once and not written back. A bad edit followed by SIGHUP
/// leaves the running config and the working copy alone.
async fn load(control: &Control, options: &Options, home: &Path) -> Result<(), String> {
    let source = match options.config.as_deref() {
        Some(config) => absolute(config).map_err(|err| err.to_string())?,
        None => home.join(CONFIG_FILE),
    };
    let applied = match control
        .reload_profile_as(concord_api::Origin::Host, concord_api::Reload::Started)
        .await
    {
        Ok(applied) => applied,
        // Only a recipe falls back, and only while no config is in force: the core runs the
        // built-in default, which a controller can replace.
        Err(err)
            if matches!(
                err.data,
                ErrorData::Rejected {
                    fell_back: Some(true),
                    ..
                }
            ) =>
        {
            eprintln!(
                "[ERROR] {}: {err}; running the built-in default",
                source.display()
            );
            return Ok(());
        }
        Err(err) => return Err(format!("{}: {err}", source.display())),
    };
    for warning in applied.warnings {
        eprintln!("[WARNING] {}: {}", warning.path, warning.message);
    }
    Ok(())
}

async fn serve(
    control: &Control,
    options: &Options,
    home: &Path,
    mut terminated: Pin<&mut impl Future<Output = ()>>,
    mut hangup: Hangup,
) {
    loop {
        tokio::select! {
            () = &mut terminated => return,
            () = hangup.recv() => {}
        }
        let reloaded = tokio::select! {
            () = &mut terminated => return,
            reloaded = load(control, options, home) => reloaded,
        };
        match reloaded {
            Ok(()) => eprintln!("[INFO] reloaded the config"),
            Err(message) => eprintln!("[ERROR] reload: {message}"),
        }
    }
}

/// Leaves the level to the log gate, which `config.apply` sets from the profile's `log-level`.
async fn watch_logs(control: &Control) -> Result<EventStream<LogEntry>, ApiError> {
    let subscription = control
        .log_watch(LogWatchParams {
            level: Some(LogLevel::Debug),
            ..Default::default()
        })
        .await?;
    Ok(subscription.events)
}

async fn print_logs(control: Arc<Control>, mut events: EventStream<LogEntry>) {
    while let Some(delivery) = events.next().await {
        match delivery {
            Delivery::Event { data, .. } => eprintln!("[{}] {}", label(data.level), data.text),
            Delivery::Resync => match watch_logs(&control).await {
                Ok(fresh) => events = fresh,
                Err(_) => return,
            },
        }
    }
}

fn label(level: LogLevel) -> &'static str {
    match level {
        LogLevel::Debug => "DEBUG",
        LogLevel::Info => "INFO",
        LogLevel::Warning => "WARNING",
        LogLevel::Error | LogLevel::Silent => "ERROR",
    }
}

#[cfg(unix)]
struct Hangup(Option<tokio::signal::unix::Signal>);

#[cfg(unix)]
impl Hangup {
    fn new() -> Self {
        use tokio::signal::unix::{SignalKind, signal};
        Hangup(signal(SignalKind::hangup()).ok())
    }

    async fn recv(&mut self) {
        if let Some(signal) = &mut self.0
            && signal.recv().await.is_some()
        {
            return;
        }
        std::future::pending().await
    }
}

#[cfg(windows)]
struct Hangup;

#[cfg(windows)]
impl Hangup {
    fn new() -> Self {
        Hangup
    }

    async fn recv(&mut self) {
        std::future::pending().await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse_args(args: &[&str]) -> Result<Command, String> {
        parse(args.iter().map(|arg| (*arg).to_owned()))
    }

    #[test]
    fn config_and_directory_are_read_in_either_spelling() {
        let expected = Command::Run(Options {
            config: Some(PathBuf::from("a.yaml")),
            compose: None,
            home: PathBuf::from("home"),
            memory_watchdog: None,
            memory_limit: None,
            memory_safety_margin: None,
            memory_report_only: None,
        });
        assert_eq!(parse_args(&["-c", "a.yaml", "-d", "home"]), Ok(expected));
        let expected = Command::Run(Options {
            config: Some(PathBuf::from("a.yaml")),
            compose: None,
            home: PathBuf::from("home"),
            memory_watchdog: Some(true),
            memory_limit: Some(104_857_600),
            memory_safety_margin: Some(5_242_880),
            memory_report_only: Some(true),
        });
        assert_eq!(
            parse_args(&[
                "--directory",
                "home",
                "--config",
                "a.yaml",
                "--memory-watchdog",
                "--memory-limit",
                "104857600",
                "--memory-safety-margin",
                "5242880",
                "--memory-report-only",
            ]),
            Ok(expected)
        );
        let Ok(Command::Run(options)) = parse_args(&["-d", "home", "-f", "a.yaml"]) else {
            panic!("-f is -c")
        };
        assert_eq!(options.config, Some(PathBuf::from("a.yaml")));
    }

    async fn standalone_control(home: &Path) -> Arc<Control> {
        let bus = concord_api::EventBus::new();
        let engine = concord_engine::Engine::new(concord_engine::EngineConfig {
            sink: bus.clone(),
            host: concord_engine::HostProfile::native(),
            platform: Arc::new(concord_platform::NativePlatform::new()),
        });
        let control = Control::new(
            engine,
            bus,
            concord_api::ControlOptions {
                privileged: false,
                capabilities: Vec::new(),
                build: "test".to_owned(),
                profile_controller: true,
            },
        );
        control
            .core_init(CoreInitParams {
                home: home.to_string_lossy().into_owned(),
                sdk_int: None,
            })
            .await
            .unwrap();
        control
    }

    #[tokio::test]
    async fn a_profile_refused_on_load_changes_neither_the_working_file_nor_the_runtime() {
        let dir = tempfile::tempdir().unwrap();
        let config = dir.path().join("profile.yaml");
        let working = dir.path().join(CONFIG_FILE);
        let good = "mixed-port: 0\nlog-level: warning\n";
        let bad = "mixed-port: 0\nlog-level: debug\nproxy-providers:\n  \
                   p: {type: file, path: p.yaml, payload: [{name: n, type: direct}]}\n\
                   proxy-groups:\n  - {name: p, type: select, proxies: [DIRECT]}\n";
        std::fs::write(&config, good).unwrap();
        let control = standalone_control(dir.path()).await;
        let options = Options {
            config: Some(config.clone()),
            compose: None,
            home: dir.path().to_path_buf(),
            memory_watchdog: None,
            memory_limit: None,
            memory_safety_margin: None,
            memory_report_only: None,
        };
        load(&control, &options, dir.path()).await.unwrap();
        let level = control
            .engine()
            .general()
            .await
            .map(|general| general.log_level);
        assert!(level.is_some());

        let put = control
            .reload_profile_as(
                concord_api::Origin::Controller,
                concord_api::Reload::Text(bad.into()),
            )
            .await
            .unwrap_err();
        assert!(put.message.contains("duplicate provider name"), "{put:?}");
        assert_eq!(std::fs::read_to_string(&working).unwrap(), good);
        assert_eq!(
            control
                .engine()
                .general()
                .await
                .map(|general| general.log_level),
            level
        );

        std::fs::write(&config, bad).unwrap();
        let sighup = load(&control, &options, dir.path()).await.unwrap_err();
        assert!(sighup.contains("duplicate provider name"), "{sighup}");
        assert_eq!(std::fs::read_to_string(&working).unwrap(), good);
        assert_eq!(
            control
                .engine()
                .general()
                .await
                .map(|general| general.log_level),
            level
        );

        control.shutdown().await;
    }

    async fn load(control: &Control, options: &Options, home: &Path) -> Result<(), String> {
        point(control, options).map_err(|err| err.to_string())?;
        super::load(control, options, home).await
    }

    fn run_options(home: &Path, config: Option<&str>, compose: Option<&str>) -> Options {
        Options {
            config: config.map(|name| home.join(name)),
            compose: compose.map(|name| home.join(name)),
            home: home.to_path_buf(),
            memory_watchdog: None,
            memory_limit: None,
            memory_safety_margin: None,
            memory_report_only: None,
        }
    }

    async fn general(control: &Control) -> concord_proto::types::GeneralState {
        control.config_general(Empty {}).await.unwrap()
    }

    const RECIPE: &str = "compose:\n  source: {path: source.yaml}\n  patch:\n    \
                          - {op: replace, path: /mode, value: global}\n";

    #[tokio::test]
    async fn a_recipe_file_runs_and_a_reload_that_makes_nothing_keeps_what_it_made() {
        use concord_proto::types::TunnelMode;
        let dir = tempfile::tempdir().unwrap();
        let source = dir.path().join("source.yaml");
        std::fs::write(&source, "mixed-port: 0\nmode: direct\n").unwrap();
        std::fs::write(dir.path().join("recipe.yaml"), RECIPE).unwrap();
        let control = standalone_control(dir.path()).await;
        let options = run_options(dir.path(), Some("recipe.yaml"), None);
        load(&control, &options, dir.path()).await.unwrap();
        assert_eq!(general(&control).await.mode, TunnelMode::Global);
        let working = std::fs::read_to_string(dir.path().join(CONFIG_FILE)).unwrap();
        assert!(working.contains(source.to_str().unwrap()), "{working}");

        std::fs::write(&source, "mixed-port: 0\nlog-level: error\n").unwrap();
        load(&control, &options, dir.path()).await.unwrap();
        assert_eq!(general(&control).await.log_level, LogLevel::Error);

        std::fs::write(&source, "mixed-port: 0\ndns: false\n").unwrap();
        let kept = load(&control, &options, dir.path()).await.unwrap_err();
        assert!(kept.contains("dns"), "{kept}");
        let general_now = general(&control).await;
        assert_eq!(
            (general_now.mode, general_now.log_level),
            (TunnelMode::Global, LogLevel::Error)
        );
        control.shutdown().await;

        std::fs::write(&source, "mixed-port: 0\nlog-level: info\n").unwrap();
        let control = standalone_control(dir.path()).await;
        load(&control, &run_options(dir.path(), None, None), dir.path())
            .await
            .unwrap();
        let general_now = general(&control).await;
        assert_eq!(
            (general_now.mode, general_now.log_level),
            (TunnelMode::Global, LogLevel::Info)
        );
        control.shutdown().await;
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_profile_fed_once_through_a_pipe_is_read_once() {
        use concord_proto::types::TunnelMode;
        let dir = tempfile::tempdir().unwrap();
        let feed = dir.path().join("feed.yaml");
        let made = std::process::Command::new("mkfifo").arg(&feed).status();
        assert!(made.unwrap().success());
        std::fs::write(
            dir.path().join("cli.yaml"),
            "compose:\n  patch:\n    - {op: replace, path: /mode, value: global}\n",
        )
        .unwrap();
        let writer = feed.clone();
        std::thread::spawn(move || std::fs::write(writer, "mixed-port: 0\nmode: direct\n"));
        let control = standalone_control(dir.path()).await;
        let options = run_options(dir.path(), Some("feed.yaml"), Some("cli.yaml"));
        let wait = std::time::Duration::from_secs(10);
        let Ok(loaded) = tokio::time::timeout(wait, load(&control, &options, dir.path())).await
        else {
            std::thread::spawn(move || std::fs::write(feed, ""));
            panic!("the pipe was opened a second time");
        };
        loaded.unwrap();
        assert_eq!(general(&control).await.mode, TunnelMode::Global);
        control.shutdown().await;
    }

    #[tokio::test]
    async fn a_first_start_on_a_recipe_that_makes_nothing_runs_the_default() {
        use concord_proto::types::TunnelMode;
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("recipe.yaml"), RECIPE).unwrap();
        let control = standalone_control(dir.path()).await;
        let options = run_options(dir.path(), Some("recipe.yaml"), None);
        load(&control, &options, dir.path()).await.unwrap();
        assert_eq!(general(&control).await.mode, TunnelMode::Rule);
        std::fs::write(dir.path().join("source.yaml"), "mixed-port: 0\n").unwrap();
        load(&control, &options, dir.path()).await.unwrap();
        assert_eq!(general(&control).await.mode, TunnelMode::Global);
        control.shutdown().await;
    }

    #[tokio::test]
    async fn a_runtime_recipe_outranks_the_command_line_which_outranks_the_file() {
        use concord_proto::types::{ApplySetup, ApplySource, ConfigApplyParams, TunnelMode};
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("source.yaml"),
            "mixed-port: 0\nmode: direct\n",
        )
        .unwrap();
        std::fs::write(
            dir.path().join("cli.yaml"),
            "compose:\n  patch:\n    - {op: replace, path: /mode, value: global}\n",
        )
        .unwrap();
        let control = standalone_control(dir.path()).await;
        let options = run_options(dir.path(), Some("source.yaml"), Some("cli.yaml"));
        load(&control, &options, dir.path()).await.unwrap();
        assert_eq!(general(&control).await.mode, TunnelMode::Global);

        let compose = serde_json::json!({
            "source": {"path": "source.yaml"},
            "patch": [{"op": "replace", "path": "/mode", "value": "rule"}],
        });
        let source = ApplySource::Compose {
            compose,
            setup: ApplySetup::default(),
        };
        control
            .config_apply(ConfigApplyParams { source })
            .await
            .unwrap();
        assert_eq!(general(&control).await.mode, TunnelMode::Rule);
        load(&control, &options, dir.path()).await.unwrap();
        assert_eq!(general(&control).await.mode, TunnelMode::Rule);
        control.shutdown().await;
    }

    #[tokio::test]
    async fn cli_watchdog_options_survive_sighup_and_controller_reload() {
        let dir = tempfile::tempdir().unwrap();
        let config = dir.path().join("profile.yaml");
        std::fs::write(&config, "mixed-port: 0\n").unwrap();
        let control = standalone_control(dir.path()).await;
        let options = Options {
            config: Some(config.clone()),
            compose: None,
            home: dir.path().to_path_buf(),
            memory_watchdog: Some(true),
            memory_limit: Some(256 << 20),
            memory_safety_margin: Some(16 << 20),
            memory_report_only: Some(true),
        };
        control.set_cli_watchdog_options(concord_proto::types::Options {
            memory_watchdog: options.memory_watchdog,
            memory_limit: options.memory_limit,
            memory_safety_margin: options.memory_safety_margin,
            memory_report_only: options.memory_report_only,
            ..Default::default()
        });
        load(&control, &options, dir.path()).await.unwrap();
        control.engine_start(Empty {}).await.unwrap();

        let cli_want = concord_engine::WatchdogConfig {
            enabled: true,
            memory_limit: 256 << 20,
            safety_margin: 16 << 20,
            report_only: true,
        };
        assert_eq!(control.engine().watchdog_config(), Some(cli_want));

        // Host patch overrides startup CLI (`host > CLI > YAML`).
        control
            .config_patch(concord_proto::types::ConfigPatchParams {
                options: Some(concord_proto::types::Options {
                    memory_limit: Some(128 << 20),
                    ..Default::default()
                }),
                ..Default::default()
            })
            .await
            .unwrap();
        let host_want = concord_engine::WatchdogConfig {
            memory_limit: 128 << 20,
            ..cli_want
        };
        assert_eq!(control.engine().watchdog_config(), Some(host_want));

        // Controller reload preserves both host patch and startup CLI.
        control
            .reload_profile_as(
                concord_api::Origin::Controller,
                concord_api::Reload::Text(
                    "mixed-port: 0\nlog-level: info\nmemory-limit: 536870912\n".into(),
                ),
            )
            .await
            .unwrap();
        assert_eq!(control.engine().watchdog_config(), Some(host_want));

        // SIGHUP reloads YAML while preserving both host patch and startup CLI.
        std::fs::write(
            &config,
            "mixed-port: 0\nlog-level: warning\nmemory-limit: 536870912\n",
        )
        .unwrap();
        load(&control, &options, dir.path()).await.unwrap();
        assert_eq!(control.engine().watchdog_config(), Some(host_want));

        // Host patch `0` clears the host override and falls back to startup CLI (not YAML).
        control
            .config_patch(concord_proto::types::ConfigPatchParams {
                options: Some(concord_proto::types::Options {
                    memory_limit: Some(0),
                    ..Default::default()
                }),
                ..Default::default()
            })
            .await
            .unwrap();
        assert_eq!(control.engine().watchdog_config(), Some(cli_want));

        control.shutdown().await;
    }

    #[test]
    fn help_wins_and_unknown_or_dangling_arguments_are_refused() {
        assert_eq!(parse_args(&["-c", "a.yaml", "-h"]), Ok(Command::Help));
        assert!(parse_args(&["-x"]).is_err());
        assert!(parse_args(&["-d", "home", "-c"]).is_err());
    }
}
