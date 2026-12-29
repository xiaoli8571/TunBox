use std::io;
use std::process::ExitStatus;

const SYSTEM_PATH: &str = "/usr/sbin:/usr/bin:/sbin:/bin";

/// Runs `program`, an absolute path, to completion with no environment but a system `PATH` and
/// every standard stream on `/dev/null`: the one way Concord's own code starts a child process.
///
/// On macOS no other descriptor reaches the child. There a socket or an accepted connection gets
/// `FD_CLOEXEC` in a second call after the one that made it, and a child started between the two
/// would hold it until it exits, keeping a listener connectable after its owner closed it.
pub async fn run_quiet(program: &str, args: &[&str]) -> io::Result<ExitStatus> {
    #[cfg(target_os = "macos")]
    {
        use std::ffi::CString;

        let argv = std::iter::once(program)
            .chain(args.iter().copied())
            .map(CString::new)
            .collect::<Result<Vec<_>, _>>()?;
        let env = CString::new(format!("PATH={SYSTEM_PATH}"))?;
        tokio::task::spawn_blocking(move || spawn::run(&argv, &env))
            .await
            .map_err(io::Error::other)?
    }
    #[cfg(not(target_os = "macos"))]
    {
        use std::process::Stdio;

        tokio::process::Command::new(program)
            .env_clear()
            .env("PATH", SYSTEM_PATH)
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .await
    }
}

#[cfg(linux_host)]
pub fn runs_as_root() -> bool {
    // SAFETY: geteuid takes no arguments and cannot fail.
    unsafe { libc::geteuid() == 0 }
}

#[cfg(linux_host)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FirewallTable {
    Nat,
    Filter,
}

/// The host firewall operations Concord runs a program for. They are all that a setuid root
/// process runs as root, so no caller chooses the program or its arguments.
#[cfg(linux_host)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Firewall<'a> {
    /// `iptables -S` of one table.
    List { ipv6: bool, table: FirewallTable },
    /// `iptables-restore --noflush`, which reads `input`.
    Restore { ipv6: bool, input: &'a str },
    /// `fw4 reload`.
    ReloadFw4,
}

#[cfg(linux_host)]
impl Firewall<'_> {
    fn invocation(&self) -> (&'static str, &'static [&'static str], &[u8]) {
        match *self {
            Firewall::List { ipv6, table } => (
                if ipv6 { "ip6tables" } else { "iptables" },
                match table {
                    FirewallTable::Nat => &["-w", "-t", "nat", "-S"],
                    FirewallTable::Filter => &["-w", "-t", "filter", "-S"],
                },
                &[],
            ),
            Firewall::Restore { ipv6, input } => (
                if ipv6 {
                    "ip6tables-restore"
                } else {
                    "iptables-restore"
                },
                &["-w", "--noflush"],
                input.as_bytes(),
            ),
            Firewall::ReloadFw4 => ("fw4", &["reload"], &[]),
        }
    }

    /// Whether the host has the program this runs.
    pub fn installed(&self) -> bool {
        system_program(self.invocation().0).is_some()
    }

    /// Runs the program from a system directory and returns what it wrote to standard output.
    pub async fn run(&self) -> io::Result<String> {
        let (name, args, input) = self.invocation();
        let program = system_program(name).ok_or_else(|| {
            io::Error::new(io::ErrorKind::NotFound, format!("{name} was not found"))
        })?;
        let output = run_piped(&program, args, input).await?;
        if output.status.success() {
            return Ok(String::from_utf8_lossy(&output.stdout).into_owned());
        }
        let said = String::from_utf8_lossy(&output.stderr);
        Err(io::Error::other(format!(
            "{}: {}: {}",
            program.display(),
            output.status,
            said.trim()
        )))
    }
}

#[cfg(linux_host)]
fn system_program(name: &str) -> Option<std::path::PathBuf> {
    std::env::split_paths(SYSTEM_PATH)
        .map(|dir| dir.join(name))
        .find(|path| path.is_file())
}

#[cfg(linux_host)]
async fn run_piped(
    program: &std::path::Path,
    args: &[&str],
    input: &[u8],
) -> io::Result<std::process::Output> {
    use std::process::Stdio;
    use tokio::io::AsyncWriteExt as _;

    let mut command = tokio::process::Command::new(program);
    command
        .env_clear()
        .env("PATH", SYSTEM_PATH)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    // iptables refuses to run while its real and effective uid differ.
    if crate::is_setuid_elevated() {
        command.uid(0);
    }
    let mut child = command.spawn()?;
    let stdin = child.stdin.take();
    let feed = async move {
        if let Some(mut stdin) = stdin {
            // A child that exits without reading closes the pipe, and its status says why.
            let _ = stdin.write_all(input).await;
        }
    };
    let ((), output) = tokio::join!(feed, child.wait_with_output());
    output
}

#[cfg(target_os = "macos")]
mod spawn {
    use std::ffi::{CStr, CString};
    use std::io;
    use std::mem::MaybeUninit;
    use std::os::unix::process::ExitStatusExt;
    use std::process::ExitStatus;
    use std::ptr;

    struct Attr(libc::posix_spawnattr_t);

    impl Drop for Attr {
        fn drop(&mut self) {
            // SAFETY: `Attr` is only built from an initialised attribute object.
            unsafe { libc::posix_spawnattr_destroy(&mut self.0) };
        }
    }

    struct Actions(libc::posix_spawn_file_actions_t);

    impl Drop for Actions {
        fn drop(&mut self) {
            // SAFETY: `Actions` is only built from an initialised file-actions object.
            unsafe { libc::posix_spawn_file_actions_destroy(&mut self.0) };
        }
    }

    fn check(code: libc::c_int) -> io::Result<()> {
        match code {
            0 => Ok(()),
            code => Err(io::Error::from_raw_os_error(code)),
        }
    }

    /// Like std's own `posix_spawn` path: the signal mask is inherited and SIGPIPE, which a Rust
    /// process ignores, goes back to its default.
    fn attr() -> io::Result<Attr> {
        let mut raw = MaybeUninit::uninit();
        // SAFETY: init writes the object through a valid pointer; it is read only after success.
        check(unsafe { libc::posix_spawnattr_init(raw.as_mut_ptr()) })?;
        // SAFETY: init returned 0, so `raw` holds an initialised attribute object.
        let mut attr = Attr(unsafe { raw.assume_init() });
        let flags = libc::POSIX_SPAWN_CLOEXEC_DEFAULT | libc::POSIX_SPAWN_SETSIGDEF;
        let mut pipe: libc::sigset_t = 0;
        // SAFETY: every pointer is to a live local or to the attribute object `attr` owns.
        unsafe {
            libc::sigemptyset(&mut pipe);
            libc::sigaddset(&mut pipe, libc::SIGPIPE);
            check(libc::posix_spawnattr_setsigdefault(&mut attr.0, &pipe))?;
            check(libc::posix_spawnattr_setflags(
                &mut attr.0,
                flags as libc::c_short,
            ))?;
        }
        Ok(attr)
    }

    fn null_stdio() -> io::Result<Actions> {
        let mut raw = MaybeUninit::uninit();
        // SAFETY: init writes the object through a valid pointer; it is read only after success.
        check(unsafe { libc::posix_spawn_file_actions_init(raw.as_mut_ptr()) })?;
        // SAFETY: init returned 0, so `raw` holds an initialised file-actions object.
        let mut actions = Actions(unsafe { raw.assume_init() });
        for (fd, flags) in [
            (0, libc::O_RDONLY),
            (1, libc::O_WRONLY),
            (2, libc::O_WRONLY),
        ] {
            // SAFETY: the object is initialised and the path is a NUL-terminated literal.
            check(unsafe {
                libc::posix_spawn_file_actions_addopen(
                    &mut actions.0,
                    fd,
                    c"/dev/null".as_ptr(),
                    flags,
                    0,
                )
            })?;
        }
        Ok(actions)
    }

    pub(super) fn run(argv: &[CString], env: &CStr) -> io::Result<ExitStatus> {
        let attr = attr()?;
        let actions = null_stdio()?;
        let args: Vec<*mut libc::c_char> = argv
            .iter()
            .map(|arg| arg.as_ptr().cast_mut())
            .chain(std::iter::once(ptr::null_mut()))
            .collect();
        let envp = [env.as_ptr().cast_mut(), ptr::null_mut()];
        let mut pid = 0;
        // SAFETY: `args` and `envp` are null-terminated arrays of NUL-terminated strings that outlive
        // the call, which does not write through them; `attr` and `actions` are initialised.
        check(unsafe {
            libc::posix_spawn(
                &mut pid,
                args[0],
                &actions.0,
                &attr.0,
                args.as_ptr(),
                envp.as_ptr(),
            )
        })?;
        wait(pid)
    }

    fn wait(pid: libc::pid_t) -> io::Result<ExitStatus> {
        let mut status = 0;
        loop {
            // SAFETY: `pid` is a child this call started and nothing else reaps; `status` is a live local.
            if unsafe { libc::waitpid(pid, &mut status, 0) } == pid {
                return Ok(ExitStatus::from_raw(status));
            }
            let err = io::Error::last_os_error();
            if err.kind() != io::ErrorKind::Interrupted {
                return Err(err);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn block_on<F: std::future::Future>(future: F) -> F::Output {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(future)
    }

    #[test]
    fn the_exit_status_comes_back() {
        let status = block_on(run_quiet("/bin/sh", &["-c", "exit 3"])).unwrap();
        assert_eq!(status.code(), Some(3));
        assert!(
            block_on(run_quiet("/bin/sh", &["-c", "exit 0"]))
                .unwrap()
                .success()
        );
    }

    #[test]
    fn the_child_gets_only_the_system_path() {
        assert!(
            std::env::var_os("CARGO_MANIFEST_DIR").is_some(),
            "cargo gives the test process a variable the child must not see"
        );
        let script =
            format!(r#"test "$PATH" = {SYSTEM_PATH} && test -z "${{CARGO_MANIFEST_DIR+set}}""#);
        assert!(
            block_on(run_quiet("/bin/sh", &["-c", &script]))
                .unwrap()
                .success()
        );
    }

    #[test]
    fn the_child_starts_with_sigpipe_at_its_default() {
        use std::os::unix::process::ExitStatusExt;

        let status = block_on(run_quiet("/bin/sh", &["-c", "kill -PIPE $$"])).unwrap();
        assert_eq!(status.signal(), Some(libc::SIGPIPE));
    }

    #[test]
    fn the_standard_streams_are_character_devices() {
        let script = "test -c /dev/fd/0 && test -c /dev/fd/1 && test -c /dev/fd/2";
        let status = block_on(run_quiet("/bin/sh", &["-c", script])).unwrap();
        assert!(status.success());
    }

    #[test]
    fn a_missing_program_is_not_found() {
        let err = block_on(run_quiet("/nonexistent/program", &[])).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::NotFound);
    }

    #[cfg(linux_host)]
    use std::path::Path;

    #[cfg(linux_host)]
    #[test]
    fn only_the_firewall_programs_are_run_and_with_fixed_arguments() {
        let input = "*nat\nCOMMIT\n";
        let ran = |operation: Firewall<'_>| {
            let (name, args, _) = operation.invocation();
            format!("{name} {}", args.join(" "))
        };
        let list = |ipv6, table| Firewall::List { ipv6, table };
        assert_eq!(
            ran(list(false, FirewallTable::Nat)),
            "iptables -w -t nat -S"
        );
        assert_eq!(
            ran(list(true, FirewallTable::Filter)),
            "ip6tables -w -t filter -S"
        );
        assert_eq!(
            ran(Firewall::Restore { ipv6: false, input }),
            "iptables-restore -w --noflush"
        );
        assert_eq!(
            ran(Firewall::Restore { ipv6: true, input }),
            "ip6tables-restore -w --noflush"
        );
        assert_eq!(ran(Firewall::ReloadFw4), "fw4 reload");
    }

    #[cfg(linux_host)]
    #[test]
    fn a_piped_child_reads_the_input_and_its_output_comes_back() {
        let script = "cat; echo refused >&2; exit 4";
        let output =
            block_on(run_piped(Path::new("/bin/sh"), &["-c", script], b"rules\n")).unwrap();
        assert_eq!(output.status.code(), Some(4));
        assert_eq!(output.stdout, b"rules\n");
        assert_eq!(output.stderr, b"refused\n");
    }

    #[cfg(linux_host)]
    #[test]
    fn a_piped_child_that_reads_nothing_still_reports_its_status() {
        let input = vec![b'x'; 1 << 20];
        let output = block_on(run_piped(Path::new("/bin/sh"), &["-c", "exit 5"], &input)).unwrap();
        assert_eq!(output.status.code(), Some(5));
    }

    #[cfg(linux_host)]
    #[test]
    #[ignore = "needs root, and changes the uid of its whole process"]
    fn a_piped_child_of_a_setuid_root_process_is_wholly_root() {
        // SAFETY: setresuid takes no pointers.
        assert_eq!(unsafe { libc::setresuid(65534, 0, 0) }, 0);
        let output = block_on(run_piped(Path::new("/usr/bin/id"), &["-ru"], &[])).unwrap();
        assert_eq!(output.stdout, b"0\n");
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn a_descriptor_without_cloexec_stays_out_of_the_child() {
        use std::os::fd::AsRawFd;
        use std::process::{Command, Stdio};

        let _spawn = concord_common::sync::lock(&crate::SPAWN_GUARD);
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        // SAFETY: the descriptor stays open, owned by `listener`, for the whole test.
        let cleared = unsafe { libc::fcntl(listener.as_raw_fd(), libc::F_SETFD, 0) };
        assert_eq!(cleared, 0);
        let probe = format!("/dev/fd/{}", listener.as_raw_fd());

        let through_std = Command::new("/bin/test")
            .args(["-e", &probe])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .unwrap();
        assert!(
            through_std.success(),
            "the probe sees a descriptor the child inherited"
        );

        let status = block_on(run_quiet("/bin/test", &["-e", &probe])).unwrap();
        assert_eq!(status.code(), Some(1));
    }
}
