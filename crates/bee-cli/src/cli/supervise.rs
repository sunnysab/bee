use std::{
    fs, io,
    os::unix::{fs::MetadataExt, process::CommandExt},
    path::Path,
    process::{Child, Command, ExitCode, Stdio},
    sync::atomic::{AtomicI32, Ordering},
    thread,
    time::Duration,
};

static STOP: AtomicI32 = AtomicI32::new(0);

extern "C" fn request_stop(signal: libc::c_int) {
    STOP.store(signal, Ordering::Relaxed);
}

struct Signals {
    interrupt: libc::sigaction,
    terminate: libc::sigaction,
}

impl Signals {
    fn install() -> io::Result<Self> {
        STOP.store(0, Ordering::Relaxed);
        // SAFETY: zeroed sigaction is initialized below before either syscall reads it.
        let mut action: libc::sigaction = unsafe { std::mem::zeroed() };
        action.sa_sigaction = request_stop as *const () as usize;
        // SAFETY: all pointers refer to initialized, writable sigaction objects.
        unsafe {
            libc::sigemptyset(&mut action.sa_mask);
            let mut interrupt = std::mem::zeroed();
            let mut terminate = std::mem::zeroed();
            if libc::sigaction(libc::SIGINT, &action, &mut interrupt) != 0 {
                return Err(io::Error::last_os_error());
            }
            if libc::sigaction(libc::SIGTERM, &action, &mut terminate) != 0 {
                let error = io::Error::last_os_error();
                libc::sigaction(libc::SIGINT, &interrupt, std::ptr::null_mut());
                return Err(error);
            }
            Ok(Self {
                interrupt,
                terminate,
            })
        }
    }
}

impl Drop for Signals {
    fn drop(&mut self) {
        // SAFETY: these are the original handlers returned by sigaction.
        unsafe {
            libc::sigaction(libc::SIGINT, &self.interrupt, std::ptr::null_mut());
            libc::sigaction(libc::SIGTERM, &self.terminate, std::ptr::null_mut());
        }
    }
}

struct ManagedChild {
    child: Child,
    reaped: bool,
}

impl Drop for ManagedChild {
    fn drop(&mut self) {
        if !self.reaped {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
}

fn configure_child(command: &mut Command, new_netns: bool) {
    // Capture the creating thread's process id before fork; checking it after prctl closes the
    // race in which the parent exits before the kernel installs the parent-death signal.
    let parent = std::process::id() as libc::pid_t;
    // SAFETY: the closure calls only async-signal-safe syscalls between fork and exec.
    unsafe {
        command.pre_exec(move || {
            if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL) != 0 {
                return Err(io::Error::last_os_error());
            }
            if libc::getppid() != parent {
                return Err(io::Error::from_raw_os_error(libc::ESRCH));
            }
            if new_netns {
                if libc::signal(libc::SIGINT, libc::SIG_IGN) == libc::SIG_ERR
                    || libc::signal(libc::SIGTERM, libc::SIG_IGN) == libc::SIG_ERR
                {
                    return Err(io::Error::last_os_error());
                }
                if libc::unshare(libc::CLONE_NEWNET) != 0 {
                    return Err(io::Error::last_os_error());
                }
            }
            Ok(())
        });
    }
}

fn execute(config: &Path, policy: Option<&Path>) -> io::Result<ExitCode> {
    let _signals = Signals::install()?;
    let executable = std::env::current_exe()?;
    let mut keeper = Command::new(&executable);
    keeper
        .arg("__namespace-keeper")
        .arg(std::process::id().to_string())
        .stdin(Stdio::null());
    configure_child(&mut keeper, true);
    let keeper = ManagedChild {
        child: keeper.spawn().map_err(|error| {
            io::Error::new(
                error.kind(),
                format!("creating network namespace keeper: {error}"),
            )
        })?,
        reaped: false,
    };
    let pid = keeper.child.id();
    let inode = fs::metadata(format!("/proc/{pid}/ns/net"))?.ino();

    let mut daemon = Command::new(&executable);
    daemon
        .arg("__namespace-daemon")
        .arg(std::process::id().to_string())
        .arg(pid.to_string())
        .arg(inode.to_string())
        .arg(config);
    if let Some(policy) = policy {
        daemon.arg(policy);
    }
    configure_child(&mut daemon, false);
    let daemon = ManagedChild {
        child: daemon.spawn().map_err(|error| {
            io::Error::new(error.kind(), format!("starting member daemon: {error}"))
        })?,
        reaped: false,
    };
    supervise_children(keeper, daemon)
}

fn supervise_children(mut keeper: ManagedChild, mut daemon: ManagedChild) -> io::Result<ExitCode> {
    loop {
        if let Some(status) = daemon.child.try_wait()? {
            daemon.reaped = true;
            use std::os::unix::process::ExitStatusExt;
            let code = status
                .code()
                .unwrap_or_else(|| 128 + status.signal().unwrap_or(1));
            return Ok(ExitCode::from(u8::try_from(code).unwrap_or(1)));
        }
        if let Some(status) = keeper.child.try_wait()? {
            keeper.reaped = true;
            return Err(io::Error::other(format!(
                "network namespace keeper exited: {status}"
            )));
        }
        let signal = STOP.swap(0, Ordering::Relaxed);
        if signal != 0 {
            // SAFETY: the child has not been reaped, so its PID cannot have been recycled.
            unsafe { libc::kill(daemon.child.id() as libc::pid_t, signal) };
        }
        thread::sleep(Duration::from_millis(20));
    }
}

pub(super) fn run(args: &[String]) -> ExitCode {
    let (policy, config) = match args {
        [config] if !config.starts_with('-') => (None, Path::new(config)),
        [flag, policy, config]
            if flag == "--policy" && !policy.starts_with('-') && !config.starts_with('-') =>
        {
            (Some(Path::new(policy)), Path::new(config))
        }
        _ => {
            eprintln!("MEMBER_SUPERVISE_BAD_ARGUMENTS: expected [--policy FILE] <config>");
            return ExitCode::from(2);
        }
    };
    match execute(config, policy) {
        Ok(status) => status,
        Err(error) => {
            eprintln!("MEMBER_SUPERVISE_FAILED: {error}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn child(program: &str, args: &[&str], new_netns: bool) -> ManagedChild {
        let mut command = Command::new(program);
        command.args(args);
        configure_child(&mut command, new_netns);
        ManagedChild {
            child: command.spawn().unwrap(),
            reaped: false,
        }
    }

    #[test]
    fn daemon_exit_reaps_keeper() {
        let keeper = child("/bin/sleep", &["60"], false);
        let pid = keeper.child.id();
        let daemon = child("/bin/true", &[], false);
        assert_eq!(
            supervise_children(keeper, daemon).unwrap(),
            ExitCode::SUCCESS
        );
        assert!(!Path::new(&format!("/proc/{pid}")).exists());
    }

    #[test]
    fn keeper_exit_stops_daemon() {
        let keeper = child("/bin/true", &[], false);
        let daemon = child("/bin/sleep", &["60"], false);
        let pid = daemon.child.id();
        assert!(
            supervise_children(keeper, daemon)
                .unwrap_err()
                .to_string()
                .contains("keeper exited")
        );
        assert!(!Path::new(&format!("/proc/{pid}")).exists());
    }

    #[test]
    #[ignore = "requires a noninitial user namespace with CAP_NET_ADMIN"]
    fn keeper_inode_is_ready_and_distinct() {
        let keeper = child("/bin/sleep", &["60"], true);
        let pid = keeper.child.id();
        let inode = fs::metadata(format!("/proc/{pid}/ns/net")).unwrap().ino();
        assert_ne!(inode, fs::metadata("/proc/self/ns/net").unwrap().ino());
        drop(keeper);
        assert!(!Path::new(&format!("/proc/{pid}")).exists());
    }

    #[test]
    #[ignore = "requires a noninitial user namespace with CAP_NET_ADMIN"]
    fn mismatched_inode_is_rejected() {
        if let Ok(pid) = std::env::var("BEE_MISMATCH_KEEPER") {
            let pid = pid.parse().unwrap();
            let inode = fs::metadata(format!("/proc/{pid}/ns/net")).unwrap().ino();
            let error = bee_node::tun::in_owned_namespace(pid, inode + 1, || Ok(())).unwrap_err();
            assert_eq!(error.to_string(), "TUN_NAMESPACE_INODE_MISMATCH");
            return;
        }
        let keeper = child("/bin/sleep", &["60"], true);
        let status = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "cli::supervise::tests::mismatched_inode_is_rejected",
                "--ignored",
            ])
            .env("BEE_MISMATCH_KEEPER", keeper.child.id().to_string())
            .status()
            .unwrap();
        assert!(status.success());
    }
}
