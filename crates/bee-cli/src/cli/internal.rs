use super::result;
use bee_core::Error;
use bee_node::service::runtime;
use std::{path::Path, process::ExitCode};

fn guard_supervisor(parent: &str) -> bee_core::Result<()> {
    let parent = parent
        .parse::<libc::pid_t>()
        .ok()
        .filter(|pid| *pid > 0)
        .ok_or(Error::Invalid("SUPERVISE_PARENT_INVALID"))?;
    // Executing a set-id or file-capability binary clears PDEATHSIG; re-arm it after exec and
    // check for a supervisor that died before this process reached its entry point.
    // SAFETY: prctl and getppid take no pointers and change only this process's death signal.
    unsafe {
        if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL) != 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        if libc::getppid() != parent {
            return Err(Error::Invalid("SUPERVISE_PARENT_EXITED"));
        }
    }
    Ok(())
}

pub(super) fn dispatch(args: &[String]) -> Option<ExitCode> {
    let entry = args.first()?.as_str();
    if let ("__namespace-keeper", [parent]) = (entry, &args[1..]) {
        if let Err(error) = guard_supervisor(parent) {
            return Some(result("MEMBER_KEEPER_FAILED", Err(error)));
        }
        loop {
            // SAFETY: pause has no arguments and returns only after a signal.
            unsafe { libc::pause() };
        }
    }
    let outcome = match (entry, &args[1..]) {
        ("__namespace-daemon", [parent, pid, inode, config, rest @ ..]) if rest.len() <= 1 => {
            guard_supervisor(parent).and_then(|()| {
                match (pid.parse::<u32>(), inode.parse::<u64>()) {
                    (Ok(pid), Ok(inode)) if pid != 0 && inode != 0 => {
                        runtime::run_supervised_daemon(
                            Path::new(config),
                            rest.first().map(Path::new),
                            pid,
                            inode,
                        )
                    }
                    _ => Err(Error::Invalid("SUPERVISE_BUSINESS_FACTS_INVALID")),
                }
            })
        }
        ("__host-service", [config, socket]) => {
            runtime::run_host_service(Path::new(config), Path::new(socket))
        }
        ("__host-helper", [config, socket]) => {
            // SAFETY: this fresh process transfers its sole systemd activation descriptor.
            unsafe { runtime::run_host_activated(Path::new(config), Path::new(socket)) }
        }
        ("__host-child", [fd, config, rest @ ..]) if rest.len() <= 1 => match fd.parse::<i32>() {
            Ok(fd) if fd >= 3 => {
                // SAFETY: this fresh process transfers the inherited CLI descriptor;
                // the child entry validates its private root-parent socket before use.
                unsafe {
                    runtime::run_host_internal(fd, Path::new(config), rest.first().map(Path::new))
                }
            }
            _ => Err(Error::Invalid("HOST_BAD_ARGUMENTS")),
        },
        ("__host-service" | "__host-helper" | "__host-child", _) => {
            Err(Error::Invalid("HOST_BAD_ARGUMENTS"))
        }
        ("__namespace-keeper", _) => Err(Error::Invalid("SUPERVISE_PARENT_INVALID")),
        ("__namespace-daemon", _) => Err(Error::Invalid("SUPERVISE_BUSINESS_FACTS_INVALID")),
        _ => return None,
    };
    let prefix = if entry == "__namespace-daemon" {
        "MEMBER_DAEMON_FAILED"
    } else {
        "MEMBER_HOST_FAILED"
    };
    Some(result(prefix, outcome))
}
