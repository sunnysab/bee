use super::result;
use bee_core::Error;
use bee_node::service::runtime;
use std::{path::Path, process::ExitCode};

pub(super) fn dispatch(args: &[String]) -> Option<ExitCode> {
    let entry = args.first()?.as_str();
    let outcome = match (entry, &args[1..]) {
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
        _ => return None,
    };
    Some(result("MEMBER_HOST_FAILED", outcome))
}
