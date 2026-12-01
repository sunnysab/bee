use super::{bad_arguments, json_result};
use crate::provision;
use std::{path::Path, process::ExitCode};

pub(super) fn dispatch(command: &str, args: &[String]) -> ExitCode {
    let result = match (command, args) {
        ("create" | "show" | "issue", [path]) => provision::run(command, Path::new(path)),
        ("issue" | "profile", _) => provision::arguments(command, args),
        _ => return bad_arguments(),
    };
    json_result("PROVISION_FAILED", result)
}
