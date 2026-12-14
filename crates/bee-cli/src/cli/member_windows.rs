use std::{io::Write, path::Path, process::ExitCode};

use bee_core::{Error, Result};
use serde_json::{Value, json};

pub(super) fn dispatch(command: &str, args: &[String]) -> ExitCode {
    match execute(command, args) {
        Ok(()) => ExitCode::SUCCESS,
        Err((message, code)) => {
            eprintln!("{message}");
            ExitCode::from(code)
        }
    }
}

fn execute(command: &str, mut args: &[String]) -> std::result::Result<(), (String, u8)> {
    let mut socket = None;
    let mut admin = None;
    let mut json_output = false;
    while !args.is_empty() {
        match args {
            [flag, value, rest @ ..]
                if flag == "--socket" && socket.is_none() && !value.starts_with("--") =>
            {
                socket = Some(Path::new(value));
                args = rest;
            }
            [flag, value, rest @ ..]
                if command == "status"
                    && flag == "--admin-key"
                    && admin.is_none()
                    && !value.starts_with("--") =>
            {
                admin = Some(Path::new(value));
                args = rest;
            }
            [flag, rest @ ..] if command == "status" && flag == "--json" && !json_output => {
                json_output = true;
                args = rest;
            }
            _ => return Err(("MEMBER_BAD_ARGUMENTS".into(), 2)),
        }
    }
    let socket = socket.ok_or_else(|| ("MEMBER_SOCKET_REQUIRED".into(), 2))?;
    let identity = admin
        .map(bee_node::identity::load)
        .transpose()
        .map_err(|e| (e.to_string(), 1))?;
    let request = if command == "status" {
        json!({"v":1,"id":"bee-cli","method":"node.status","params":{}}).to_string()
    } else {
        r#"{"op":"stop"}"#.to_owned()
    };
    let response = control(socket, &request, identity.as_ref()).map_err(|error| {
        let code = if matches!(error, Error::Invalid("CONTROL_RESULT_UNKNOWN")) {
            4
        } else {
            1
        };
        (format!("CONTROL_FAILED: {error}"), code)
    })?;
    if command == "stop" {
        let rejected = response["event"] == "command_error";
        writeln!(std::io::stdout().lock(), "{response}")
            .map_err(|error| (format!("CONTROL_RESULT_UNDELIVERED: {error}"), 4))?;
        return if rejected {
            Err(("CONTROL_REJECTED".into(), 3))
        } else {
            Ok(())
        };
    }
    if response["v"] == 1
        && response.get("id") == Some(&Value::Null)
        && response.get("result").is_none()
        && response["error"]["code"] == "UNAUTHENTICATED"
    {
        let message = response["error"]["message"].as_str().unwrap_or("");
        return Err((format!("MANAGEMENT_REJECTED: UNAUTHENTICATED {message}"), 3));
    }
    if response["v"] != 1 || response["id"] != "bee-cli" {
        return Err(("MANAGEMENT_BAD_RESPONSE".into(), 1));
    }
    match (response.get("result"), response.get("error")) {
        (Some(value @ Value::Object(_)), None) => {
            let output = if json_output {
                serde_json::to_string(value)
            } else {
                serde_json::to_string_pretty(value)
            }
            .map_err(|_| ("MANAGEMENT_BAD_RESPONSE".into(), 1))?;
            writeln!(std::io::stdout().lock(), "{output}")
                .map_err(|error| (error.to_string(), 1))?;
            Ok(())
        }
        (None, Some(error)) => {
            let code = error["code"]
                .as_str()
                .ok_or_else(|| ("MANAGEMENT_BAD_RESPONSE".into(), 1))?;
            let message = error["message"].as_str().unwrap_or("");
            Err((
                format!("MANAGEMENT_REJECTED: {code} {message}"),
                if code == "RESULT_UNKNOWN" { 4 } else { 3 },
            ))
        }
        _ => Err(("MANAGEMENT_BAD_RESPONSE".into(), 1)),
    }
}

fn control(
    path: &Path,
    request: &str,
    identity: Option<&bee_core::identity::Identity>,
) -> Result<Value> {
    match identity {
        Some(identity) => bee_node::local_control::control_admin(path, request, identity),
        None => bee_node::local_control::control(path, request),
    }
}
