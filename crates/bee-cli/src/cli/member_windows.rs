use std::{io::Write, path::Path, process::ExitCode};

use bee_core::{Error, Result};
use serde_json::{Value, json};

pub(super) fn request(socket: &Path, stop: bool, admin: Option<&Path>, json: bool) -> ExitCode {
    match execute(socket, stop, admin, json) {
        Ok(()) => ExitCode::SUCCESS,
        Err((message, code)) => {
            eprintln!("{message}");
            ExitCode::from(code)
        }
    }
}

pub(super) fn identity(command: &str, args: &[String]) -> ExitCode {
    let [path] = args else {
        return super::bad_arguments();
    };
    let path = Path::new(path);
    if !path.is_absolute() {
        return super::bad_arguments();
    }
    super::json_result(
        "IDENTITY_FAILED",
        (|| {
            let (identity, event) = match command {
                "create" => {
                    let parent = path
                        .parent()
                        .ok_or(Error::Invalid("UNSAFE_IDENTITY_FILE"))?;
                    let _directory = match bee_local_config::ProtectedDir::open(parent) {
                        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                            bee_local_config::ProtectedDir::create(parent)?
                        }
                        result => result?,
                    };
                    (bee_node::identity::create(path)?, "identity_created")
                }
                "show" => (bee_node::identity::load(path)?, "identity_info"),
                _ => return Err(Error::Invalid("BAD_IDENTITY_COMMAND")),
            };
            let hex = bee_node::management_rpc::hex;
            Ok(
                json!({"event":event,"public":hex(&identity.public()),"node":hex(&identity.id()),
            "network":hex(&bee_core::identity::network_id(&identity.public()))}),
            )
        })(),
    )
}

fn execute(
    socket: &Path,
    stop: bool,
    admin: Option<&Path>,
    json_output: bool,
) -> std::result::Result<(), (String, u8)> {
    let identity = admin
        .map(bee_node::identity::load)
        .transpose()
        .map_err(|e| (e.to_string(), 1))?;
    let request = if !stop {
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
    if stop {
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
