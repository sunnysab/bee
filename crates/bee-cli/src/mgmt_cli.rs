//! Read-only typed management commands. Other commands remain unavailable until their
//! corresponding server-side operations and safety guarantees are implemented.
use serde_json::{Value, json};
use std::{io::Write, path::PathBuf, process::ExitCode};

struct Command {
    socket: PathBuf,
    json: bool,
    method: &'static str,
    params: Value,
}

/// Recognize only these command families, without claiming the existing `member` entry.
pub fn requested(args: &[String]) -> bool {
    let mut index = 0;
    while let Some(arg) = args.get(index) {
        match arg.as_str() {
            "--json" => index += 1,
            "--socket" => index += 2,
            "node" | "mgmt" | "network" | "acl" => return true,
            _ => return false,
        }
    }
    false
}

fn is_hex(value: &str, bytes: usize) -> bool {
    value.len() == bytes * 2
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn parse(args: &[String]) -> Option<Command> {
    let mut socket = None;
    let mut json_output = false;
    let mut words = Vec::new();
    let mut index = 0;
    while let Some(arg) = args.get(index) {
        match arg.as_str() {
            "--socket" if socket.is_none() => {
                index += 1;
                let path = args.get(index)?;
                if path.is_empty() || path.starts_with('-') {
                    return None;
                }
                socket = Some(PathBuf::from(path));
            }
            "--json" if !json_output => json_output = true,
            value if !value.starts_with('-') => words.push(value),
            _ => return None,
        }
        index += 1;
    }
    let (method, params) = match words.as_slice() {
        ["node", "status"] | ["network", "status"] => ("node.status", json!({})),
        ["mgmt", "head"] => ("management.head", json!({})),
        ["mgmt", "op-status", id]
            if id.len() == 64
                && id
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) =>
        {
            ("management.op_status", json!({"op_id": id}))
        }
        ["acl", "evaluate", subject, resource] if is_hex(subject, 32) && is_hex(resource, 16) => (
            "acl.evaluate",
            json!({"subject": subject, "resource": resource}),
        ),
        _ => return None,
    };
    let socket = socket.unwrap_or_else(|| {
        let admin = PathBuf::from("/run/bee/admin.sock");
        if admin.exists() {
            admin
        } else {
            PathBuf::from("/run/bee/member.sock")
        }
    });
    Some(Command {
        socket,
        json: json_output,
        method,
        params,
    })
}

pub fn run(args: &[String]) -> ExitCode {
    let Some(command) = parse(args) else {
        eprintln!("MANAGEMENT_BAD_ARGUMENTS");
        return ExitCode::from(2);
    };
    let request = json!({"v":1, "id":"bee-cli", "method":command.method, "params":command.params});
    let response = match bee_node::service::runtime::control(&command.socket, &request.to_string())
    {
        Ok(response) => response,
        Err(error) => {
            eprintln!("MANAGEMENT_CONTROL_FAILED: {error}");
            return ExitCode::FAILURE;
        }
    };
    if response.get("v") != Some(&json!(1)) || response.get("id") != Some(&json!("bee-cli")) {
        eprintln!("MANAGEMENT_BAD_RESPONSE");
        return ExitCode::FAILURE;
    }
    if let Some(error) = response.get("error") {
        if response.get("result").is_some() || !error.is_object() {
            eprintln!("MANAGEMENT_BAD_RESPONSE");
            return ExitCode::FAILURE;
        }
        eprintln!(
            "MANAGEMENT_REJECTED: {}",
            error
                .get("code")
                .and_then(Value::as_str)
                .unwrap_or("UNKNOWN")
        );
        return ExitCode::from(3);
    }
    let Some(result) = response.get("result").filter(|result| result.is_object()) else {
        eprintln!("MANAGEMENT_BAD_RESPONSE");
        return ExitCode::FAILURE;
    };
    let text = if command.json {
        serde_json::to_string(result)
    } else {
        serde_json::to_string_pretty(result)
    };
    match text.and_then(|text| {
        writeln!(std::io::stdout().lock(), "{text}").map_err(serde_json::Error::io)
    }) {
        Ok(()) => ExitCode::SUCCESS,
        Err(_) => ExitCode::FAILURE,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn args(words: &[&str]) -> Vec<String> {
        words.iter().map(|word| word.to_string()).collect()
    }
    #[test]
    fn arguments_are_exact_and_do_not_claim_legacy_member() {
        assert!(!requested(&args(&["member", "config.toml"])));
        assert!(requested(&args(&[
            "--json", "--socket", "/tmp/x", "node", "status"
        ])));
        let parsed = parse(&args(&["--socket", "/tmp/x", "node", "status", "--json"])).unwrap();
        assert_eq!(parsed.method, "node.status");
        assert_eq!(parsed.socket, PathBuf::from("/tmp/x"));
        assert!(parsed.json);
        assert!(parse(&args(&["node", "stop"])).is_none());
        assert!(parse(&args(&["node", "status", "--socket", "x", "--socket", "y"])).is_none());
        assert!(parse(&args(&["mgmt", "op-status", "AB"])).is_none());
    }
}
