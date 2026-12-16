use bee_core::{Error, Result};
use serde_json::{Value, json};
use std::path::Path;

pub(super) fn join_arguments(args: &[String]) -> Result<Value> {
    let (package, rest) = super::option(args, "--package")?;
    let Some((directory, mut options)) = rest.split_last() else {
        return Err(Error::Invalid("BAD_ONBOARDING_ARGUMENTS"));
    };
    let mut binds = Vec::new();
    let mut bootstraps = Vec::new();
    let mut local_socket = false;
    let mut output = None;
    while !options.is_empty() {
        options = match options {
            [flag, bind, tail @ ..] if flag == "--bind" => {
                if binds.len() == super::MAX_BIND {
                    return Err(Error::Invalid("JOIN_BIND_ADDRESS"));
                }
                binds.push(bind.as_str());
                tail
            }
            [flag, ticket, endpoint, tail @ ..] if flag == "--bootstrap" => {
                let address = endpoint
                    .parse()
                    .map_err(|_| Error::Invalid("JOIN_BOOTSTRAP_ADDRESS"))?;
                bootstraps.push((Path::new(ticket), address));
                tail
            }
            [flag, tail @ ..] if flag == "--local-socket" && !local_socket => {
                local_socket = true;
                tail
            }
            [flag, path, tail @ ..] if flag == "--config-output" && output.is_none() => {
                output = Some(Path::new(path));
                tail
            }
            _ => return Err(Error::Invalid("BAD_ONBOARDING_ARGUMENTS")),
        };
    }
    let joined = bee_provision::join_package_with_settings(
        Path::new(package),
        Path::new(directory),
        output,
        bee_provision::JoinSettings {
            binds: &binds,
            bootstraps: &bootstraps,
            local_socket,
        },
    )?;
    Ok(
        json!({"event":"joined", "node":super::hex(&joined.node_id), "network":super::hex(&joined.network_id), "member_config":super::path_text(&joined.config_path), "ticket_file":super::path_text(&joined.ticket_path)}),
    )
}
