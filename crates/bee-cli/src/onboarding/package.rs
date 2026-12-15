use bee_core::{Error, Result};
use serde_json::{Value, json};
use std::path::Path;

pub(super) fn join_arguments(args: &[String]) -> Result<Value> {
    let (package, rest) = super::option(args, "--package")?;
    let (bind, rest) = super::optional(rest, "--bind")?;
    let (bootstrap, rest) = match rest {
        [flag, ticket, endpoint, tail @ ..] if flag == "--bootstrap" => {
            let address = endpoint
                .parse()
                .map_err(|_| Error::Invalid("JOIN_BOOTSTRAP_ADDRESS"))?;
            (Some((Path::new(ticket), address)), tail)
        }
        _ => (None, rest),
    };
    let (rest, local_socket) = super::switch(rest, "--local-socket");
    let (output, rest) = super::optional(rest, "--config-output")?;
    let [directory] = rest else {
        return Err(Error::Invalid("BAD_ONBOARDING_ARGUMENTS"));
    };
    let joined = bee_cli::join_package_with_settings(
        Path::new(package),
        Path::new(directory),
        output.map(Path::new),
        bee_cli::JoinSettings {
            bind,
            bootstrap,
            local_socket,
        },
    )?;
    Ok(
        json!({"event":"joined", "node":super::hex(&joined.node_id), "network":super::hex(&joined.network_id), "member_config":super::path_text(&joined.config_path), "ticket_file":super::path_text(&joined.ticket_path)}),
    )
}
