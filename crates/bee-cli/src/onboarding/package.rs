use bee_core::{Error, Result};
use serde_json::{Value, json};
use std::path::Path;

pub(super) fn join_arguments(args: &[String]) -> Result<Value> {
    let (package, rest) = super::option(args, "--package")?;
    let (output, rest) = super::optional(rest, "--config-output")?;
    let [directory] = rest else {
        return Err(Error::Invalid("BAD_ONBOARDING_ARGUMENTS"));
    };
    let joined = bee_cli::join_package(
        Path::new(package),
        Path::new(directory),
        output.map(Path::new),
    )?;
    Ok(
        json!({"event":"joined", "node":super::hex(&joined.node_id), "network":super::hex(&joined.network_id), "member_config":super::path_text(&joined.config_path), "ticket_file":super::path_text(&joined.ticket_path)}),
    )
}
