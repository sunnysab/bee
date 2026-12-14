use super::{bad_arguments, json_result};
use crate::provision;
use clap::Parser;
use std::{
    path::{Path, PathBuf},
    process::ExitCode,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
};

// num_args 限制单次出现的值数；计数器限制多次出现的总数。
fn bounded_values(limit: usize) -> clap::builder::ValueParser {
    let count = Arc::new(AtomicUsize::new(0));
    clap::builder::ValueParser::new(move |value: &str| {
        if count.fetch_add(1, Ordering::Relaxed) >= limit {
            Err("too many values")
        } else {
            Ok(value.to_owned())
        }
    })
}

#[derive(Parser)]
#[command(disable_help_flag = true, disable_version_flag = true)]
struct ProfileArguments {
    #[arg(long, allow_hyphen_values = true)]
    authority: PathBuf,
    #[arg(long, allow_hyphen_values = true)]
    bootstrap_public: String,
    #[arg(long, allow_hyphen_values = true)]
    bootstrap_ticket: PathBuf,
    #[arg(
        long = "bind",
        required = true,
        num_args = 1,
        value_parser = bounded_values(4),
        value_name = "IP:PORT|IFACE:PORT"
    )]
    binds: Vec<String>,
    #[arg(
        long = "endpoint",
        required = true,
        num_args = 1,
        value_parser = bounded_values(4),
        value_name = "HOST:PORT"
    )]
    endpoints: Vec<String>,
    #[arg(long, num_args = 1, value_parser = bounded_values(8), value_name = "ROUTER")]
    dht_bootstrap: Vec<String>,
    #[arg(long, allow_hyphen_values = true)]
    alias: Option<String>,
    #[arg(allow_hyphen_values = true)]
    output: PathBuf,
}

fn profile(args: &[String]) -> bee_core::Result<serde_json::Value> {
    let args = ProfileArguments::try_parse_from(
        std::iter::once("profile").chain(args.iter().map(String::as_str)),
    )
    .map_err(|_| bee_core::Error::Invalid("BAD_PROVISION_ARGUMENTS"))?;
    let bootstrap_public = provision::decode(&args.bootstrap_public)
        .map_err(|_| bee_core::Error::Invalid("NETWORK_PROFILE_INVALID"))?;
    provision::network_profile(provision::ProfileSpec {
        authority: args.authority,
        bootstrap_public,
        bootstrap_ticket: args.bootstrap_ticket,
        binds: args.binds,
        endpoints: args.endpoints,
        dht_bootstrap: args.dht_bootstrap,
        alias: args.alias,
        output: args.output,
    })
}

pub(super) fn dispatch(command: &str, args: &[String]) -> ExitCode {
    let result = match (command, args) {
        ("create" | "show" | "issue", [path]) => provision::run(command, Path::new(path)),
        ("profile", _) => profile(args),
        ("issue", _) => provision::arguments(command, args),
        _ => return bad_arguments(),
    };
    json_result("PROVISION_FAILED", result)
}
