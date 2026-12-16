use super::bad_arguments;
use clap::Parser;
use std::{path::Path, process::ExitCode};

#[derive(Parser)]
#[command(disable_help_flag = true, disable_version_flag = true)]
struct Create {
    #[arg(long, allow_hyphen_values = true)]
    name: String,
    #[arg(long = "cidr", allow_hyphen_values = true)]
    cidrs: Vec<String>,
    output: String,
}

pub(super) mod member;

pub(super) fn dispatch(args: &[String]) -> ExitCode {
    if args
        .iter()
        .any(|arg| arg == "--" || (arg.starts_with("--") && arg.contains('=')))
    {
        return bad_arguments();
    }
    let Ok(parsed) =
        Create::try_parse_from(std::iter::once("create").chain(args.iter().map(String::as_str)))
    else {
        return bad_arguments();
    };
    let cidrs: Vec<_> = parsed.cidrs.iter().map(String::as_str).collect();
    match bee_provision::create_network(&parsed.name, &cidrs, Path::new(&parsed.output)) {
        Ok(created) => {
            for cidr in created.cidrs {
                println!("CIDR: {cidr}");
            }
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("NETWORK_CREATE_FAILED: {error}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn create_keeps_hyphenated_values_for_business_validation() {
        let parsed = Create::try_parse_from(["create", "--name", "-bad", "/no-such-dir/out"])
            .expect("name value is parsed");
        assert_eq!(parsed.name, "-bad");
        assert!(Create::try_parse_from(["create", "--name", "x", "--name", "y", "/out"]).is_err());
    }
}
