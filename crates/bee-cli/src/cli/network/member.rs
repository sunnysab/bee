use bee_core::{Error, Result, identity::node_id};
use clap::Parser;
use std::{
    net::IpAddr,
    path::{Path, PathBuf},
    process::ExitCode,
};

pub(in crate::cli) fn dispatch(command: &str, args: &[String]) -> ExitCode {
    match add_arguments(args, command == "refresh") {
        Ok(path) => {
            println!("member package: {}", path.display());
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!(
                "NETWORK_MEMBER_{}_FAILED: {error}",
                command.to_ascii_uppercase()
            );
            ExitCode::FAILURE
        }
    }
}

#[derive(Parser)]
#[command(disable_help_flag = true, disable_version_flag = true)]
struct MemberArgs {
    #[arg(long, allow_hyphen_values = true)]
    network: Option<String>,
    #[arg(long, allow_hyphen_values = true)]
    public: Option<String>,
    #[arg(long, allow_hyphen_values = true)]
    address: Option<String>,
    #[arg(long, allow_hyphen_values = true)]
    out: Option<PathBuf>,
    #[arg(long)]
    relay: bool,
    #[arg(long)]
    no_data: bool,
    #[arg(long, allow_hyphen_values = true)]
    valid_seconds: Option<String>,
}

fn add_arguments(args: &[String], refresh: bool) -> std::result::Result<PathBuf, String> {
    let parsed = MemberArgs::try_parse_from(
        std::iter::once("member").chain(args.iter().map(String::as_str)),
    )
    .map_err(|error| error.to_string())?;
    finish_arguments(parsed, refresh).map_err(|error| error.to_string())
}

fn finish_arguments(parsed: MemberArgs, refresh: bool) -> Result<PathBuf> {
    if refresh
        && (parsed.address.is_some()
            || parsed.relay
            || parsed.no_data
            || parsed.valid_seconds.is_some())
    {
        return Err(Error::Invalid("BAD_PROVISION_ARGUMENTS"));
    }
    let address = parsed
        .address
        .as_deref()
        .map(|value| {
            value
                .parse::<IpAddr>()
                .map_err(|_| Error::Invalid("NETWORK_BAD_ADDRESS"))
        })
        .transpose()?;
    let valid = parsed
        .valid_seconds
        .as_deref()
        .map(str::parse)
        .transpose()
        .map_err(|_| Error::Invalid("BAD_PROVISION_ARGUMENTS"))?;
    finish_member(
        parsed.network.as_deref(),
        parsed.public.as_deref(),
        address,
        parsed.out,
        parsed.relay,
        !parsed.no_data,
        valid,
        refresh,
    )
}

#[allow(clippy::too_many_arguments)]
fn finish_member(
    network: Option<&str>,
    public: Option<&str>,
    address: Option<IpAddr>,
    out: Option<PathBuf>,
    relay: bool,
    data: bool,
    valid: Option<u64>,
    refresh: bool,
) -> Result<PathBuf> {
    let valid = valid.unwrap_or(3600);
    if !(1..=3600).contains(&valid) {
        return Err(Error::Invalid("BAD_PROVISION_ARGUMENTS"));
    }
    let text = public.ok_or(Error::Invalid("BAD_PROVISION_ARGUMENTS"))?;
    if text.len() != 64 || !text.is_ascii() {
        return Err(Error::Invalid("BAD_PUBLIC_KEY"));
    }
    let mut subject = [0; 32];
    for (i, byte) in subject.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&text[i * 2..i * 2 + 2], 16)
            .map_err(|_| Error::Invalid("BAD_PUBLIC_KEY"))?;
    }
    if subject == [0; 32] {
        return Err(Error::Invalid("BAD_PUBLIC_KEY"));
    }
    let network = network.ok_or(Error::Invalid("BAD_PROVISION_ARGUMENTS"))?;
    let out = if refresh {
        out.ok_or(Error::Invalid("BAD_PROVISION_ARGUMENTS"))?
    } else {
        out.unwrap_or_else(|| {
            PathBuf::from(format!(
                "member-{}",
                node_id(&subject)
                    .iter()
                    .map(|byte| format!("{byte:02x}"))
                    .collect::<String>()
            ))
        })
    };
    if refresh {
        bee_provision::refresh_member(Path::new(network), subject, &out)?;
    } else {
        bee_provision::add_member(&bee_provision::MemberAdd {
            network: Path::new(network),
            public: subject,
            address,
            relay,
            data,
            valid_seconds: valid,
            out: &out,
        })?;
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn argument_errors_precede_invalid_address() {
        let args = ["--address", "invalid", "--unknown"]
            .into_iter()
            .map(str::to_owned)
            .collect::<Vec<_>>();
        assert!(
            add_arguments(&args, false)
                .unwrap_err()
                .contains("unexpected argument '--unknown'")
        );
        let args = ["--address", "invalid"].map(str::to_owned);
        assert_eq!(
            add_arguments(&args, false).unwrap_err(),
            "NETWORK_BAD_ADDRESS"
        );
    }

    #[test]
    fn invalid_address_is_checked_before_duration() {
        let args = ["--valid-seconds", "invalid", "--address", "invalid"]
            .into_iter()
            .map(str::to_owned)
            .collect::<Vec<_>>();
        assert_eq!(
            add_arguments(&args, false).unwrap_err().to_string(),
            "NETWORK_BAD_ADDRESS"
        );
    }
}
