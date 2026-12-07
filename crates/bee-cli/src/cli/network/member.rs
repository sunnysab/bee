use bee_core::{Error, Result, identity::node_id};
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

fn add_arguments(args: &[String], refresh: bool) -> Result<PathBuf> {
    let mut network = None;
    let mut public = None;
    let mut address = None;
    let mut out = None;
    let mut relay = false;
    let mut data = true;
    let mut valid = None;
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--network" if network.is_none() => {
                network = Some(
                    iter.next()
                        .ok_or(Error::Invalid("BAD_PROVISION_ARGUMENTS"))?,
                )
            }
            "--public" if public.is_none() => {
                public = Some(
                    iter.next()
                        .ok_or(Error::Invalid("BAD_PROVISION_ARGUMENTS"))?,
                )
            }
            "--address" if !refresh && address.is_none() => {
                address = Some(
                    iter.next()
                        .ok_or(Error::Invalid("BAD_PROVISION_ARGUMENTS"))?
                        .parse::<IpAddr>()
                        .map_err(|_| Error::Invalid("NETWORK_BAD_ADDRESS"))?,
                )
            }
            "--out" if out.is_none() => {
                out = Some(PathBuf::from(
                    iter.next()
                        .ok_or(Error::Invalid("BAD_PROVISION_ARGUMENTS"))?,
                ))
            }
            "--relay" if !refresh && !relay => relay = true,
            "--no-data" if !refresh && data => data = false,
            "--valid-seconds" if !refresh && valid.is_none() => {
                valid = Some(
                    iter.next()
                        .ok_or(Error::Invalid("BAD_PROVISION_ARGUMENTS"))?
                        .parse()
                        .map_err(|_| Error::Invalid("BAD_PROVISION_ARGUMENTS"))?,
                )
            }
            _ => return Err(Error::Invalid("BAD_PROVISION_ARGUMENTS")),
        }
    }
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
        bee_cli::refresh_member(Path::new(network), subject, &out)?;
    } else {
        bee_cli::add_member(&bee_cli::MemberAdd {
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
