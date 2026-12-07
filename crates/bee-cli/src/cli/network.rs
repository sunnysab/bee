use super::bad_arguments;
use std::{path::Path, process::ExitCode};

pub(super) mod member;

pub(super) fn dispatch(args: &[String]) -> ExitCode {
    let mut name = None;
    let mut cidrs = Vec::new();
    let mut output = None;
    let mut args = args.iter();
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--name" if name.is_none() => name = args.next(),
            "--cidr" => match args.next() {
                Some(cidr) => cidrs.push(cidr.as_str()),
                None => return bad_arguments(),
            },
            arg if !arg.starts_with('-') && output.is_none() => output = Some(Path::new(arg)),
            _ => return bad_arguments(),
        }
    }
    let (Some(name), Some(output)) = (name, output) else {
        return bad_arguments();
    };
    match bee_cli::create_network(name, &cidrs, output) {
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
