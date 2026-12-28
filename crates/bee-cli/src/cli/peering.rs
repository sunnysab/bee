use clap::{ArgMatches, Command};
use std::process::ExitCode;

#[cfg(target_os = "linux")]
pub(super) fn command() -> Command {
    super::admin::peering::command()
}

#[cfg(not(target_os = "linux"))]
pub(super) fn command() -> Command {
    Command::new("peering")
        .about("管理跨网关系、策略与互联材料")
        .subcommand_required(true)
        .arg_required_else_help(true)
}

#[cfg(target_os = "linux")]
pub(super) fn dispatch(matches: &ArgMatches) -> ExitCode {
    match super::admin::peering::run(matches) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => super::error::report_anyhow(&error),
    }
}

#[cfg(not(target_os = "linux"))]
pub(super) fn dispatch(_: &ArgMatches) -> ExitCode {
    super::bad_arguments()
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use bee_node::management_rpc::hex;

    #[test]
    fn network_id_uses_twelve_lowercase_hex_digits() {
        let network: bee_core::NetworkId = [0, 1, 0x23, 0xab, 0xcd, 0xef];
        let encoded = hex(&network);
        assert_eq!(encoded, "000123abcdef");
        assert_eq!(crate::cli::decode(&encoded).unwrap(), network);
        for invalid in [
            "000123abcde",
            "000123abcdef0",
            "000123ABCDEf",
            "000123abcdeg",
            &"01".repeat(32),
        ] {
            assert!(crate::cli::decode::<6>(invalid).is_err());
        }
    }
}
