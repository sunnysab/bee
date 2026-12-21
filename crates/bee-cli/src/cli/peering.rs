#[cfg(target_os = "linux")]
use super::management::{connection, option, signed};
use super::management::{flag, required};
use super::result;
use bee_core::{
    Error, Result,
    management::peering_content_digest,
    network_config::Cidr,
    peering::{
        AddressScope, ExportDeclaration, GrantAddress, GrantExpectation, GrantPurpose,
        MEMBER_GRANT_MAX_TTL_SECS, MemberGrant,
    },
    routing::CidrPrefix,
};
use bee_node::management_rpc::hex;
use clap::{ArgAction, ArgMatches, Command};
use std::{net::IpAddr, path::Path, process::ExitCode};

fn bad() -> Error {
    Error::Invalid("BAD_PEERING_ARGUMENTS")
}

pub(super) fn command() -> Command {
    let networks = || {
        [
            required("--local-network", "HEX"),
            required("--remote-network", "HEX"),
            required("--purpose", "DIRECTION")
                .value_parser(["publisher-to-recipient", "recipient-to-publisher"]),
        ]
    };
    let offline = |name, about| {
        Command::new(name).about(about).args(networks()).args([
            required("--generation", "N"),
            required("--version", "N"),
            required("--out", "FILE"),
            flag("--json").help("输出 JSON"),
        ])
    };
    let grant = || {
        [
            required("--audience", "HEX"),
            required("--declaration", "HEX"),
            required("--subject", "HEX"),
        ]
    };
    let declaration = || {
        offline("declaration", "签发本网跨网声明并输出摘要").args([
            required("--signer", "FILE"),
            required("--remote-root", "HEX"),
            required("--valid-seconds", "N"),
            required("--credential-issuer", "HEX").action(ArgAction::Append),
            required("--source", "CIDR").action(ArgAction::Append),
            required("--destination", "CIDR").action(ArgAction::Append),
        ])
    };
    let expectation = || {
        offline("expectation", "根据已批准的声明生成授权预期文件")
            .args(grant())
            .arg(required("--issuer", "HEX"))
    };
    let grant_command = || {
        offline("grant", "签发成员授权，请先核对签发资格和地址租约")
            .args(grant())
            .args([
                required("--issuer", "FILE"),
                required("--ticket-revision", "N"),
                required("--sequence", "N"),
                required("--valid-seconds", "1..300"),
                required("--address", "IP:GEN:EXPIRES").action(ArgAction::Append),
            ])
    };
    #[cfg(target_os = "linux")]
    let online = |name, about| {
        Command::new(name).about(about).args(networks()).args([
            required("--audience", "HEX"),
            required("--declaration-file", "FILE"),
        ])
    };
    #[cfg(target_os = "linux")]
    let root = || {
        [
            option("--local-root", "HEX")
                .conflicts_with("--remote-root")
                .required_unless_present("--remote-root"),
            option("--remote-root", "HEX"),
        ]
    };
    #[cfg(target_os = "linux")]
    let transit = |name, about| {
        online(name, about).args([
            required("--local-root", "HEX"),
            required("--declaration", "HEX"),
            required("--source", "CIDR"),
            required("--destination", "CIDR"),
            required("--revision", "N"),
        ])
    };
    #[cfg(target_os = "linux")]
    let approved = || {
        [
            required("--observations-file", "FILE"),
            option("--expected-op", "HEX"),
        ]
    };
    #[cfg(target_os = "linux")]
    let subcommands = vec![
        declaration(),
        connection(online("observation", "验证导出或导入声明并保存观察记录"))
            .args(root())
            .args([
                required("--state-file", "FILE"),
                required("--out", "FILE"),
                flag("--initialize").conflicts_with("--clear-denial"),
                flag("--clear-denial"),
            ]),
        signed(connection(online(
            "approve",
            "通过本地治理批准已观察的声明",
        )))
        .args(root())
        .args(approved())
        .arg(required("--declaration", "HEX")),
        signed(connection(transit(
            "transit-approve",
            "批准声明范围内的一对过境地址段",
        )))
        .args(approved()),
        connection(transit("transit-issue", "申请过境许可并保存到新文件")).args([
            required("--holder", "NODE_ID"),
            required("--out", "FILE"),
            option("--key", "KEY").allow_hyphen_values(true),
        ]),
        signed(connection(transit(
            "transit-revoke",
            "撤销指定修订号的过境批准",
        )))
        .arg(required("--expected-op", "HEX")),
        signed(connection(
            Command::new("relay-approve")
                .about("批准同网成员借异网中继节点进行端到端密文中继")
                .args([
                    required("--remote-network", "HEX"),
                    required("--remote-root", "HEX"),
                    required("--relay", "NODE_ID"),
                    required("--nodes", "NODE_ID,NODE_ID"),
                    required("--valid-seconds", "N"),
                    option("--expected-op", "HEX"),
                ]),
        )),
        signed(connection(
            Command::new("relay-revoke")
                .about("撤销本网的中继批准，立即停止本地使用或接受")
                .args([
                    required("--remote-network", "HEX"),
                    required("--remote-root", "HEX"),
                    required("--relay", "NODE_ID"),
                    required("--nodes", "NODE_ID,NODE_ID"),
                    required("--expected-op", "HEX"),
                ]),
        )),
        expectation(),
        grant_command(),
    ];
    #[cfg(windows)]
    let subcommands = vec![declaration(), expectation(), grant_command()];
    Command::new("peering")
        .about("准备跨网互联材料")
        .subcommand_required(true)
        .subcommands(subcommands)
}

pub(super) fn dispatch(matches: &ArgMatches) -> ExitCode {
    match matches.subcommand() {
        Some((action @ ("declaration" | "expectation" | "grant"), args)) => {
            result("PEERING_FAILED", run(action, args))
        }
        #[cfg(target_os = "linux")]
        Some((action, args)) => super::admin::peering(action, args),
        _ => super::bad_arguments(),
    }
}

fn run(command: &str, args: &ArgMatches) -> Result<()> {
    let get = |name: &str| {
        args.get_one::<String>(name)
            .map(String::as_str)
            .ok_or_else(bad)
    };
    let values = |name: &str| {
        args.get_many::<String>(name)
            .ok_or_else(bad)
            .map(|values| values.map(String::as_str))
    };
    let local = crate::cli::decode(get("--local-network")?)?;
    let remote = crate::cli::decode(get("--remote-network")?)?;
    if [local, remote].contains(&[0; 6]) || local == remote {
        return Err(Error::Invalid("BAD_PEERING_NETWORKS"));
    }
    let generation = number(get("--generation")?)?;
    let version = number(get("--version")?)?;
    let purpose = purpose(get("--purpose")?)?;
    let output = std::path::absolute(get("--out")?)?;
    if command == "declaration" {
        let signer = get("--signer")?;
        let recipient_root = crate::cli::decode(get("--remote-root")?)?;
        let seconds = number(get("--valid-seconds")?)?;
        let mut credential_issuers = values("--credential-issuer")?
            .map(crate::cli::decode)
            .collect::<Result<Vec<_>>>()?;
        let mut scope = AddressScope {
            sources: values("--source")?.map(prefix).collect::<Result<_>>()?,
            destinations: values("--destination")?
                .map(prefix)
                .collect::<Result<_>>()?,
        };
        credential_issuers.sort_unstable();
        scope.sources.sort_unstable();
        scope.destinations.sort_unstable();
        let signer = bee_local_config::identity::load(Path::new(signer))?;
        let now = bee_provision::unix_seconds()?;
        let declaration = ExportDeclaration {
            publisher: local,
            publisher_root: signer.public(),
            recipient: remote,
            recipient_root,
            version,
            issuer: signer.public(),
            generation,
            not_before: now,
            expires: now.checked_add(seconds).ok_or_else(bad)?,
            gateways: Vec::new(),
            scope,
            credential_issuers,
            direction: purpose,
            signature: [0; 64],
        }
        .sign(&signer)?;
        let bytes = declaration.encode()?;
        bee_provision::storage::publish(&output, &bytes)?;
        let digest = hex(&peering_content_digest(&bytes));
        if args.get_flag("--json") {
            super::output::write(
                &serde_json::json!({"declaration":digest,"path":output}),
                true,
            )?;
        } else {
            use std::io::Write;
            writeln!(std::io::stdout().lock(), "{digest}")?;
        }
        return Ok(());
    }
    let audience = crate::cli::decode(get("--audience")?)?;
    let declaration = crate::cli::decode(get("--declaration")?)?;
    let subject = crate::cli::decode(get("--subject")?)?;
    if [audience, declaration, subject].contains(&[0; 32]) {
        return Err(bad());
    }
    let bytes = match command {
        "expectation" => {
            let issuer = crate::cli::decode(get("--issuer")?)?;
            if issuer == [0; 32] {
                return Err(bad());
            }
            GrantExpectation {
                publisher: remote,
                recipient: local,
                audience,
                declaration,
                subject,
                issuer,
                generation,
                version,
                purpose,
            }
            .encode()
        }
        "grant" => {
            let issuer = bee_local_config::identity::load(Path::new(get("--issuer")?))?;
            let ticket_revision = number(get("--ticket-revision")?)?;
            let sequence = number(get("--sequence")?)?;
            let seconds = number(get("--valid-seconds")?)?;
            if seconds > MEMBER_GRANT_MAX_TTL_SECS {
                return Err(bad());
            }
            let now = bee_provision::unix_seconds()?;
            let expires = now.checked_add(seconds).ok_or_else(bad)?;
            let mut addresses = values("--address")?
                .map(address)
                .collect::<Result<Vec<_>>>()?;
            addresses.sort_by_key(|entry| if entry.address.is_ipv4() { 4 } else { 6 });
            MemberGrant {
                publisher: local,
                recipient: remote,
                audience,
                declaration,
                subject,
                issuer: issuer.public(),
                generation,
                version,
                ticket_revision,
                sequence,
                not_before: now,
                expires,
                purpose,
                addresses,
                signature: [0; 64],
            }
            .sign(&issuer)?
            .encode()?
        }
        _ => return Err(bad()),
    };
    bee_provision::storage::publish(&output, &bytes)?;
    super::output::write(&serde_json::json!({"path":output}), args.get_flag("--json"))?;
    Ok(())
}

pub(super) fn purpose(value: &str) -> Result<GrantPurpose> {
    match value {
        "publisher-to-recipient" => Ok(GrantPurpose::PublisherToRecipient),
        "recipient-to-publisher" => Ok(GrantPurpose::RecipientToPublisher),
        _ => Err(bad()),
    }
}

pub(super) fn prefix(value: &str) -> Result<CidrPrefix> {
    let cidr = value.parse::<Cidr>()?;
    if cidr.to_string() != value {
        return Err(bad());
    }
    CidrPrefix::new(cidr.address(), cidr.prefix_len())
}

fn number(value: &str) -> Result<u64> {
    value
        .parse::<u64>()
        .ok()
        .filter(|value| *value != 0)
        .ok_or_else(bad)
}

fn address(value: &str) -> Result<GrantAddress> {
    let (rest, expires) = value.rsplit_once(':').ok_or_else(bad)?;
    let (address, generation) = rest.rsplit_once(':').ok_or_else(bad)?;
    Ok(GrantAddress {
        address: address.parse::<IpAddr>().map_err(|_| bad())?,
        generation: number(generation)?,
        expires: number(expires)?,
    })
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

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

    #[test]
    fn expectation_file_round_trip() {
        let dir = std::env::temp_dir().join(format!(
            "bee-peering-test-{}-{}",
            std::process::id(),
            bee_provision::unix_seconds().unwrap()
        ));
        std::fs::create_dir(&dir).unwrap();
        let output = dir.join("expectation");
        let expected = GrantExpectation {
            publisher: [1; 6],
            recipient: [2; 6],
            audience: [3; 32],
            declaration: [4; 32],
            subject: [5; 32],
            issuer: [6; 32],
            generation: 7,
            version: 8,
            purpose: GrantPurpose::PublisherToRecipient,
        };
        let args = vec![
            "--remote-network".into(),
            "01".repeat(6),
            "--local-network".into(),
            "02".repeat(6),
            "--audience".into(),
            "03".repeat(32),
            "--declaration".into(),
            "04".repeat(32),
            "--subject".into(),
            "05".repeat(32),
            "--issuer".into(),
            "06".repeat(32),
            "--generation".into(),
            "7".into(),
            "--version".into(),
            "8".into(),
            "--purpose".into(),
            "publisher-to-recipient".into(),
            "--out".into(),
            output.display().to_string(),
        ];
        let matches = command()
            .try_get_matches_from(
                ["peering", "expectation"]
                    .into_iter()
                    .chain(args.iter().map(String::as_str)),
            )
            .unwrap();
        run("expectation", matches.subcommand().unwrap().1).unwrap();
        let bytes = std::fs::read(&output).unwrap();
        assert_eq!(bytes.len(), 162);
        assert_eq!(GrantExpectation::decode(&bytes).unwrap(), expected);
        assert_eq!(
            std::fs::metadata(&output).unwrap().permissions().mode() & 0o777,
            0o600
        );
        std::fs::remove_file(output).unwrap();
        std::fs::remove_dir(dir).unwrap();
    }
}
