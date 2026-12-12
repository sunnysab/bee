use super::result;
use crate::provision;
use bee_core::{
    Error, Result,
    management::peering_content_digest,
    peering::{
        AddressScope, ExportDeclaration, GrantAddress, GrantExpectation, GrantPurpose,
        MEMBER_GRANT_MAX_TTL_SECS, MemberGrant, NetworkPairId,
    },
    routing::CidrPrefix,
};
use bee_node::{management_rpc::hex, network_config::Cidr};
use std::{collections::HashMap, net::IpAddr, path::Path, process::ExitCode};

fn bad() -> Error {
    Error::Invalid("BAD_PEERING_ARGUMENTS")
}

pub(super) fn dispatch(command: &str, args: &[String]) -> ExitCode {
    if matches!(command, "observation" | "approve") {
        return super::admin::peering(command, args);
    }
    result("PEERING_FAILED", run(command, args))
}

fn run(command: &str, args: &[String]) -> Result<()> {
    let mut options = HashMap::new();
    let mut addresses = Vec::new();
    let mut credential_issuers = Vec::new();
    let mut scope = AddressScope::default();
    for pair in args.chunks(2) {
        let [name, value] = pair else {
            return Err(bad());
        };
        if value.is_empty() || value.starts_with("--") || !name.starts_with("--") {
            return Err(bad());
        }
        match (command, name.as_str()) {
            ("grant", "--address") => addresses.push(value.as_str()),
            ("declaration", "--credential-issuer") => {
                credential_issuers.push(provision::decode(value)?)
            }
            ("declaration", "--source") => scope.sources.push(prefix(value)?),
            ("declaration", "--destination") => scope.destinations.push(prefix(value)?),
            _ if options.insert(name.as_str(), value.as_str()).is_some() => return Err(bad()),
            _ => {}
        }
    }
    let mut get = |name| options.remove(name).ok_or_else(bad);
    let local = provision::decode(get("--local-network")?)?;
    let remote = provision::decode(get("--remote-network")?)?;
    NetworkPairId::derive(local, remote)?;
    let generation = number(get("--generation")?)?;
    let version = number(get("--version")?)?;
    let purpose = purpose(get("--purpose")?)?;
    let output = std::path::absolute(get("--out")?)?;
    if command == "declaration" {
        let signer = get("--signer")?;
        let seconds = number(get("--valid-seconds")?)?;
        if !options.is_empty()
            || credential_issuers.is_empty()
            || scope.sources.is_empty()
            || scope.destinations.is_empty()
        {
            return Err(bad());
        }
        credential_issuers.sort_unstable();
        scope.sources.sort_unstable();
        scope.destinations.sort_unstable();
        let signer = bee_node::identity::load(Path::new(signer))?;
        let now = provision::wall()?;
        let declaration = ExportDeclaration {
            publisher: local,
            recipient: remote,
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
        provision::publish(&output, &bytes, "bee-peering")?;
        println!("{}", hex(&peering_content_digest(&bytes)));
        return Ok(());
    }
    let audience = provision::decode(get("--audience")?)?;
    let declaration = provision::decode(get("--declaration")?)?;
    let subject = provision::decode(get("--subject")?)?;
    if [audience, declaration, subject].contains(&[0; 32]) {
        return Err(bad());
    }
    let bytes = match command {
        "expectation" => {
            let issuer = provision::decode(get("--issuer")?)?;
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
            let issuer = bee_node::identity::load(Path::new(get("--issuer")?))?;
            let ticket_revision = number(get("--ticket-revision")?)?;
            let sequence = number(get("--sequence")?)?;
            let seconds = number(get("--valid-seconds")?)?;
            if seconds > MEMBER_GRANT_MAX_TTL_SECS {
                return Err(bad());
            }
            let now = provision::wall()?;
            let expires = now.checked_add(seconds).ok_or_else(bad)?;
            let mut addresses = addresses
                .into_iter()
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
    if !options.is_empty() {
        return Err(bad());
    }
    provision::publish(&output, &bytes, "bee-peering")
}

pub(super) fn purpose(value: &str) -> Result<GrantPurpose> {
    match value {
        "publisher-to-recipient" => Ok(GrantPurpose::PublisherToRecipient),
        "recipient-to-publisher" => Ok(GrantPurpose::RecipientToPublisher),
        _ => Err(bad()),
    }
}

fn prefix(value: &str) -> Result<CidrPrefix> {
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn expectation_file_round_trip() {
        let dir = std::env::temp_dir().join(format!(
            "bee-peering-test-{}-{}",
            std::process::id(),
            provision::wall().unwrap()
        ));
        std::fs::create_dir(&dir).unwrap();
        let output = dir.join("expectation");
        let expected = GrantExpectation {
            publisher: [1; 32],
            recipient: [2; 32],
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
            "01".repeat(32),
            "--local-network".into(),
            "02".repeat(32),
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
        run("expectation", &args).unwrap();
        let bytes = std::fs::read(&output).unwrap();
        assert_eq!(bytes.len(), 214);
        assert_eq!(GrantExpectation::decode(&bytes).unwrap(), expected);
        assert_eq!(
            std::fs::metadata(&output).unwrap().permissions().mode() & 0o777,
            0o600
        );
        std::fs::remove_file(output).unwrap();
        std::fs::remove_dir(dir).unwrap();
    }
}
