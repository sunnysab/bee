//! CLI adapters for local runtime settings, artifacts, and observations.
use super::{
    Args, BAD, Result, bad,
    client::{Client, request_key},
    number, read_bounded,
};
use crate::cli::error::CliError;
use bee::{BenchMeasurementStatus, BenchRunState, BenchTarget, DhtMode, MappingConfig, TicketClaims};
use bee_control_client::MAX_REQUEST_BYTES as REQUEST_LIMIT;
use bee_core::{
    membership::{TICKET_LEN, Ticket},
    transport::TransportKind,
};
use bee_node::management_rpc::{decode, signing_input_base64};
use serde::{Deserialize, Deserializer, de};
use serde_json::{Map, Value, json};
use std::{fmt, io::Write, net::IpAddr, path::Path};

// The typed import leaves room for metadata in the admin socket's request frame.
const MAX_REJOIN_BYTES: usize = (REQUEST_LIMIT - 768) / 4 * 3;

pub(super) fn run(client: &Client, args: &mut Args<'_>, words: &[&str]) -> anyhow::Result<()> {
    let result = match words {
        ["connectivity", "mapping-set"] => {
            let config = mapping(args)?;
            let base = generation(args)?;
            let key = args.take("--key");
            args.finish()?;
            let result = client.rpc.connectivity().set_mapping(config, base, key)?;
            return client.output_mutation(&Client::value(&result)?);
        }
        ["connectivity", "dht-set", bootstrap @ ..] => {
            let mode = args.get("--mode")?;
            if !matches!(mode, "off" | "lookup" | "announce")
                || bootstrap.len() > 8
                || bootstrap.iter().any(|entry| !dht_bootstrap(entry))
            {
                return Err(bad().into());
            }
            let mode = match mode {
                "off" => DhtMode::Off,
                "lookup" => DhtMode::Lookup,
                "announce" => DhtMode::Announce,
                _ => unreachable!(),
            };
            let bootstrap: Vec<String> = bootstrap.iter().map(|entry| (*entry).to_owned()).collect();
            let base = generation(args)?;
            let key = args.take("--key");
            args.finish()?;
            let result = client.rpc.connectivity().set_dht(mode, &bootstrap, base, key)?;
            return client.output_mutation(&Client::value(&result)?);
        }
        ["connectivity", "seeds-replace", seeds @ ..] => {
            let base = decimal(args.get("--base-generation")?)?;
            if !(1..=4).contains(&seeds.len()) || seeds.windows(2).any(|row| row[0] >= row[1]) {
                return Err(bad().into());
            }
            let seeds = seeds
                .iter()
                .map(|seed| nonzero_bytes::<32>(seed))
                .collect::<Result<Vec<_>>>()?;
            let key = args.take("--key");
            args.finish()?;
            let result = client.rpc.connectivity().replace_seeds(&seeds, base, key)?;
            return client.output_mutation(&Client::value(&result)?);
        }
        ["tickets", "inspect", file] => {
            args.finish()?;
            let inspection = client.rpc.tickets().inspect(&ticket(file)?)?;
            Client::value(&inspection)?
        }
        ["tickets", "admit", file] => {
            let proof = args.get("--subject-proof")?;
            let proof = read_bounded(Path::new(proof), 64)?;
            if proof.len() != 64 {
                return Err(bad().into());
            }
            let proof: [u8; 64] = proof.try_into().map_err(|_| bad())?;
            let ticket = ticket(file)?;
            let key = args.take("--key");
            args.finish()?;
            let admission = client.rpc.tickets().admit(&ticket, &proof, key)?;
            return client.output_mutation(&Client::value(&admission)?);
        }
        ["tickets", "issue"] => {
            let (authority, claims) = authority_claims(args, false)?;
            let key = args.take("--key");
            args.finish()?;
            let issued = client.rpc.tickets().issue(&authority, &claims, key)?;
            client.output_mutation(&Client::value(&issued)?)?;
            if issued.ticket.is_none() {
                return Err(CliError::missing_artifact("ticket").into());
            }
            return Ok(());
        }
        ["tickets", "revoke"] => {
            let (authority, claims) = authority_claims(args, true)?;
            return super::governance::revoke_member(client, args, authority, claims);
        }
        ["rejoin", "prepare"] => {
            let checkpoint = args
                .take("--checkpoint-id")
                .map(|value| -> Result<bee::CommitId> {
                    decode::<32>(value).map(bee::CommitId::from_bytes).map_err(|_| bad())
                })
                .transpose()?;
            let key = args.take("--key");
            args.finish()?;
            let prepared = client.rpc.rejoin().prepare(checkpoint, key)?;
            client.output_mutation(&Client::value(&prepared)?)?;
            if prepared.request.is_none() {
                return Err(CliError::missing_artifact("request").into());
            }
            return Ok(());
        }
        ["rejoin", "import", file] => {
            let id = decode::<16>(args.get("--rejoin-id")?).map_err(|_| bad())?;
            let package = rejoin_package(file)?;
            let key = args.take("--key");
            args.finish()?;
            let imported = client.rpc.rejoin().import(&id, &package, key)?;
            return client.output_mutation(&Client::value(&imported)?);
        }
        ["requests", "get"] => {
            let method = args.get("--method")?;
            if method.len() > 64
                || !method.contains('.')
                || !method
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'.' | b'_'))
            {
                return Err(bad().into());
            }
            let key = request_key(args.get("--key")?)?;
            let file = args.get("--params")?;
            args.finish()?;
            let params = request_params(file)?;
            let original = bee_control_json::request_from_json("lookup", method, &params, None)
                .map_err(|_| bad())?
                .operation
                .ok_or_else(bad)?;
            let result = client.rpc.requests().get(original, key)?;
            bee_control_json::outcome_json(&bee_control_protocol::proto::response::Outcome::RequestsGet(result))
                .map_err(|_| CliError::bad_response())?
        }
        ["guest", "resource"] => {
            let guest = nonzero_bytes::<32>(args.get("--guest")?)?;
            let service = nonzero_bytes::<16>(args.get("--service")?)?;
            args.finish()?;
            let status = client.rpc.guest().resource(&guest, &service)?;
            Client::value(&status)?
        }
        ["guest", "addresses"] => {
            let guest_public = args.take("--guest-public").map(nonzero_bytes::<32>).transpose()?;
            let (cursor, limit) = args.page_inputs()?;
            args.finish()?;
            let page = client
                .rpc
                .guest()
                .address_status_page(guest_public.as_ref(), cursor, limit)?;
            Client::value(&page)?
        }
        ["guest", "allocate-address"] => {
            let guest_public = nonzero_bytes::<32>(args.get("--guest-public")?)?;
            let pool = nonzero_bytes::<16>(args.get("--pool")?)?;
            args.finish()?;
            let prepared = client.rpc.guest().allocate_address(&guest_public, &pool)?;
            Client::value(&prepared)?
        }
        ["guest", "policy-put", scope @ ("epoch" | "local" | "service"), file] => {
            let scope = match *scope {
                "epoch" => bee::PolicyScope::GuestEpoch,
                "local" => bee::PolicyScope::GuestLocalService,
                "service" => bee::PolicyScope::Service,
                _ => return Err(bad().into()),
            };
            let policy: bee::ServicePolicyDto =
                serde_json::from_value(request_params(file)?).map_err(|error| CliError::invalid_input(BAD, error))?;
            let key = args.take("--key");
            args.finish()?;
            let result = client.rpc.guest().policy_put(scope, policy, key)?;
            return client.output_mutation(&Client::value(&result)?);
        }
        ["guest", "grant", file] => {
            let grant: bee::GuestGrantDto =
                serde_json::from_value(request_params(file)?).map_err(|error| CliError::invalid_input(BAD, error))?;
            let key = args.take("--key");
            args.finish()?;
            let result = client.rpc.guest().grant(grant, key)?;
            return client.output_mutation(&Client::value(&result)?);
        }
        ["guest", "revoke", kind @ ("grant" | "guest"), target] => {
            let kind = match *kind {
                "grant" => bee::GuestRevocationKind::Grant,
                "guest" => bee::GuestRevocationKind::Guest,
                _ => return Err(bad().into()),
            };
            let target = nonzero_bytes::<32>(target)?;
            let key = args.take("--key");
            args.finish()?;
            let result = client.rpc.guest().revoke(kind, &target, key)?;
            return client.output_mutation(&Client::value(&result)?);
        }
        ["guest", "prepare-addresses"] => {
            let (grant, index) = guest_selection(args)?;
            args.finish()?;
            let prepared = client.rpc.guest().prepare_addresses(&grant, index)?;
            Client::value(&prepared)?
        }
        ["guest", "bundle"] => return guest_bundle(client, args),
        ["bench", "start", target] => {
            let target = match target.parse::<IpAddr>() {
                Ok(ip) if ip.to_string() == *target => BenchTarget::Address(ip),
                Ok(_) => return Err(bad().into()),
                Err(_) => BenchTarget::Node(nonzero_bytes::<32>(target)?),
            };
            let channel = match args.take("--channel") {
                Some(name) => Some(TransportKind::from_name(name).ok_or_else(bad)?),
                None => None,
            };
            let key = args.take("--key");
            args.finish()?;
            let started = client.rpc.bench().start(&target, channel, key)?;
            return client.output_mutation(&Client::value(&started)?);
        }
        ["bench", "status", id] => return bench_status(client, args, id),
        ["observability", "nodes"] => {
            let (cursor, limit) = args.page_inputs()?;
            args.finish()?;
            let page = client.rpc.observability().nodes_page(cursor, limit)?;
            Client::value(&page)?
        }
        _ => return Err(bad().into()),
    };
    client.output(&result)
}

fn nonzero_bytes<const N: usize>(value: &str) -> Result<[u8; N]> {
    let bytes = decode::<N>(value).map_err(|_| bad())?;
    if bytes == [0; N] {
        return Err(bad());
    }
    Ok(bytes)
}

fn decimal(value: &str) -> Result<u64> {
    if !value.bytes().all(|byte| byte.is_ascii_digit()) || (value.len() > 1 && value.starts_with('0')) {
        return Err(bad());
    }
    number(value)
}

fn mapping(args: &mut Args<'_>) -> Result<MappingConfig> {
    let enabled = number::<bool>(args.get("--enabled")?)?;
    if enabled {
        Ok(MappingConfig::Enable {
            local_addr: number(args.get("--local-addr")?)?,
            gateway_addr: number(args.get("--gateway-addr")?)?,
            interface: args.get("--interface")?.to_owned(),
        })
    } else {
        Ok(MappingConfig::Disable)
    }
}

fn generation(args: &mut Args<'_>) -> Result<Option<u64>> {
    args.take("--base-generation").map(decimal).transpose()
}

fn dht_bootstrap(entry: &str) -> bool {
    if let Ok(addr) = entry.parse::<std::net::SocketAddrV4>() {
        return bee_core::transport::is_unicast_target(addr.into());
    }
    entry.rsplit_once(':').is_some_and(|(host, port)| {
        !host.is_empty()
            && !host.bytes().any(|b| b.is_ascii_whitespace() || matches!(b, b':' | 0))
            && port.parse::<u16>().is_ok_and(|port| port != 0)
            && host.parse::<IpAddr>().is_err()
    })
}

fn ticket(file: &str) -> Result<String> {
    let bytes = read_bounded(Path::new(file), TICKET_LEN)?;
    Ticket::decode(&bytes).map_err(|_| bad())?;
    Ok(signing_input_base64(&bytes))
}

fn authority_claims(args: &mut Args<'_>, revoke: bool) -> Result<([u8; 32], TicketClaims)> {
    let authority = nonzero_bytes::<32>(args.get("--authority-ref")?)?;
    let network = nonzero_bytes::<6>(args.get("--network")?)?;
    let subject = nonzero_bytes::<32>(args.get("--subject")?)?;
    let revision = args.get("--revision")?;
    let valid_from = args.get("--valid-from")?;
    let expires = args.get("--expires")?;
    let until = decimal(expires)?;
    let revision = decimal(revision)?;
    let valid_from = decimal(valid_from)?;
    if revision == 0 || until == u64::MAX || !(1..=3600).contains(&until.saturating_sub(valid_from)) {
        return Err(bad());
    }
    Ok((
        authority,
        TicketClaims {
            network,
            subject,
            revision,
            not_before: valid_from,
            expires: until,
            relay: !revoke && args.flag("--relay"),
            data: !revoke && args.flag("--data"),
            revoked: revoke,
        },
    ))
}

fn rejoin_package(file: &str) -> Result<String> {
    let bytes = read_bounded(Path::new(file), MAX_REJOIN_BYTES * 2 + 1)?;
    let text = bytes.strip_suffix(b"\n").unwrap_or(&bytes);
    if text.len() > MAX_REJOIN_BYTES * 2 || !text.len().is_multiple_of(2) || !text.starts_with(b"524a4e420001") {
        return Err(bad());
    }
    let package = bee_core::encoding::decode_vec(text).ok_or_else(bad)?;
    Ok(signing_input_base64(&package))
}

fn guest_selection(args: &mut Args<'_>) -> Result<([u8; 32], u8)> {
    let grant = nonzero_bytes::<32>(args.get("--grant")?)?;
    let index: u8 = number(args.get("--index")?)?;
    if index >= 4 {
        return Err(bad());
    }
    Ok((grant, index))
}

fn guest_bundle(client: &Client, args: &mut Args<'_>) -> anyhow::Result<()> {
    let (grant, index) = guest_selection(args)?;
    let output = args.take("--output");
    args.finish()?;
    let bundle = client.rpc.guest().bundle(&grant, index)?;
    let bundle = Client::value(&bundle)?;
    if let Some(path) = output {
        let mut file = std::fs::OpenOptions::new().write(true).create_new(true).open(path)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
        }
        serde_json::to_writer_pretty(&mut file, &bundle)?;
        writeln!(file)?;
        client.output(&json!({"output":path}))
    } else {
        client.output(&json!({"bundle":bundle}))
    }
}

fn bench_status(client: &Client, args: &mut Args<'_>, id: &str) -> anyhow::Result<()> {
    let run_id = nonzero_bytes::<4>(id)?;
    args.finish()?;
    let status = client.rpc.bench().status(run_id)?;
    let incomplete = match status.state {
        BenchRunState::Running => false,
        BenchRunState::Failed => true,
        BenchRunState::Completed => {
            status.measurements.is_empty()
                || status.measurements.iter().any(|channel| {
                    channel.status != BenchMeasurementStatus::Ok
                        || channel.rtt_ms.is_none()
                        || channel.receive.is_none()
                })
        }
    };
    let result = Client::value(&status)?;
    client.output(&result)?;
    if incomplete {
        Err(CliError::BenchIncomplete.into())
    } else {
        Ok(())
    }
}

fn request_params(path: &str) -> Result<Value> {
    let bytes = read_bounded(Path::new(path), REQUEST_LIMIT)?;
    let Unique(params) = serde_json::from_slice(&bytes).map_err(|error| CliError::invalid_input(BAD, error))?;
    if !params.is_object() {
        return Err(bad());
    }
    Ok(params)
}

// Preserve the server's duplicate-key rejection: an ordinary Value would silently merge keys
// before requests.get can compare the supplied parameters to the original request.
struct Unique(Value);

impl<'de> Deserialize<'de> for Unique {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        struct Visitor;
        impl<'de> de::Visitor<'de> for Visitor {
            type Value = Unique;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("JSON values without floating-point numbers or duplicate keys")
            }
            fn visit_unit<E: de::Error>(self) -> Result<Unique, E> {
                Ok(Unique(Value::Null))
            }
            fn visit_bool<E: de::Error>(self, value: bool) -> Result<Unique, E> {
                Ok(Unique(Value::Bool(value)))
            }
            fn visit_i64<E: de::Error>(self, value: i64) -> Result<Unique, E> {
                Ok(Unique(value.into()))
            }
            fn visit_u64<E: de::Error>(self, value: u64) -> Result<Unique, E> {
                Ok(Unique(value.into()))
            }
            fn visit_str<E: de::Error>(self, value: &str) -> Result<Unique, E> {
                Ok(Unique(value.into()))
            }
            fn visit_seq<A: de::SeqAccess<'de>>(self, mut seq: A) -> Result<Unique, A::Error> {
                let mut items = Vec::new();
                while let Some(Unique(value)) = seq.next_element()? {
                    items.push(value);
                }
                Ok(Unique(Value::Array(items)))
            }
            fn visit_map<A: de::MapAccess<'de>>(self, mut map: A) -> Result<Unique, A::Error> {
                let mut items = Map::new();
                while let Some((key, Unique(value))) = map.next_entry()? {
                    if items.insert(key, value).is_some() {
                        return Err(de::Error::custom("duplicate JSON key"));
                    }
                }
                Ok(Unique(Value::Object(items)))
            }
        }
        deserializer.deserialize_any(Visitor)
    }
}
