//! CLI adapters for local runtime settings, artifacts, and observations.
use super::{
    Args, BAD, CliError, REQUEST_LIMIT, RESPONSE, Result, check_hex,
    client::{Client, request_key},
    number, read_bounded,
};
use bee_core::membership::{TICKET_LEN, Ticket};
use bee_node::management_rpc::{decode, hex, signing_input_base64};
use serde::{Deserialize, Deserializer, de};
use serde_json::{Map, Value, json};
use std::{fmt, fs::OpenOptions, io::Write, net::IpAddr, os::unix::fs::OpenOptionsExt, path::Path};

// The typed import leaves room for metadata in the admin socket's request frame.
const MAX_REJOIN_BYTES: usize = (REQUEST_LIMIT - 768) / 4 * 3;

pub(super) fn run(client: &Client, args: &mut Args<'_>, words: &[&str]) -> Result<()> {
    let result = match words {
        ["connectivity", "mapping-set"] => {
            let mut params = mapping(args)?;
            generation(args, &mut params)?;
            return write(client, args, "connectivity.mapping_set", params, None);
        }
        ["connectivity", "dht-set", bootstrap @ ..] => {
            let mode = args.get("--mode")?;
            if !matches!(mode, "off" | "lookup" | "announce")
                || bootstrap.len() > 8
                || bootstrap.iter().any(|entry| !dht_bootstrap(entry))
            {
                return Err(BAD.into());
            }
            let mut params = json!({"mode":mode,"bootstrap":bootstrap});
            generation(args, &mut params)?;
            return write(client, args, "connectivity.dht_set", params, None);
        }
        ["connectivity", "seeds-replace", seeds @ ..] => {
            let base = args.get("--base-generation")?;
            decimal(base)?;
            if !(1..=4).contains(&seeds.len()) || seeds.windows(2).any(|row| row[0] >= row[1]) {
                return Err(BAD.into());
            }
            for seed in seeds {
                nonzero_hex::<32>(seed)?;
            }
            return write(
                client,
                args,
                "connectivity.seeds_replace",
                json!({"base_generation":base,"seeds":seeds}),
                None,
            );
        }
        ["tickets", "inspect", file] => {
            args.finish()?;
            client.call("tickets.inspect", json!({"ticket":ticket(file)?}))?
        }
        ["tickets", "admit", file] => {
            let proof = args.get("--subject-proof")?;
            let proof = read_bounded(Path::new(proof), 64)?;
            if proof.len() != 64 {
                return Err(BAD.into());
            }
            return write(
                client,
                args,
                "tickets.admit",
                json!({"ticket":ticket(file)?,"subject_proof":hex(&proof)}),
                None,
            );
        }
        ["tickets", action @ ("issue" | "revoke")] => {
            let revoke = *action == "revoke";
            let method = if revoke {
                "tickets.revoke"
            } else {
                "tickets.issue"
            };
            let params = authority_claims(args, revoke)?;
            return write(client, args, method, params, Some("ticket"));
        }
        ["rejoin", "prepare"] => {
            let mut params = json!({});
            if let Some(checkpoint) = args.take("--checkpoint-id") {
                check_hex::<32>(checkpoint)?;
                params["checkpoint_id"] = json!(checkpoint);
            }
            return write(client, args, "rejoin.prepare", params, Some("request"));
        }
        ["rejoin", "import", file] => {
            let id = args.get("--rejoin-id")?;
            check_hex::<16>(id)?;
            return write(
                client,
                args,
                "rejoin.import",
                json!({"rejoin_id":id,"package":rejoin_package(file)?}),
                None,
            );
        }
        ["requests", "get"] => {
            let method = args.get("--method")?;
            if method.len() > 64
                || !method.contains('.')
                || !method.bytes().all(|byte| {
                    byte.is_ascii_lowercase()
                        || byte.is_ascii_digit()
                        || matches!(byte, b'.' | b'_')
                })
            {
                return Err(BAD.into());
            }
            let key = request_key(args.get("--key")?)?;
            let file = args.get("--params")?;
            args.finish()?;
            let params = request_params(file)?;
            client.call(
                "requests.get",
                json!({"method":method,"idempotency_key":key,"params":params}),
            )?
        }
        ["guest", "resource"] => {
            let guest = args.get("--guest")?;
            let service = args.get("--service")?;
            nonzero_hex::<32>(guest)?;
            nonzero_hex::<16>(service)?;
            args.finish()?;
            client.call(
                "guest.resource",
                json!({"guest":guest,"local_service":service}),
            )?
        }
        [
            "guest",
            "policy-put",
            scope @ ("epoch" | "local" | "service"),
            file,
        ] => {
            let field = match *scope {
                "epoch" => "guest_epoch",
                "local" => "guest_local_service",
                _ => "policy",
            };
            let mut params = Map::new();
            params.insert(field.into(), request_params(file)?);
            return write(
                client,
                args,
                "services.policy_put",
                Value::Object(params),
                None,
            );
        }
        ["guest", "grant", file] => {
            return write(
                client,
                args,
                "guest.grant",
                json!({"grant":request_params(file)?}),
                None,
            );
        }
        ["guest", "revoke", kind @ ("grant" | "guest"), target] => {
            nonzero_hex::<32>(target)?;
            return write(
                client,
                args,
                "guest.revoke",
                json!({"kind":kind,"target":target}),
                None,
            );
        }
        ["guest", "prepare-addresses"] => {
            let params = guest_selection(args)?;
            args.finish()?;
            client.call("guest.prepare_addresses", params)?
        }
        ["guest", "bundle"] => return guest_bundle(client, args),
        ["bench", "start", target] => {
            match target.parse::<IpAddr>() {
                Ok(ip) if ip.to_string() == *target => {}
                _ => nonzero_hex::<32>(target)?,
            }
            let mut params = json!({"target":target});
            if let Some(channel) = args.take("--channel") {
                if !matches!(channel, "udp4" | "udp6" | "tcp4" | "tcp6") {
                    return Err(BAD.into());
                }
                params["channel"] = json!(channel);
            }
            return write(client, args, "node.bench_start", params, None);
        }
        ["bench", "status", id] => return bench_status(client, args, id),
        ["observability", "nodes"] => {
            let mut params = json!({});
            args.page(&mut params)?;
            args.finish()?;
            client.call("observability.nodes", params)?
        }
        _ => return Err(BAD.into()),
    };
    client.output(&result)
}

fn write(
    client: &Client,
    args: &mut Args<'_>,
    method: &str,
    params: Value,
    artifact: Option<&str>,
) -> Result<()> {
    let key = args.take("--key");
    args.finish()?;
    let result = client.write(method, params, key)?;
    client.output_mutation(&result)?;
    if let Some(field) = artifact
        && !result[field].is_string()
    {
        return Err(CliError(
            format!("MANAGEMENT_ARTIFACT_UNAVAILABLE: {field}"),
            5,
        ));
    }
    Ok(())
}

fn nonzero_hex<const N: usize>(value: &str) -> Result<()> {
    if decode::<N>(value).map_err(|_| BAD)? == [0; N] {
        return Err(BAD.into());
    }
    Ok(())
}

fn decimal(value: &str) -> Result<u64> {
    if !value.bytes().all(|byte| byte.is_ascii_digit())
        || (value.len() > 1 && value.starts_with('0'))
    {
        return Err(BAD.into());
    }
    number(value)
}

fn mapping(args: &mut Args<'_>) -> Result<Value> {
    let enabled = number::<bool>(args.get("--enabled")?)?;
    let mut params = json!({"enabled":enabled});
    if enabled {
        let local: IpAddr = number(args.get("--local-addr")?)?;
        let gateway: IpAddr = number(args.get("--gateway-addr")?)?;
        let interface = args.get("--interface")?;
        params["local_addr"] = json!(local);
        params["gateway_addr"] = json!(gateway);
        params["interface"] = json!(interface);
    }
    Ok(params)
}

fn generation(args: &mut Args<'_>, params: &mut Value) -> Result<()> {
    if let Some(base) = args.take("--base-generation") {
        decimal(base)?;
        params["base_generation"] = json!(base);
    }
    Ok(())
}

fn dht_bootstrap(entry: &str) -> bool {
    if let Ok(addr) = entry.parse::<std::net::SocketAddrV4>() {
        return bee_core::transport::is_unicast_target(addr.into());
    }
    entry.rsplit_once(':').is_some_and(|(host, port)| {
        !host.is_empty()
            && !host
                .bytes()
                .any(|b| b.is_ascii_whitespace() || matches!(b, b':' | 0))
            && port.parse::<u16>().is_ok_and(|port| port != 0)
            && host.parse::<IpAddr>().is_err()
    })
}

fn ticket(file: &str) -> Result<String> {
    let bytes = read_bounded(Path::new(file), TICKET_LEN)?;
    Ticket::decode(&bytes).map_err(|_| BAD)?;
    Ok(signing_input_base64(&bytes))
}

fn authority_claims(args: &mut Args<'_>, revoke: bool) -> Result<Value> {
    let authority = args.get("--authority-ref")?;
    let network = args.get("--network")?;
    let subject = args.get("--subject")?;
    let revision = args.get("--revision")?;
    let valid_from = args.get("--valid-from")?;
    let expires = args.get("--expires")?;
    nonzero_hex::<32>(authority)?;
    nonzero_hex::<32>(network)?;
    nonzero_hex::<32>(subject)?;
    let until = decimal(expires)?;
    if decimal(revision)? == 0
        || until == u64::MAX
        || !(1..=3600).contains(&until.saturating_sub(decimal(valid_from)?))
    {
        return Err(BAD.into());
    }
    let mut claims = json!({"network":network,"subject":subject,"revision":revision,
        "valid_from":valid_from,"expires":expires});
    if !revoke {
        claims["relay"] = json!(args.flag("--relay"));
        claims["data"] = json!(args.flag("--data"));
    }
    Ok(json!({"authority_ref":authority,"claims":claims}))
}

fn rejoin_package(file: &str) -> Result<String> {
    let bytes = read_bounded(Path::new(file), MAX_REJOIN_BYTES * 2 + 1)?;
    let text = bytes.strip_suffix(b"\n").unwrap_or(&bytes);
    if text.len() > MAX_REJOIN_BYTES * 2
        || !text.len().is_multiple_of(2)
        || !text.starts_with(b"524a4e420001")
    {
        return Err(BAD.into());
    }
    let digit = |byte| match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        _ => Err(BAD),
    };
    let package = text
        .as_chunks::<2>()
        .0
        .iter()
        .map(|&[a, b]| Ok(digit(a)? << 4 | digit(b)?))
        .collect::<Result<Vec<_>, &str>>()?;
    Ok(signing_input_base64(&package))
}

fn guest_selection(args: &mut Args<'_>) -> Result<Value> {
    let grant = args.get("--grant")?;
    nonzero_hex::<32>(grant)?;
    let index: u8 = number(args.get("--index")?)?;
    if index >= 4 {
        return Err(BAD.into());
    }
    Ok(json!({"grant":grant,"index":index}))
}

fn guest_bundle(client: &Client, args: &mut Args<'_>) -> Result<()> {
    let params = guest_selection(args)?;
    let output = args.take("--output");
    args.finish()?;
    let result = client.call("guest.bundle", params)?;
    let bundle = result["bundle"].as_object().ok_or(RESPONSE)?;
    if let Some(path) = output {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)?;
        serde_json::to_writer_pretty(&mut file, bundle)
            .map_err(|error| CliError(error.to_string(), 1))?;
        writeln!(file)?;
        client.output(&json!({"output":path}))
    } else {
        client.output(&result)
    }
}

fn bench_status(client: &Client, args: &mut Args<'_>, id: &str) -> Result<()> {
    nonzero_hex::<4>(id)?;
    args.finish()?;
    let result = client.call("node.bench_status", json!({"run_id":id}))?;
    let measurements = result["measurements"].as_array().ok_or(RESPONSE)?;
    let incomplete = match result["state"].as_str() {
        Some("running") => false,
        Some("failed") => true,
        Some("completed") => {
            measurements.is_empty()
                || measurements.iter().any(|channel| {
                    channel["status"] != "ok"
                        || !channel["rtt_ms"]["p50"].is_number()
                        || !channel["rtt_ms"]["p95"].is_number()
                        || !channel["receive"]["mbps"].is_number()
                })
        }
        _ => return Err(RESPONSE.into()),
    };
    client.output(&result)?;
    if incomplete {
        Err(CliError("BENCH_INCOMPLETE".into(), 5))
    } else {
        Ok(())
    }
}

fn request_params(path: &str) -> Result<Value> {
    let bytes = read_bounded(Path::new(path), REQUEST_LIMIT)?;
    let Unique(params) = serde_json::from_slice(&bytes).map_err(|_| BAD)?;
    if !params.is_object() {
        return Err(BAD.into());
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
