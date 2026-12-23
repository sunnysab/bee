//! 观察本网导出或对端导入的签名声明，并将批准绑定到已持久化的观察记录。
use super::{Args, Result, bad, client::Client};
use crate::cli::error::CliError;
use crate::cli::peering::{prefix, purpose};
use bee_core::{
    management::{
        Action, MAX_PEERING_OBSERVATIONS_BYTES, PeeringApproval, PeeringObservationKey, PeeringObservationStore,
        PeeringVersion, State, peering_content_digest,
    },
    peering::{
        EXPORT_DECLARATION_MAX_BYTES, ExportDeclaration,
        transit::{TransitExpectation, TransitGrant, TransitScope},
    },
};
use bee_local_config::management_store::Store;
use bee_node::management_rpc::hex;
use serde_json::json;
use std::path::Path;

struct Declaration {
    local: bee_core::NetworkId,
    local_root: [u8; 32],
    key: PeeringObservationKey,
    version: PeeringVersion,
    digest: [u8; 32],
    declaration: ExportDeclaration,
}

impl Declaration {
    fn read(args: &mut Args<'_>) -> Result<Self> {
        let local = crate::cli::decode(args.get("--local-network")?)?;
        let remote = crate::cli::decode(args.get("--remote-network")?)?;
        let (publisher, recipient, root) = match args.take("--local-root") {
            Some(pin) => (local, remote, crate::cli::decode(pin)?),
            None => (remote, local, crate::cli::decode(args.get("--remote-root")?)?),
        };
        let key = PeeringObservationKey {
            publisher,
            recipient,
            direction: purpose(args.get("--purpose")?)?,
            scope: crate::cli::decode(args.get("--audience")?)?,
        };
        key.digest()?;
        let bytes = bee_provision::storage::read_protected(
            Path::new(args.get("--declaration-file")?),
            EXPORT_DECLARATION_MAX_BYTES,
        )?;
        let declaration = ExportDeclaration::decode(&bytes)?;
        if declaration.issuer != root || declaration.publisher_root != root || declaration.direction != key.direction {
            return Err(CliError::precondition("PEERING_ISSUER_NOT_DELEGATED"));
        }
        declaration.verify_for_network(key.publisher, key.recipient, bee_provision::unix_seconds()?)?;
        Ok(Self {
            local,
            local_root: if publisher == local {
                declaration.publisher_root
            } else {
                declaration.recipient_root
            },
            key,
            version: PeeringVersion {
                generation: declaration.generation,
                version: declaration.version,
            },
            digest: peering_content_digest(&bytes),
            declaration,
        })
    }

    fn transit_scope(&self, args: &mut Args<'_>) -> Result<TransitScope> {
        if self.local != self.key.publisher {
            return Err(bad());
        }
        Ok(TransitScope::for_declaration(
            &self.declaration,
            self.key.scope,
            prefix(args.get("--source")?)?,
            prefix(args.get("--destination")?)?,
        )?)
    }

    fn require_current(&self, store: &PeeringObservationStore) -> Result<()> {
        if store.highest_seen(self.key) != Some((self.version, self.digest, false)) {
            return Err(CliError::precondition("PEERING_OBSERVATION_MISMATCH"));
        }
        Ok(())
    }

    fn record(&self, state: &State, out: &Path, initialize: bool, clear: bool) -> Result<PeeringObservationStore> {
        let mut store = if initialize {
            PeeringObservationStore::new()
        } else {
            load(out)?
        };
        if clear {
            self.require_current(&store)?;
            store.clear_denial(self.key, state)?;
        } else {
            let paused = store.observe(self.key, self.version, self.digest, state)?;
            // 同版本异文必须先持久化暂停，再向调用方报告冲突。
            if paused {
                store.save(out)?;
                return Err(bee::Error::Governance(bee::GovernanceError::PeeringVersionConflict).into());
            }
        }
        if initialize {
            bee_provision::storage::publish(out, &store.encode())?;
        } else {
            store.save(out)?;
        }
        Ok(store)
    }
}

fn load(path: &Path) -> Result<PeeringObservationStore> {
    Ok(PeeringObservationStore::decode(
        &bee_provision::storage::read_protected(path, MAX_PEERING_OBSERVATIONS_BYTES)?,
    )?)
}

pub(super) fn observe(connection: crate::cli::endpoint::Connection, args: &mut Args<'_>) -> anyhow::Result<()> {
    let import = Declaration::read(args)?;
    let path = Path::new(args.get("--state-file")?);
    let out = std::path::absolute(args.get("--out")?)?;
    let initialize = args.flag("--initialize");
    let clear = args.flag("--clear-denial");
    args.finish()?;
    // 运行中的成员可能正在提交治理变更，只使用与在线治理头一致的完整状态。
    let (state, _) = Store::open_read_only(path)?;
    let client = Client::connect(connection)?;
    let head = client.rpc.governance().head()?;
    if state.network() != import.local
        || import.local_root != state.root()
        || state.is_unavailable()
        || head.network != state.network()
        || head.digest != state.digest()?
        || head.commit_id != state.head().1
    {
        return Err(CliError::precondition("STALE_VERSION").into());
    }
    let store = import.record(&state, &out, initialize, clear)?;
    let key = import.key.digest()?;
    let declaration = &import.declaration;
    client.output(&json!({
        "import_key": hex(&key), "declaration": hex(&import.digest),
        "generation": declaration.generation, "version": declaration.version,
        "not_before": declaration.not_before, "expires": declaration.expires,
        "credential_issuers": declaration.credential_issuers.iter().map(|id| hex(id)).collect::<Vec<_>>(),
        "sources": declaration.scope.sources.iter().map(ToString::to_string).collect::<Vec<_>>(),
        "destinations": declaration.scope.destinations.iter().map(ToString::to_string).collect::<Vec<_>>(),
        "expected_op": state.peering_approval(&key).map(|entry| entry.op.to_string()),
        "permitted": store.permits(import.key, &state),
    }))
}

pub(super) fn install(
    command: &str,
    connection: crate::cli::endpoint::Connection,
    args: &mut Args<'_>,
) -> anyhow::Result<()> {
    let path = Path::new(args.words.first().copied().ok_or_else(bad)?);
    let bytes = super::read_bounded(
        path,
        if command == "install-issuer-delegation" {
            bee_core::peering::authorization::PEERING_ISSUER_DELEGATION_MAX_BYTES
        } else {
            bee_core::peering::authorization::PEERING_ACCESS_CREDENTIAL_MAX_BYTES
        },
    )?;
    let key = args.take("--key");
    args.finish()?;
    let mut client = Client::connect(connection)?;
    let result = match command {
        "install-access-credential" => client.rpc.peering().install_access_credential(&bytes, key)?,
        "install-revocation" => client.rpc.peering().install_revocation(&bytes, key)?,
        "install-issuer-delegation" => client.rpc.peering().install_issuer_delegation(&bytes, key)?,
        _ => return Err(bad().into()),
    };
    client.json = true;
    client.output_mutation(&Client::value(&result)?)
}

pub(super) fn set_bootstrap_endpoint(
    connection: crate::cli::endpoint::Connection,
    args: &mut Args<'_>,
) -> anyhow::Result<()> {
    let relation =
        crate::cli::decode(args.get("--relation")?).map_err(|error| CliError::invalid_input(super::BAD, error))?;
    let socket = super::number::<u64>(args.get("--bind-socket")?)?;
    let endpoint = args.get("--endpoint")?.parse().map_err(|_| bad())?;
    let key = args.take("--key");
    args.finish()?;
    let mut client = Client::connect(connection)?;
    let result = client
        .rpc
        .peering()
        .set_bootstrap_endpoint(relation, socket, endpoint, key)?;
    client.json = true;
    client.output_mutation(&Client::value(&result)?)
}

pub(super) fn set_rendezvous_endpoint(
    connection: crate::cli::endpoint::Connection,
    args: &mut Args<'_>,
) -> anyhow::Result<()> {
    let relation =
        crate::cli::decode(args.get("--relation")?).map_err(|error| CliError::invalid_input(super::BAD, error))?;
    let socket = super::number::<u64>(args.get("--bind-socket")?)?;
    let endpoint = args.get("--endpoint")?.parse().map_err(|_| bad())?;
    let key = super::read_bounded(Path::new(args.get("--key-file")?), 32)?;
    let key: [u8; 32] = key.try_into().map_err(|_| bad())?;
    let idempotency = args.take("--key");
    args.finish()?;
    let mut client = Client::connect(connection)?;
    let result = client
        .rpc
        .peering()
        .set_rendezvous_endpoint(relation, socket, endpoint, key, idempotency)?;
    client.json = true;
    client.output_mutation(&Client::value(&result)?)
}

pub(super) fn issue(connection: crate::cli::endpoint::Connection, args: &mut Args<'_>) -> anyhow::Result<()> {
    let export = Declaration::read(args)?;
    if export.digest != crate::cli::decode(args.get("--declaration")?)? {
        return Err(CliError::precondition("PEERING_DECLARATION_MISMATCH").into());
    }
    let scope = export.transit_scope(args)?;
    let holder = crate::cli::decode::<32>(args.get("--holder")?)?;
    let revision = super::number::<u64>(args.get("--revision")?)?;
    let output = std::path::absolute(args.get("--out")?)?;
    let key = args.take("--key");
    args.finish()?;
    let client = Client::connect(connection)?;
    if client.rpc.admin_public_key().is_none() || holder == [0; 32] || revision == 0 {
        return Err(bad().into());
    }
    let request = bee::TransitIssueRequest {
        holder,
        audience: scope.audience,
        declaration: scope.declaration,
        source: scope.source,
        destination: scope.destination,
        revision,
    };
    let mut response = client.rpc.peering().transit_issue(&request, key)?;
    let bytes = response
        .grant
        .take()
        .ok_or_else(|| CliError::missing_artifact("grant"))?;
    let grant = TransitGrant::decode(&bytes)?;
    grant.authorize(
        &TransitExpectation {
            issuer: export.local_root,
            scope,
            revision: Some(revision),
            ticket_revision: response.ticket_revision,
        },
        holder,
        scope.peering(),
        scope.source.addr(),
        scope.destination.addr(),
        bee_provision::unix_seconds()?,
    )?;
    bee_provision::storage::publish(&output, &bytes)?;
    client.output_mutation(&Client::value(&response)?)
}

pub(super) fn approval(
    command: &str,
    args: &mut Args<'_>,
    network: bee_core::NetworkId,
    governance_public: [u8; 32],
) -> Result<Action> {
    let import = Declaration::read(args)?;
    let digest = crate::cli::decode(args.get("--declaration")?)?;
    if network != import.local || governance_public != import.local_root || import.digest != digest {
        return Err(CliError::precondition("PEERING_DECLARATION_MISMATCH"));
    }
    let revoke = command == "transit-revoke";
    if !revoke {
        let store = load(Path::new(args.get("--observations-file")?))?;
        import.require_current(&store)?;
    }
    let expected_op = args
        .take("--expected-op")
        .map(str::parse::<bee_core::management::OpId>)
        .transpose()?
        .unwrap_or(bee_core::management::OpId::NONE);
    if matches!(command, "transit-approve" | "transit-revoke") {
        if revoke && expected_op == bee_core::management::OpId::NONE {
            return Err(bad());
        }
        let scope = import.transit_scope(args)?;
        let revision = super::number(args.get("--revision")?)?;
        return Ok(Action::PeeringApproval(scope.approval(
            revision,
            expected_op,
            !revoke,
        )?));
    }
    Ok(Action::PeeringApproval(PeeringApproval {
        import_key: import.key.digest()?,
        generation: import.version.generation,
        version: import.version.version,
        digest,
        // 批准完整声明中的原始范围，无独立的本地范围正文。
        limits: digest,
        expected_op,
        enabled: true,
    }))
}

/// 构造中继批准的治理操作；两侧分别以自己的网络调用同一命令。
pub(super) fn relay(command: &str, args: &mut Args<'_>, local_network: bee_core::NetworkId) -> Result<Action> {
    let remote_network = crate::cli::decode(args.get("--remote-network")?)?;
    let remote_root: [u8; 32] = crate::cli::decode(args.get("--remote-root")?)?;
    let relay: bee_core::NodeId = crate::cli::decode(args.get("--relay")?)?;
    let mut nodes = args
        .get("--nodes")?
        .split(',')
        .map(|value| crate::cli::decode::<32>(value).map_err(CliError::from))
        .collect::<Result<Vec<_>>>()?;
    nodes.sort_unstable();
    nodes.dedup();
    let expected_op = args
        .take("--expected-op")
        .map(str::parse::<bee_core::management::OpId>)
        .transpose()?
        .unwrap_or(bee_core::management::OpId::NONE);
    let revoke = command == "relay-revoke";
    if revoke && expected_op == bee_core::management::OpId::NONE {
        return Err(bad());
    }
    let valid_until = if revoke {
        bee_core::management::PERMANENT
    } else {
        let seconds = super::number::<u64>(args.get("--valid-seconds")?)?;
        bee_provision::unix_seconds()?.checked_add(seconds).ok_or_else(bad)?
    };
    args.finish()?;
    if remote_network == local_network {
        return Err(CliError::precondition("PEERING_SAME_NETWORK"));
    }
    Ok(Action::PeeringRelay(bee_core::management::PeeringRelay {
        remote_network,
        remote_root,
        relay,
        nodes,
        valid_until,
        expected_op,
        enabled: !revoke,
    }))
}

/// 读取节点状态中的统一跨网事实，按关系过滤并显示缺失原因。
pub(super) fn status(connection: crate::cli::endpoint::Connection, args: &mut Args<'_>) -> anyhow::Result<()> {
    let relation = args
        .take("--relation")
        .map(|value| {
            let bytes: [u8; 32] = crate::cli::decode(value).map_err(|_| bad())?;
            Ok::<_, CliError>(hex(&bytes))
        })
        .transpose()?;
    let target = args
        .take("--target")
        .map(|value| value.parse::<std::net::IpAddr>().map_err(|_| bad()))
        .transpose()?;
    let json = connection.json;
    let client = connection.connect()?;
    args.finish()?;
    let status = client.status_at(target)?;
    let peering = status.peering.as_ref();
    let mut relations = peering
        .map(|value| serde_json::to_value(&value.relations).map_err(|_| CliError::bad_response()))
        .transpose()?
        .and_then(|value| value.as_array().cloned())
        .unwrap_or_default();
    if let Some(relation) = relation {
        relations.retain(|entry| entry.get("relation").and_then(serde_json::Value::as_str) == Some(relation.as_str()));
    }
    let configured = peering.is_some_and(|value| value.configured);
    let value = json!({"configured": configured, "relations": relations});
    if json {
        crate::cli::output::write(&value, true)?;
        return Ok(());
    }
    let mut out = std::io::stdout().lock();
    use std::io::Write;
    if relations.is_empty() {
        writeln!(out, "跨网关系  无")?;
        return Ok(());
    }
    for relation in &relations {
        let get = |key: &str| relation.get(key);
        let text = |key: &str| get(key).and_then(serde_json::Value::as_str).unwrap_or("-");
        let purpose = |key: &str| {
            get(key)
                .and_then(|value| value.get("state"))
                .and_then(serde_json::Value::as_str)
                .unwrap_or("-")
        };
        let number = |key: &str| get(key).and_then(serde_json::Value::as_u64).unwrap_or(0);
        let flag = |key: &str| get(key).and_then(serde_json::Value::as_bool).unwrap_or(false);
        writeln!(
            out,
            "跨网关系  {} 活跃={} 已选路径={} 已转发={}帧/{} 目标交付={}",
            text("relation"),
            if flag("active") { "是" } else { "否" },
            if flag("selected_path") { "是" } else { "否" },
            number("forwarded_frames"),
            number("forwarded_bytes"),
            get("target_delivered")
                .and_then(serde_json::Value::as_u64)
                .map_or_else(|| "未知".to_owned(), |value| value.to_string()),
        )?;
        writeln!(
            out,
            "  用途  发现={} 访问={} 中继={} 资源={}",
            purpose("discovery"),
            purpose("access"),
            purpose("relay"),
            purpose("resources"),
        )?;
        writeln!(
            out,
            "  材料  本网成员凭据={} 对端访问凭据={} 目录={} 远端成员={} 候选={}",
            if flag("local_member_credential") { "有" } else { "无" },
            number("peer_access_credentials"),
            if flag("has_directory") { "有" } else { "无" },
            number("remote_members"),
            number("peer_candidates"),
        )?;
        writeln!(
            out,
            "  路径  关系会话={} 隐私会话={} 网关会话={} 转发路由={} 就绪路径={} 活跃流={}",
            number("relation_sessions"),
            number("privacy_member_sessions"),
            number("gateway_sessions"),
            number("forward_routes"),
            number("ready_paths"),
            number("active_flows"),
        )?;
        let missing = get("missing")
            .and_then(serde_json::Value::as_array)
            .map(|items| {
                items
                    .iter()
                    .filter_map(serde_json::Value::as_str)
                    .collect::<Vec<_>>()
                    .join(",")
            })
            .unwrap_or_default();
        if !missing.is_empty() {
            writeln!(out, "  缺失  {missing}")?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use bee_core::{
        identity::Identity,
        peering::{AddressScope, GrantPurpose},
    };
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn observation_preserves_denial_and_persists_conflict_before_refusing_approval() {
        let root = Identity::generate().unwrap();
        let state = State::new([2; 6], Identity::generate().unwrap().public(), 1).unwrap();
        let dir = std::env::temp_dir().join(format!("bee-observe-{}", hex(&bee_core::random::<16>().unwrap())));
        std::fs::create_dir(&dir).unwrap();
        let out = dir.join("observations");
        let file = dir.join("declaration");
        let declaration = ExportDeclaration {
            publisher: [1; 6],
            publisher_root: root.public(),
            recipient: state.network(),
            recipient_root: state.root(),
            version: 2,
            generation: 1,
            issuer: root.public(),
            credential_issuers: vec![root.public()],
            direction: GrantPurpose::PublisherToRecipient,
            not_before: 1,
            expires: u64::MAX,
            scope: AddressScope {
                sources: vec![prefix("10.1.0.0/24").unwrap()],
                destinations: vec![prefix("10.2.0.0/24").unwrap()],
            },
            gateways: vec![],
            signature: [0; 64],
        }
        .sign(&root)
        .unwrap();
        let bytes = declaration.encode().unwrap();
        bee_provision::storage::publish(&file, &bytes).unwrap();
        let args = [
            "--remote-root",
            &hex(&root.public()),
            "--local-network",
            &hex(&state.network()),
            "--remote-network",
            &hex(&declaration.publisher),
            "--audience",
            &"03".repeat(32),
            "--declaration-file",
            file.to_str().unwrap(),
            "--purpose",
            "publisher-to-recipient",
            "--observations-file",
            out.to_str().unwrap(),
            "--declaration",
            &hex(&peering_content_digest(&bytes)),
        ]
        .map(str::to_owned);
        let parse = |command: &str, args: &[String]| {
            crate::cli::peering::command()
                .try_get_matches_from(
                    ["peering", command, "--signer", "identity"]
                        .into_iter()
                        .chain(args.iter().map(String::as_str)),
                )
                .unwrap()
        };
        let input = parse("approve", &args);
        let read_args = || Args::from_matches(input.subcommand().unwrap().1);
        let mut import = Declaration::read(&mut read_args()).unwrap();
        assert!(import.record(&state, &out, false, false).is_err());
        let mut store = import.record(&state, &out, true, false).unwrap();
        assert!(import.record(&state, &out, true, false).is_err());
        assert!(approval("approve", &mut read_args(), state.network(), root.public()).is_err());
        let Action::PeeringApproval(action) =
            approval("approve", &mut read_args(), state.network(), state.root()).unwrap()
        else {
            panic!()
        };
        assert_eq!(action.import_key, import.key.digest().unwrap());
        assert_eq!(action.digest, import.digest);
        assert_eq!((action.generation, action.version), (1, 2));
        let mut export_args = args.clone();
        export_args[0] = "--local-root".into();
        export_args.swap(3, 5);
        let export_input = parse("approve", &export_args);
        let export = || Args::from_matches(export_input.subcommand().unwrap().1);
        assert_eq!(
            approval("approve", &mut export(), declaration.publisher, root.public()).unwrap(),
            Action::PeeringApproval(action)
        );
        assert!(approval("approve", &mut export(), state.network(), state.root()).is_err());
        let mut scoped = export_args.to_vec();
        scoped.extend(
            [
                "--source",
                "10.1.0.1/32",
                "--destination",
                "10.2.0.1/32",
                "--revision",
                "1",
            ]
            .map(str::to_owned),
        );
        let scoped_input = parse("transit-approve", &scoped);
        let scoped_args = || {
            let mut args = Args::from_matches(scoped_input.subcommand().unwrap().1);
            args.take("--signer");
            args
        };
        let mut args = scoped_args();
        let Action::PeeringApproval(allowed) =
            approval("transit-approve", &mut args, declaration.publisher, root.public()).unwrap()
        else {
            panic!()
        };
        args.finish().unwrap();
        assert_ne!(allowed.import_key, import.key.digest().unwrap());
        assert!(allowed.enabled);
        assert!(
            approval(
                "transit-revoke",
                &mut scoped_args(),
                declaration.publisher,
                root.public()
            )
            .is_err()
        );
        let mut args = scoped_args();
        args.take("--observations-file");
        let previous = "ab".repeat(32);
        args.options.insert("--expected-op", &previous);
        let Action::PeeringApproval(revoked) =
            approval("transit-revoke", &mut args, declaration.publisher, root.public()).unwrap()
        else {
            panic!()
        };
        assert!(!revoked.enabled);
        assert_eq!(revoked.import_key, allowed.import_key);
        assert_eq!(revoked.expected_op.as_bytes(), &[0xab; 32]);

        store.deny(import.key, &state).unwrap();
        store.save(&out).unwrap();
        let same = import.record(&state, &out, false, false).unwrap();
        assert_eq!(same.encode(), store.encode());
        assert!(import.record(&state, &out, false, true).is_err());
        import.version.version = 1;
        assert!(import.record(&state, &out, false, false).is_err());
        assert_eq!(load(&out).unwrap().encode(), store.encode());
        import.version.version = 2;
        import.digest[0] ^= 1;
        assert!(import.record(&state, &out, false, false).is_err());
        assert!(load(&out).unwrap().highest_seen(import.key).unwrap().2);
        assert!(approval("approve", &mut read_args(), state.network(), state.root()).is_err());
        assert_eq!(out.metadata().unwrap().permissions().mode() & 0o777, 0o600);
        std::fs::remove_dir_all(dir).unwrap();
    }
}
