//! 观察本网导出或对端导入的签名声明，并将批准绑定到已持久化的观察记录。
use super::{Args, BAD, Result, client::Client};
use crate::{cli::peering::purpose, provision};
use bee_core::{
    management::{
        Action, MAX_PEERING_OBSERVATIONS_BYTES, PeeringApproval, PeeringObservationKey,
        PeeringObservationStore, PeeringVersion, State, peering_content_digest,
    },
    peering::{EXPORT_DECLARATION_MAX_BYTES, ExportDeclaration},
};
use bee_node::{management::store::Store, management_rpc::hex};
use serde_json::{Value, json};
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
        let local = provision::decode(args.get("--local-network")?)?;
        let remote = provision::decode(args.get("--remote-network")?)?;
        let (publisher, recipient, root) = match args.take("--local-root") {
            Some(pin) => (local, remote, provision::decode(pin)?),
            None => (
                remote,
                local,
                provision::decode(args.get("--remote-root")?)?,
            ),
        };
        let key = PeeringObservationKey {
            publisher,
            recipient,
            direction: purpose(args.get("--purpose")?)?,
            scope: provision::decode(args.get("--audience")?)?,
        };
        key.digest()?;
        let bytes = provision::read_protected(
            Path::new(args.get("--declaration-file")?),
            EXPORT_DECLARATION_MAX_BYTES,
        )?;
        let declaration = ExportDeclaration::decode(&bytes)?;
        if declaration.issuer != root
            || declaration.publisher_root != root
            || declaration.direction != key.direction
        {
            return Err("PEERING_ISSUER_NOT_DELEGATED".into());
        }
        declaration.verify_for_network(key.publisher, key.recipient, provision::wall()?)?;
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

    fn require_current(&self, store: &PeeringObservationStore) -> Result<()> {
        if store.highest_seen(self.key) != Some((self.version, self.digest, false)) {
            return Err("PEERING_OBSERVATION_MISMATCH".into());
        }
        Ok(())
    }

    fn record(
        &self,
        state: &State,
        out: &Path,
        initialize: bool,
        clear: bool,
    ) -> Result<PeeringObservationStore> {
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
                return Err("PEERING_VERSION_CONFLICT".into());
            }
        }
        if initialize {
            provision::publish(out, &store.encode(), "bee-peering")?;
        } else {
            store.save(out)?;
        }
        Ok(store)
    }
}

fn load(path: &Path) -> Result<PeeringObservationStore> {
    Ok(PeeringObservationStore::decode(
        &provision::read_protected(path, MAX_PEERING_OBSERVATIONS_BYTES)?,
    )?)
}

pub(super) fn observe(client: &Client, args: &mut Args<'_>) -> Result<()> {
    let import = Declaration::read(args)?;
    let path = Path::new(args.get("--state-file")?);
    let out = std::path::absolute(args.get("--out")?)?;
    let initialize = args.flag("--initialize");
    let clear = args.flag("--clear-denial");
    args.finish()?;
    if initialize && clear {
        return Err(BAD.into());
    }
    // 运行中的成员可能正在提交治理变更，只使用与在线治理头一致的完整状态。
    let (state, _) = Store::open_read_only(path)?;
    let head = client.call("management.head", json!({}))?;
    if state.network() != import.local
        || import.local_root != state.root()
        || state.is_unavailable()
        || head["network"] != hex(&state.network())
        || head["digest"] != hex(&state.digest()?)
        || head["commit_id"] != hex(&state.head().1)
    {
        return Err("STALE_VERSION".into());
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
        "expected_op": state.peering_approval(&key).map(|entry| hex(&entry.op)),
        "permitted": store.permits(import.key, &state),
    }))
}

pub(super) fn approve(args: &mut Args<'_>, head: &Value) -> Result<Action> {
    let import = Declaration::read(args)?;
    let digest = provision::decode(args.get("--declaration")?)?;
    if head["network"] != hex(&import.local)
        || head["governance_public"] != hex(&import.local_root)
        || import.digest != digest
    {
        return Err("PEERING_DECLARATION_MISMATCH".into());
    }
    let store = load(Path::new(args.get("--observations-file")?))?;
    import.require_current(&store)?;
    let expected_op = args
        .take("--expected-op")
        .map(provision::decode)
        .transpose()?
        .unwrap_or_default();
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
        let dir = std::env::temp_dir().join(format!(
            "bee-observe-{}",
            hex(&bee_core::random::<16>().unwrap())
        ));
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
            scope: AddressScope::default(),
            gateways: vec![],
            signature: [0; 64],
        }
        .sign(&root)
        .unwrap();
        let bytes = declaration.encode().unwrap();
        provision::publish(&file, &bytes, "bee-test").unwrap();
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
        let read_args = || Args::parse(&args).unwrap().1;
        let head =
            json!({"network": hex(&state.network()), "governance_public": hex(&state.root())});
        let mut import = Declaration::read(&mut read_args()).unwrap();
        assert!(import.record(&state, &out, false, false).is_err());
        let mut store = import.record(&state, &out, true, false).unwrap();
        assert!(import.record(&state, &out, true, false).is_err());
        let other_root =
            json!({"network": hex(&state.network()), "governance_public": hex(&root.public())});
        assert!(approve(&mut read_args(), &other_root).is_err());
        let Action::PeeringApproval(action) = approve(&mut read_args(), &head).unwrap() else {
            panic!()
        };
        assert_eq!(action.import_key, import.key.digest().unwrap());
        assert_eq!(action.digest, import.digest);
        assert_eq!((action.generation, action.version), (1, 2));
        let mut export_args = args.clone();
        export_args[0] = "--local-root".into();
        export_args.swap(3, 5);
        let export = || Args::parse(&export_args).unwrap().1;
        let local_head = json!({"network": hex(&declaration.publisher), "governance_public": hex(&root.public())});
        assert_eq!(
            approve(&mut export(), &local_head).unwrap(),
            Action::PeeringApproval(action)
        );
        assert!(approve(&mut export(), &head).is_err());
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
        assert!(approve(&mut read_args(), &head).is_err());
        assert_eq!(out.metadata().unwrap().permissions().mode() & 0o777, 0o600);
        std::fs::remove_dir_all(dir).unwrap();
    }
}
