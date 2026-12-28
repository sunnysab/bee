//! 保存管理员安装的访问凭据、签发委托、固定入口、关系 DHT 绑定和会合配置。
//!
//! 只恢复仍通过当前治理、有效期、权限和撤销水位验证的材料；活动会话和临时凭据
//! 不写入磁盘，重启后重新建立。

use crate::Node;
use base64::{Engine as _, engine::general_purpose::STANDARD};
use bee_core::{
    Error, Result, encoding,
    management::DhtMode,
    peering::authorization::{PeeringAccessCredential, PeeringIssuerDelegation, PeeringRelationId},
};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    io::{Read, Write},
    net::SocketAddr,
    path::{Path, PathBuf},
};

#[cfg(all(windows, test))]
use std::fs;
#[cfg(not(windows))]
use std::fs::{self, File, OpenOptions};

pub(super) fn valid_key_path(path: &Path) -> bool {
    #[cfg(windows)]
    return bee_local_config::valid_private_path(path);
    #[cfg(not(windows))]
    path.is_absolute()
}

#[cfg(windows)]
pub(super) fn private_file(path: &Path) -> Result<(bee_local_config::ProtectedDir, &std::ffi::OsStr)> {
    if !bee_local_config::valid_private_path(path) {
        return Err(Error::Invalid("PEERING_PRIVATE_PATH"));
    }
    let parent = path.parent().ok_or(Error::Invalid("PEERING_PRIVATE_PATH"))?;
    let name = path.file_name().ok_or(Error::Invalid("PEERING_PRIVATE_PATH"))?;
    Ok((bee_local_config::ProtectedDir::open(parent)?, name))
}

const CONTROL_VERSION: u8 = 4;
const CONTROL_MAX_BYTES: usize = 1024 * 1024;

#[derive(Default, Serialize, Deserialize)]
struct PeeringControlFile {
    version: u8,
    #[serde(default)]
    delegations: Vec<String>,
    #[serde(default)]
    bootstrap: Vec<BootstrapEntry>,
    #[serde(default)]
    dht: Vec<DhtBindingEntry>,
    #[serde(default)]
    rendezvous: Vec<RendezvousEntry>,
    #[serde(default)]
    credentials: Vec<String>,
}

#[derive(Serialize, Deserialize)]
struct BootstrapEntry {
    relation: String,
    socket: u64,
    endpoint: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct DhtBindingEntry {
    relation: String,
    ipv4_socket: Option<usize>,
    ipv6_socket: Option<usize>,
    mode: String,
    key_file: PathBuf,
    key_generation: u64,
    bootstrap: Vec<String>,
}

#[derive(Serialize, Deserialize)]
struct RendezvousEntry {
    relation: String,
    socket: u64,
    endpoint: String,
    key: String,
}

#[cfg(any(target_os = "linux", windows))]
impl Node {
    /// 绑定本地统一 Peering 控制材料文件；启动时只恢复仍有效的条目。
    pub fn attach_peering_control_file(&mut self, path: &Path, wall: u64) -> Result<()> {
        #[cfg(windows)]
        let (directory, name) = private_file(path)?;
        #[cfg(windows)]
        let opened = directory.open_file(name, false);
        #[cfg(unix)]
        let opened = File::open(path);
        let file = match opened {
            Ok(file) => file,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                self.peering.enforcement.control_path = Some(path.to_path_buf());
                return Ok(());
            }
            Err(error) => return Err(error.into()),
        };
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if file.metadata()?.permissions().mode() & 0o777 != 0o600 {
                return Err(Error::Invalid("PEERING_CONTROL_PERMISSIONS"));
            }
        }
        let mut bytes = Vec::new();
        file.take((CONTROL_MAX_BYTES + 1) as u64).read_to_end(&mut bytes)?;
        if bytes.len() > CONTROL_MAX_BYTES {
            return Err(Error::Decode(bee_core::DecodeError::InvalidLength {
                field: "peering control file",
                expected: CONTROL_MAX_BYTES,
                actual: bytes.len(),
            }));
        }
        let store: PeeringControlFile = serde_json::from_slice(&bytes).map_err(|_| {
            Error::Decode(bee_core::DecodeError::InvalidValue {
                field: "peering control file",
                reason: "invalid JSON",
            })
        })?;
        if store.version != CONTROL_VERSION {
            return Err(Error::Invalid("PEERING_CONTROL_VERSION"));
        }

        let previous = self.peering.enforcement.control_path.take();
        let loaded = (|| -> Result<()> {
            let mut dht_bindings = BTreeMap::new();
            for entry in &store.dht {
                let relation = PeeringRelationId::from_bytes(
                    encoding::decode::<32>(&entry.relation).ok_or(Error::Invalid("PEERING_CONTROL_RELATION"))?,
                )?;
                super::endpoints::validate_dht_sockets(entry.ipv4_socket, entry.ipv6_socket)?;
                let mode = match entry.mode.as_str() {
                    "off" => DhtMode::Off,
                    "lookup" => DhtMode::Lookup,
                    "announce" => DhtMode::Announce,
                    _ => return Err(Error::Invalid("PEERING_CONTROL_DHT_MODE")),
                };
                if mode != DhtMode::Off && !valid_key_path(&entry.key_file) {
                    return Err(Error::Invalid("PEERING_CONTROL_KEY_FILE"));
                }
                if mode != DhtMode::Off && entry.key_generation == 0 {
                    return Err(Error::Invalid("PEERING_CONTROL_KEY_GENERATION"));
                }
                super::endpoints::validate_dht_bootstrap(&entry.bootstrap)?;
                let binding = super::endpoints::RelationDhtBinding {
                    ipv4_socket: entry.ipv4_socket,
                    ipv6_socket: entry.ipv6_socket,
                    mode,
                    key_file: entry.key_file.clone(),
                    key_generation: entry.key_generation,
                    bootstrap: entry.bootstrap.clone(),
                };
                if dht_bindings.insert(relation, binding).is_some() {
                    return Err(Error::Invalid("PEERING_CONTROL_DHT_DUPLICATE"));
                }
            }
            for encoded in &store.delegations {
                let bytes = STANDARD.decode(encoded).map_err(|_| {
                    Error::Decode(bee_core::DecodeError::InvalidValue {
                        field: "peering control delegation",
                        reason: "invalid base64",
                    })
                })?;
                let Ok(delegation) = PeeringIssuerDelegation::decode(&bytes) else {
                    continue;
                };
                let _ = self.install_peering_issuer_delegation(&delegation.encode(), wall);
            }
            for entry in &store.bootstrap {
                let relation = PeeringRelationId::from_bytes(
                    encoding::decode::<32>(&entry.relation).ok_or(Error::Invalid("PEERING_CONTROL_RELATION"))?,
                )?;
                let socket = usize::try_from(entry.socket).map_err(|_| Error::Invalid("PEERING_CONTROL_SOCKET"))?;
                let endpoint: SocketAddr = entry
                    .endpoint
                    .parse()
                    .map_err(|_| Error::Invalid("PEERING_CONTROL_ENDPOINT"))?;
                self.peering
                    .enforcement
                    .endpoints
                    .set_fixed(relation, socket, endpoint)?;
            }
            for (relation, binding) in dht_bindings {
                self.peering.enforcement.relation_dht_bindings.insert(relation, binding);
            }
            for entry in &store.rendezvous {
                let relation = PeeringRelationId::from_bytes(
                    encoding::decode::<32>(&entry.relation).ok_or(Error::Invalid("PEERING_CONTROL_RELATION"))?,
                )?;
                let socket = usize::try_from(entry.socket).map_err(|_| Error::Invalid("PEERING_CONTROL_SOCKET"))?;
                let endpoint: SocketAddr = entry
                    .endpoint
                    .parse()
                    .map_err(|_| Error::Invalid("PEERING_CONTROL_ENDPOINT"))?;
                let key = encoding::decode::<32>(&entry.key).ok_or(Error::Invalid("PEERING_CONTROL_KEY"))?;
                let _ = self.privacy_relay_set_rendezvous_endpoint(relation, endpoint, socket, key, wall);
            }
            for encoded in &store.credentials {
                let bytes = STANDARD.decode(encoded).map_err(|_| {
                    Error::Decode(bee_core::DecodeError::InvalidValue {
                        field: "peering control credential",
                        reason: "invalid base64",
                    })
                })?;
                let Ok(credential) = PeeringAccessCredential::decode(&bytes) else {
                    continue;
                };
                let Some((network, root)) = self.management_state().and_then(|state| {
                    state
                        .peering_relation(&credential.relation.bytes())
                        .map(|entry| (entry.relation.remote_network, entry.relation.remote_root))
                }) else {
                    continue;
                };
                let _ = self.install_peering_access_credential(&bytes, network, credential.relation, root, wall);
            }
            Ok(())
        })();
        if let Err(error) = loaded {
            self.peering.enforcement.control_path = previous;
            return Err(error);
        }
        self.peering.enforcement.control_path = Some(path.to_path_buf());
        Ok(())
    }

    pub(crate) fn persist_peering_control(&self) -> Result<()> {
        self.publish_peering_control()?.unwrap_or(Ok(()))
    }

    pub(crate) fn save_peering_settings(&self) -> Option<&'static str> {
        match self.publish_peering_control() {
            Ok(Some(Ok(()))) => None,
            Ok(Some(Err(_))) => Some("CONFIG_DIRECTORY_SYNC_FAILED"),
            Ok(None) => Some("CONFIG_RUNTIME_ONLY"),
            Err(Error::Io(error)) if error.kind() == std::io::ErrorKind::PermissionDenied => {
                Some("CONFIG_PERMISSION_DENIED")
            }
            Err(_) => Some("CONFIG_WRITE_FAILED"),
        }
    }

    // 文件替换成功后，目录同步失败不等于文件没有更新。
    fn publish_peering_control(&self) -> Result<Option<Result<()>>> {
        let Some(path) = &self.peering.enforcement.control_path else {
            return Ok(None);
        };
        let enforcement = &self.peering.enforcement;
        let mut store = PeeringControlFile {
            version: CONTROL_VERSION,
            ..PeeringControlFile::default()
        };
        for delegation in enforcement.issuer_delegations.values() {
            store.delegations.push(STANDARD.encode(delegation.encode()));
        }
        for (relation, socket, endpoint) in enforcement.endpoints.fixed_snapshot() {
            store.bootstrap.push(BootstrapEntry {
                relation: encoding::hex(&relation.bytes()),
                socket: u64::try_from(socket).map_err(|_| Error::Invalid("PEERING_CONTROL_SOCKET"))?,
                endpoint: endpoint.to_string(),
            });
        }
        for (relation, binding) in &enforcement.relation_dht_bindings {
            store.dht.push(DhtBindingEntry {
                relation: encoding::hex(&relation.bytes()),
                ipv4_socket: binding.ipv4_socket,
                ipv6_socket: binding.ipv6_socket,
                mode: match binding.mode {
                    DhtMode::Off => "off",
                    DhtMode::Lookup => "lookup",
                    DhtMode::Announce => "announce",
                }
                .to_owned(),
                key_file: binding.key_file.clone(),
                key_generation: binding.key_generation,
                bootstrap: binding.bootstrap.clone(),
            });
        }
        for (relation, socket, endpoint, key) in enforcement.privacy.rendezvous_snapshot() {
            store.rendezvous.push(RendezvousEntry {
                relation: encoding::hex(&relation.bytes()),
                socket: u64::try_from(socket).map_err(|_| Error::Invalid("PEERING_CONTROL_SOCKET"))?,
                endpoint: endpoint.to_string(),
                key: encoding::hex(&key),
            });
        }
        for digest in &enforcement.persistent_credentials {
            let credential = &enforcement.credentials[digest];
            store.credentials.push(STANDARD.encode(credential.encode()?));
        }
        let bytes = serde_json::to_vec(&store).map_err(|_| Error::Invalid("PEERING_CONTROL_ENCODE"))?;
        if bytes.len() > CONTROL_MAX_BYTES {
            return Err(Error::Invalid("PEERING_CONTROL_TOO_LARGE"));
        }
        write_control(path, &bytes).map(Some)
    }
}

#[cfg(windows)]
fn write_control(path: &Path, bytes: &[u8]) -> Result<Result<()>> {
    let (directory, name) = private_file(path)?;
    let replace = match directory.open_file(name, false) {
        Ok(_) => true,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => false,
        Err(error) => return Err(error.into()),
    };
    let random = bee_core::random::<16>()?;
    let staging = format!(".peering-control-{}.tmp", encoding::hex(&random));
    let staging = std::ffi::OsStr::new(&staging);
    let mut file = directory.create_staging_file(staging)?;
    let result = (|| -> std::io::Result<()> {
        file.write_all(bytes)?;
        file.sync_all()?;
        directory.verify_file(staging, &file)
    })();
    if let Err(error) = result {
        bee_local_config::ProtectedDir::discard(&file)?;
        return Err(error.into());
    }
    drop(file);
    if let Err(error) = directory.publish(staging, name, replace) {
        if let Ok(file) = directory.open_for_rename(staging) {
            let _ = bee_local_config::ProtectedDir::discard(&file);
        }
        return Err(error.into());
    }
    Ok(Ok(()))
}

#[cfg(not(windows))]
fn write_control(path: &Path, bytes: &[u8]) -> Result<Result<()>> {
    let parent = path
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let random = bee_core::random::<16>()?;
    let temp: PathBuf = parent.join(format!(".peering-control-{}.tmp", encoding::hex(&random)));
    let mut options = OpenOptions::new();
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let mut file = options.write(true).create_new(true).open(&temp)?;
    let result = (|| -> Result<()> {
        file.write_all(bytes)?;
        file.sync_all()?;
        fs::rename(&temp, path)?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temp);
    }
    result?;
    Ok(File::open(parent)
        .and_then(|directory| directory.sync_all())
        .map_err(Into::into))
}

#[cfg(all(test, any(target_os = "linux", windows)))]
mod tests {
    use super::*;
    use crate::test_support::TempDir;
    use bee_core::{
        identity::Identity,
        management::{self as gov, Action, Op, OperationClaims, PERMANENT},
        membership::{Ticket, TicketClaims},
        peering::authorization::{
            AccessDirection, AccessRequest, DELEGATION_PURPOSE_DISCOVERY, PROTOCOL_TCP, PeeringAccessCredential,
            PeeringIssuerDelegation,
        },
    };
    use std::sync::Arc;

    const WALL: u64 = crate::peering::test_support::WALL;

    fn ticket(root: &Identity, network: [u8; 6], subject: &Identity) -> Ticket {
        Ticket::sign(
            TicketClaims {
                network,
                subject: subject.public(),
                revision: 1,
                not_before: WALL,
                expires: u64::MAX,
                relay: true,
                data: true,
                revoked: false,
            },
            root,
        )
        .unwrap()
    }

    fn apply_actions(node: &mut Node, root: &Identity, actions: Vec<Action>) {
        let state = Arc::make_mut(&mut node.access_gate.management_view.as_mut().unwrap().state);
        for action in actions {
            let op = Op::signed(
                root,
                OperationClaims {
                    network: state.network(),
                    epoch: state.epoch(),
                    author_seq: state.next_root_sequence().unwrap(),
                    issued: WALL,
                    expires: PERMANENT,
                    capability_proof: gov::OpId::NONE,
                    parents: Vec::new(),
                },
                action,
            )
            .unwrap();
            let commit = state.prepare(op, root, WALL).unwrap();
            state.accept(commit).unwrap();
        }
    }

    #[test]
    fn control_file_restores_delegation_bootstrap_rendezvous_and_credentials() {
        let dir = TempDir::new("bee-peering-control");
        let root = Identity::generate().unwrap();
        let identity = Identity::generate().unwrap();
        let node_ticket = ticket(&root, [1; 6], &identity);
        let mut node =
            crate::peering::test_support::bind_member(dir.path(), identity, &node_ticket, root.public(), "a");
        let remote_root = Identity::generate().unwrap();
        let relation = PeeringRelationId::derive([1; 6], &root.public(), [2; 6], &remote_root.public()).unwrap();
        apply_actions(
            &mut node,
            &root,
            vec![Action::PutPeeringRelation(gov::PeeringRelation {
                remote_network: [2; 6],
                remote_root: remote_root.public(),
                generation: 1,
                not_before: WALL - 1,
                expires: WALL + 300,
                expected_op: gov::OpId::NONE,
                enabled: true,
            })],
        );
        let path = dir.path().join("peering-control");
        node.attach_peering_control_file(&path, WALL).unwrap();
        let delegation = PeeringIssuerDelegation::sign(
            &root,
            [1; 6],
            relation,
            node.identity.public(),
            DELEGATION_PURPOSE_DISCOVERY,
            WALL - 1,
            WALL + 100,
        )
        .unwrap();
        node.install_peering_issuer_delegation(&delegation.encode(), WALL)
            .unwrap();
        let bootstrap = "127.0.0.1:4567".parse().unwrap();
        let second_bootstrap = "127.0.0.1:4568".parse().unwrap();
        node.peering_set_bootstrap_endpoint(relation, 0, bootstrap, WALL)
            .unwrap();
        node.peering_set_bootstrap_endpoint(relation, 0, second_bootstrap, WALL)
            .unwrap();
        let key_file = dir.path().join("relation-discovery.key");
        let dht_bootstrap = vec!["127.0.0.1:5353".to_owned()];
        node.peering
            .enforcement
            .endpoints
            .add_service(relation, 0, "127.0.0.1:4569".parse().unwrap(), 1, WALL + 60, WALL)
            .unwrap();
        assert!(
            node.peering_set_dht_binding(
                relation,
                Some(0),
                Some(1),
                DhtMode::Lookup,
                Some(key_file.clone()),
                Some(7),
                dht_bootstrap.clone(),
                WALL,
            )
            .unwrap()
        );
        let service = "127.0.0.1:5678".parse().unwrap();
        let key = [7u8; 32];
        node.privacy_relay_set_rendezvous_endpoint(relation, service, 0, key, WALL)
            .unwrap();
        let request = AccessRequest {
            relation,
            direction: AccessDirection::LocalToRemote,
            initiator: [0x21; 32],
            target: node.id(),
            initiator_address: "10.2.0.9".parse().unwrap(),
            target_address: "10.1.0.9".parse().unwrap(),
            protocol: PROTOCOL_TCP,
            source_port: 30000,
            destination_port: 8443,
        };
        let credential = PeeringAccessCredential::new(relation, [2; 6], &request, 1, 1, WALL - 1, WALL + 100)
            .unwrap()
            .sign(&remote_root)
            .unwrap();
        let before = fs::read(&path).unwrap();
        node.access_credential_datagram(&credential.encode().unwrap(), WALL)
            .unwrap();
        assert!(
            node.peering
                .enforcement
                .credentials
                .contains_key(&credential.digest().unwrap())
        );
        assert_eq!(fs::read(&path).unwrap(), before);
        node.persist_peering_control().unwrap();
        let snapshot: serde_json::Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        assert!(snapshot["credentials"].as_array().is_none_or(Vec::is_empty));
        node.install_peering_access_credential(
            &credential.encode().unwrap(),
            [2; 6],
            relation,
            remote_root.public(),
            WALL,
        )
        .unwrap();
        let digest = credential.digest().unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
        }

        node.peering.enforcement.issuer_delegations.clear();
        node.peering.enforcement.endpoints.clear();
        node.peering.enforcement.relation_dht_bindings.clear();
        node.peering.enforcement.privacy.rendezvous_controls.clear();
        node.peering.enforcement.credentials.clear();
        node.peering.enforcement.persistent_credentials.clear();
        node.attach_peering_control_file(&path, WALL).unwrap();
        assert_eq!(node.peering_issuer_delegation(relation), Some(&delegation));
        assert!(node.peering.enforcement.credentials.contains_key(&digest));
        assert_eq!(
            node.peering.enforcement.endpoints.fixed(relation),
            vec![(0, bootstrap), (0, second_bootstrap)]
        );
        assert_eq!(
            node.peering.enforcement.endpoints.fixed_snapshot(),
            vec![(relation, 0, bootstrap), (relation, 0, second_bootstrap)]
        );
        assert_eq!(
            node.peering.enforcement.relation_dht_bindings.get(&relation),
            Some(&super::super::endpoints::RelationDhtBinding {
                ipv4_socket: Some(0),
                ipv6_socket: Some(1),
                mode: DhtMode::Lookup,
                key_file,
                key_generation: 7,
                bootstrap: dht_bootstrap,
            })
        );
        assert_eq!(
            node.peering.enforcement.privacy.rendezvous_snapshot(),
            vec![(relation, 0, service, key)]
        );
    }
}
