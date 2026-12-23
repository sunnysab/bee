//! 统一 Peering 本地控制材料的持久化：签发委托、发现入口和会合配置。
//!
//! 只恢复仍通过当前治理、有效期、权限和撤销水位验证的材料；活动会话和临时凭据
//! 不写入磁盘，重启后重新建立。

use crate::Node;
use base64::{Engine as _, engine::general_purpose::STANDARD};
use bee_core::{
    Error, Result, encoding,
    peering::authorization::{PeeringAccessCredential, PeeringIssuerDelegation, PeeringRelationId},
};
use serde::{Deserialize, Serialize};
use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    net::SocketAddr,
    path::{Path, PathBuf},
};

const CONTROL_VERSION: u8 = 1;
const CONTROL_MAX_BYTES: usize = 1024 * 1024;

#[derive(Default, Serialize, Deserialize)]
struct PeeringControlFile {
    version: u8,
    #[serde(default)]
    delegations: Vec<String>,
    #[serde(default)]
    bootstrap: Vec<BootstrapEntry>,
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
        let file = match File::open(path) {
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
                let _ = self.peering_set_bootstrap_endpoint(relation, socket, endpoint, wall);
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
        let Some(path) = &self.peering.enforcement.control_path else {
            return Ok(());
        };
        let enforcement = &self.peering.enforcement;
        let mut store = PeeringControlFile {
            version: CONTROL_VERSION,
            ..PeeringControlFile::default()
        };
        for delegation in enforcement.issuer_delegations.values() {
            store.delegations.push(STANDARD.encode(delegation.encode()));
        }
        for (relation, entries) in &enforcement.directory_endpoints {
            for (socket, endpoint) in entries {
                store.bootstrap.push(BootstrapEntry {
                    relation: encoding::hex(&relation.bytes()),
                    socket: u64::try_from(*socket).map_err(|_| Error::Invalid("PEERING_CONTROL_SOCKET"))?,
                    endpoint: endpoint.to_string(),
                });
            }
        }
        for (relation, socket, endpoint, key) in enforcement.privacy.rendezvous_snapshot() {
            store.rendezvous.push(RendezvousEntry {
                relation: encoding::hex(&relation.bytes()),
                socket: u64::try_from(socket).map_err(|_| Error::Invalid("PEERING_CONTROL_SOCKET"))?,
                endpoint: endpoint.to_string(),
                key: encoding::hex(&key),
            });
        }
        for credential in enforcement.credentials.values() {
            store.credentials.push(STANDARD.encode(credential.encode()?));
        }
        let bytes = serde_json::to_vec(&store).map_err(|_| Error::Invalid("PEERING_CONTROL_ENCODE"))?;
        if bytes.len() > CONTROL_MAX_BYTES {
            return Err(Error::Invalid("PEERING_CONTROL_TOO_LARGE"));
        }
        write_control(path, &bytes)
    }
}

fn write_control(path: &Path, bytes: &[u8]) -> Result<()> {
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
        sync_directory(parent)?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temp);
    }
    result
}

fn sync_directory(path: &Path) -> Result<()> {
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
        OpenOptions::new()
            .write(true)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
            .open(path)?
            .sync_all()?;
    }
    #[cfg(not(windows))]
    File::open(path)?.sync_all()?;
    Ok(())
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
        node.peering.enforcement.directory_endpoints.clear();
        node.peering.enforcement.privacy.rendezvous_controls.clear();
        node.peering.enforcement.credentials.clear();
        node.attach_peering_control_file(&path, WALL).unwrap();
        assert_eq!(node.peering_issuer_delegation(relation), Some(&delegation));
        assert!(node.peering.enforcement.credentials.contains_key(&digest));
        assert_eq!(
            node.peering.enforcement.directory_endpoints.get(&relation),
            Some(&vec![(0, bootstrap), (0, second_bootstrap)])
        );
        assert_eq!(
            node.peering.enforcement.privacy.rendezvous_snapshot(),
            vec![(relation, 0, service, key)]
        );
    }
}
