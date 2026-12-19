//! 跨网成员凭据的单写入者签发协调器。

use super::{State, grant::Occupancy};
use crate::RpcFailure;
use crate::{
    Error, NetworkId, NodeId, Result,
    identity::Identity,
    management::{self, PeeringObservationKey, PeeringObservationStore, PeeringVersion},
    membership::Ticket,
    peering::{MemberGrant, NetworkPairId, Withdrawal, WithdrawalTarget},
};
use std::{
    collections::BTreeMap,
    io::{Read, Write},
    path::{Path, PathBuf},
};

const BAD: Error = Error::Decode(crate::DecodeError::InvalidValue {
    field: "peering issuer store",
    reason: "malformed or inconsistent record",
});
const MAX_REVOCATIONS: usize = 4096;
const MAX_IMAGE: usize = 1024 * 1024;
const ROW: usize = 32 + 1 + 32 + 8 + 8;

/// 网络、拒绝记录容量及首次初始化许可。仅确认从未签发时允许初始化缺失文件。
#[derive(Clone, Copy)]
pub struct Limits {
    pub network: NetworkId,
    pub max_revocations: usize,
    pub initialize: bool,
}

/// 精确网络对和撤销对象。查询成员对象时也会检查整对撤销。
#[derive(Clone, Copy, Debug)]
pub struct RevocationTarget {
    pub pair: NetworkPairId,
    pub target: WithdrawalTarget,
}

/// 已确认的签发输入快照；调用方负责核实签发委派和视图新鲜度。
pub struct GrantRequest<'a> {
    pub ipam: &'a State,
    pub governance: &'a management::State,
    pub ticket: &'a Ticket,
    pub ticket_authorities: &'a [[u8; 32]],
    pub observations: &'a PeeringObservationStore,
    pub observation_key: PeeringObservationKey,
    pub gateway: NodeId,
    /// 由已核验声明的两个根公钥派生，撤销记录以此作用域为准。
    pub pair: NetworkPairId,
    pub grant: MemberGrant,
    pub signer: &'a Identity,
    pub wall: u64,
}

pub type SignedGrant = MemberGrant;
type Key = ([u8; 32], u8, [u8; 32]);

/// 单实例串行检查、持久化和签名；调用方必须保证治理视图和 IPAM 分配与本次签发一致，
/// 本类型不提供跨模块锁。路径也必须由单一活跃实例独占，且不能回退或丢失。
/// 持久化结果不确定时保留内存占用，拒绝后续签发；恢复前须确认最新持久状态。
pub struct GrantIssuer {
    path: PathBuf,
    limits: Limits,
    occupancy: Occupancy,
    sequence: u64,
    revocations: BTreeMap<Key, (u64, u64)>,
    failed: bool,
}

fn key(target: RevocationTarget) -> Result<Key> {
    let pair = target.pair.bytes();
    let (tag, id) = match target.target {
        WithdrawalTarget::Gateway(id) => (1, id),
        WithdrawalTarget::Issuer(id) => (2, id),
        WithdrawalTarget::Pair => (3, [0; 32]),
    };
    if pair == [0; 32] || (tag != 3 && id == [0; 32]) {
        return Err(BAD);
    }
    Ok((pair, tag, id))
}

impl GrantIssuer {
    pub fn open(path: &Path, limits: Limits) -> Result<Self> {
        if limits.max_revocations == 0 || limits.max_revocations > MAX_REVOCATIONS {
            return Err(Error::Decode(crate::DecodeError::InvalidValue {
                field: "peering issuer limits",
                reason: "revocation capacity outside permitted range",
            }));
        }
        let mut bytes = Vec::new();
        match std::fs::File::open(path) {
            Ok(file) => {
                file.take((MAX_IMAGE + 1) as u64).read_to_end(&mut bytes)?;
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound && limits.initialize => {
                let issuer = Self {
                    path: path.to_owned(),
                    limits,
                    occupancy: Occupancy::new(limits.network)?,
                    sequence: 0,
                    revocations: BTreeMap::new(),
                    failed: false,
                };
                // create_new 防止初始化覆盖现有状态。
                let image = issuer.image(&issuer.occupancy.encode());
                let mut file = std::fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(path)?;
                file.write_all(&image)?;
                file.sync_all()?;
                crate::sync_directory(parent(path))?;
                return Ok(issuer);
            }
            Err(e) => return Err(e.into()),
        }
        if bytes.len() < 4 + 4 + 8 + 2 + 32 || bytes.len() > MAX_IMAGE || &bytes[..4] != b"PGI2" {
            return Err(BAD);
        }
        let end = bytes.len() - 32;
        if blake3::hash(&bytes[..end]).as_bytes() != &bytes[end..] {
            return Err(BAD);
        }
        let len = u32::from_be_bytes(bytes[4..8].try_into().map_err(|_| BAD)?) as usize;
        let pos = 8usize.checked_add(len).ok_or(BAD)?;
        if pos.checked_add(10).is_none_or(|n| n > end) {
            return Err(BAD);
        }
        let occupancy = Occupancy::decode(&bytes[8..pos], limits.network)?;
        let sequence = u64::from_be_bytes(bytes[pos..pos + 8].try_into().map_err(|_| BAD)?);
        let pos = pos + 8;
        let count = u16::from_be_bytes(bytes[pos..pos + 2].try_into().map_err(|_| BAD)?) as usize;
        if count > limits.max_revocations || pos + 2 + count * ROW != end {
            return Err(BAD);
        }
        let mut revocations = BTreeMap::new();
        let mut last = None;
        for row in bytes[pos + 2..end].as_chunks::<ROW>().0 {
            let pair = row[..32].try_into().map_err(|_| BAD)?;
            let tag = row[32];
            let id = row[33..65].try_into().map_err(|_| BAD)?;
            let generation = u64::from_be_bytes(row[65..73].try_into().map_err(|_| BAD)?);
            let sequence = u64::from_be_bytes(row[73..81].try_into().map_err(|_| BAD)?);
            let k = (pair, tag, id);
            if pair == [0; 32]
                || !(1..=3).contains(&tag)
                || (tag == 3) != (id == [0; 32])
                || generation == 0
                || sequence == 0
                || last.is_some_and(|old| old >= k)
            {
                return Err(BAD);
            }
            revocations.insert(k, (generation, sequence));
            last = Some(k);
        }
        Ok(Self {
            path: path.to_owned(),
            limits,
            occupancy,
            sequence,
            revocations,
            failed: false,
        })
    }

    /// 序号与占用同一次持久化，所有成员和网络对共用严格递增的签发序列。
    pub fn next_sequence(&self) -> Result<u64> {
        self.sequence
            .checked_add(1)
            .ok_or(Error::Rpc(RpcFailure::PeeringSequenceExhausted))
    }

    /// 治理和 IPAM 共用该只读视图；即使签发存储停写，已有占用仍有效。
    pub fn occupancy(&self) -> &Occupancy {
        &self.occupancy
    }

    pub fn issue(&mut self, request: GrantRequest<'_>) -> Result<SignedGrant> {
        if self.failed {
            return Err(Error::Rpc(RpcFailure::PeeringIssuerUnavailable));
        }
        let GrantRequest {
            ipam,
            governance,
            ticket,
            ticket_authorities,
            observations,
            observation_key,
            gateway,
            pair,
            grant,
            signer,
            wall,
        } = request;
        ticket.verify(self.limits.network, ticket_authorities, wall)?;
        let claims = &ticket.claims;
        if claims.revoked
            || !claims.relay
            || !claims.data
            || claims.subject != grant.subject
            || claims.revision != grant.ticket_revision
            || grant.expires > claims.expires
            || grant.publisher != self.limits.network
            || grant.not_before > wall
            || grant.not_before < claims.not_before
            || grant.expires <= wall
            || grant.issuer != signer.public()
        {
            return Err(Error::Rpc(RpcFailure::PeeringTicketDenied));
        }
        if grant.addresses.len() != 1 {
            return Err(Error::Decode(crate::DecodeError::length(
                "peering grant addresses",
                1,
                grant.addresses.len(),
            )));
        }
        let address = grant.addresses[0];
        let member = grant.node_id();
        let current_member = governance
            .member(&member, wall)
            .ok_or(Error::Rpc(RpcFailure::PeeringMemberInactive))?;
        if !current_member.data || !current_member.relay || current_member.expires < grant.expires {
            return Err(Error::Rpc(RpcFailure::PeeringMemberInactive));
        }
        let slot = ipam
            .owner_slot_at(address.address, governance, wall)
            .filter(|slot| {
                slot.claim.node == member && slot.claim.kind != super::AddressClaimKind::Guest
            })
            .ok_or(Error::Ipam(crate::IpamError::ClaimConflict))?;
        if slot.claim.generation != address.generation || slot.claim.valid_until != address.expires
        {
            return Err(Error::Ipam(crate::IpamError::StaleGeneration));
        }
        if pair.bytes() == [0; 32]
            || observation_key.publisher != grant.publisher
            || observation_key.recipient != grant.recipient
            || observation_key.direction != grant.purpose
            || observation_key.scope != grant.audience
            || !observations.permits(observation_key, governance)
            || observations.highest_seen(observation_key)
                != Some((
                    PeeringVersion {
                        generation: grant.generation,
                        version: grant.version,
                    },
                    grant.declaration,
                    false,
                ))
        {
            return Err(Error::Rpc(RpcFailure::PeeringDenied));
        }
        for target in [
            WithdrawalTarget::Pair,
            WithdrawalTarget::Gateway(gateway),
            WithdrawalTarget::Issuer(signer.public()),
        ] {
            if self.is_revoked(RevocationTarget { pair, target }, grant.generation)? {
                return Err(Error::Rpc(RpcFailure::PeeringRevoked));
            }
        }
        if grant.sequence <= self.sequence {
            return Err(Error::Rpc(RpcFailure::PeeringStaleGrant));
        }
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"bee-peering-issuance-v1\0");
        hasher.update(&grant.publisher);
        hasher.update(&grant.recipient);
        hasher.update(&grant.subject);
        hasher.update(&signer.public());
        hasher.update(&grant.sequence.to_be_bytes());
        let id = *hasher.finalize().as_bytes();
        let prefix = self.image_prefix(grant.sequence);
        let path = self.path.clone();
        let mut attempted = false;
        let outcome = self.occupancy.reserve(
            ipam,
            governance,
            member,
            address.address,
            id,
            wall,
            grant.expires,
            |occupancy| {
                attempted = true;
                save(&path, &finish_image(&prefix, occupancy))
            },
        );
        if let Err(e) = outcome {
            // reserve 在完成所有检查后先保留新占用，再尝试写入；任何写入错误都停签。
            if attempted {
                self.failed = true;
            }
            return Err(e);
        }
        self.sequence = grant.sequence;
        grant.sign(signer)
    }

    /// signer 是调用方确认有权发布该撤销的签发者。局部范围缩权按整对象拒绝。
    pub fn revoke(&mut self, withdrawal: &Withdrawal, signer: &Identity) -> Result<()> {
        if self.failed {
            return Err(Error::Rpc(RpcFailure::PeeringIssuerUnavailable));
        }
        let k = key(RevocationTarget {
            pair: withdrawal.pair,
            target: withdrawal.target,
        })?;
        withdrawal.verify_restriction(
            withdrawal.pair,
            withdrawal.target,
            withdrawal.generation,
            0,
            &[signer.public()],
            &withdrawal.scope,
        )?;
        if let Some(&(generation, sequence)) = self.revocations.get(&k) {
            if (withdrawal.generation, withdrawal.sequence) <= (generation, sequence) {
                return Err(Error::Rpc(RpcFailure::PeeringStaleWithdrawal));
            }
        } else if self.revocations.len() >= self.limits.max_revocations {
            return Err(Error::Rpc(RpcFailure::PeeringRevocationCapacity));
        }
        self.revocations
            .insert(k, (withdrawal.generation, withdrawal.sequence));
        if let Err(e) = save(&self.path, &self.image(&self.occupancy.encode())) {
            self.failed = true;
            return Err(e);
        }
        Ok(())
    }

    /// 撤销保守地持续生效；当前接口不提供重新授权，较新代次也不会自动解除。
    pub fn is_revoked(&self, target: RevocationTarget, generation: u64) -> Result<bool> {
        if self.failed {
            return Err(Error::Rpc(RpcFailure::PeeringIssuerUnavailable));
        }
        if generation == 0 {
            return Err(BAD);
        }
        let k = key(target)?;
        Ok([k, (k.0, 3, [0; 32])]
            .iter()
            .any(|key| self.revocations.contains_key(key)))
    }

    fn image_prefix(&self, sequence: u64) -> Vec<u8> {
        let mut rows = sequence.to_be_bytes().to_vec();
        rows.extend((self.revocations.len() as u16).to_be_bytes());
        for ((pair, tag, id), (generation, sequence)) in &self.revocations {
            rows.extend(pair);
            rows.push(*tag);
            rows.extend(id);
            rows.extend(generation.to_be_bytes());
            rows.extend(sequence.to_be_bytes());
        }
        rows
    }
    fn image(&self, occupancy: &[u8]) -> Vec<u8> {
        finish_image(&self.image_prefix(self.sequence), occupancy)
    }
}

fn finish_image(rows: &[u8], occupancy: &[u8]) -> Vec<u8> {
    let mut out = b"PGI2".to_vec();
    out.extend((occupancy.len() as u32).to_be_bytes());
    out.extend(occupancy);
    out.extend(rows);
    out.extend(blake3::hash(&out).as_bytes());
    out
}
fn parent(path: &Path) -> &Path {
    path.parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."))
}
fn save(path: &Path, image: &[u8]) -> Result<()> {
    let directory = parent(path);
    let temp = directory.join(format!(
        ".peering-{:032x}.tmp",
        u128::from_be_bytes(crate::random::<16>()?)
    ));
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&temp)?;
    let result = (|| -> Result<()> {
        file.write_all(image)?;
        file.sync_all()?;
        std::fs::rename(&temp, path)?;
        crate::sync_directory(directory)?;
        Ok(())
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(temp);
    }
    result
}
