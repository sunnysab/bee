//! 跨网签发占用索引。
//!
//! 此索引本身不签名，也不拦截分布式 IPAM 或治理提交。集成方必须以同一权威
//! 串行化签发、治理地址释放及所有 IPAM 分配，并在签名前完成持久化。无法保证
//! 这些条件时必须停签。`new` 仅用于确认从未签发过凭据的网络；丢失镜像时不得
//! 新建空索引。调用方必须使用可信墙钟，并在重启时读取最近一次成功提交的镜像。

use super::State;
use crate::RpcFailure;
use crate::management::{self, RealmId};
use crate::{Error, NetworkId, NodeId, Result};
use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

const MAGIC: &[u8; 4] = b"PGA1";
const MAX_ISSUANCES: usize = 4096;
const RECORD_LEN: usize = 16 + 1 + 16 + 32 + 32 + 8;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Issuance {
    realm: RealmId,
    address: IpAddr,
    member: NodeId,
    expires: u64,
}

/// 单网络权威签发点的持久占用。每个未过期签发序号保留主体、地址和到期时间；
/// 同一 `(realm, IP)` 的占用截止时间是所有相关签发到期时间的最大值。
#[derive(Clone, Debug)]
pub struct Occupancy {
    network: NetworkId,
    wall: u64,
    issuances: BTreeMap<[u8; 32], Issuance>,
}

impl Occupancy {
    /// 仅适用于能证明此前没有跨网签发的新网络。
    pub fn new(network: NetworkId) -> Result<Self> {
        if network == [0; 6] {
            return Err(Error::Decode(crate::DecodeError::ZeroField {
                field: "peering network",
            }));
        }
        Ok(Self {
            network,
            wall: 0,
            issuances: BTreeMap::new(),
        })
    }

    /// 在签名之前调用。闭包必须原子、持久提交完整镜像；失败时不允许签发。
    /// 同一锁必须覆盖治理/IPAM 检查、此调用和签名。实际成员 Ticket、关系批准、
    /// 签发者许可及凭据有效期等检查由调用方在该锁内完成。
    #[allow(clippy::too_many_arguments)]
    pub fn reserve<F>(
        &mut self,
        ipam: &State,
        governance: &management::State,
        member: NodeId,
        address: IpAddr,
        issuance_id: [u8; 32],
        wall: u64,
        expires: u64,
        persist: F,
    ) -> Result<()>
    where
        F: FnOnce(&[u8]) -> Result<()>,
    {
        if wall < self.wall {
            return Err(Error::Rpc(RpcFailure::PeeringClockRollback));
        }
        if expires <= wall || expires == u64::MAX || issuance_id == [0; 32] {
            return Err(Error::Decode(crate::DecodeError::InvalidValue {
                field: "peering issuance",
                reason: "invalid identifier or validity window",
            }));
        }
        if governance.is_unavailable()
            || governance.network() != self.network
            || ipam.network() != self.network
        {
            return Err(Error::Rpc(RpcFailure::PeeringBadView));
        }
        let slot = ipam
            .owner_slot_at(address, governance, wall)
            .filter(|slot| slot.source == super::Source::Static && slot.claim.node == member)
            .ok_or(Error::Rpc(RpcFailure::PeeringDenied))?;
        let mut reservations = governance.claims().into_iter().filter(|claim| {
            claim.realm == ipam.realm() && claim.address == address && claim.valid_until > wall
        });
        let reservation = reservations
            .next()
            .ok_or(Error::Rpc(RpcFailure::PeeringDenied))?;
        if reservations.next().is_some()
            || !reservation.kind.is_static()
            || reservation.node != member
            || slot.claim.authority_proof != reservation.op.into()
            || reservation.generation != slot.claim.generation
            || reservation.valid_until < expires
            || slot.claim.valid_until < expires
        {
            return Err(Error::Rpc(RpcFailure::PeeringDenied));
        }
        if self.issuances.contains_key(&issuance_id) {
            return Err(Error::Rpc(RpcFailure::Conflict));
        }
        self.check_assignment(ipam.realm(), address, member, wall)?;
        let mut next = self.clone();
        next.wall = wall;
        next.issuances.retain(|_, item| item.expires > wall);
        if next.issuances.len() >= MAX_ISSUANCES {
            return Err(Error::Rpc(RpcFailure::PeeringOccupancyCapacity));
        }
        next.issuances.insert(
            issuance_id,
            Issuance {
                realm: ipam.realm(),
                address,
                member,
                expires,
            },
        );
        let image = next.encode();
        // 即使持久化结果不确定，也保留占用，避免进程内将其转交另一主体。
        *self = next;
        persist(&image)
    }

    /// 治理释放及任何普通 IPAM 分配在同一权威锁内调用。释放用原主体，
    /// 换人用新主体；释放不会清除占用，重分配仍受旧凭据截止时间约束。
    pub fn check_assignment(
        &self,
        realm: RealmId,
        address: IpAddr,
        member: NodeId,
        wall: u64,
    ) -> Result<()> {
        if wall < self.wall {
            return Err(Error::Rpc(RpcFailure::PeeringClockRollback));
        }
        if member == [0; 32] {
            return Err(Error::Decode(crate::DecodeError::ZeroField {
                field: "peering member",
            }));
        }
        if self.issuances.values().any(|item| {
            item.realm == realm
                && item.address == address
                && item.member != member
                && item.expires > wall
        }) {
            return Err(Error::Ipam(crate::IpamError::ClaimConflict));
        }
        Ok(())
    }

    /// 释放治理保留项前调用。保留项必须一直存在到所有离线凭据过期，
    /// 以防未接入权威锁的普通动态 IPAM 选择该地址。
    pub fn check_release(&self, realm: RealmId, address: IpAddr, wall: u64) -> Result<()> {
        if wall < self.wall {
            return Err(Error::Rpc(RpcFailure::PeeringClockRollback));
        }
        if self
            .issuances
            .values()
            .any(|item| item.realm == realm && item.address == address && item.expires > wall)
        {
            return Err(Error::Ipam(crate::IpamError::ClaimConflict));
        }
        Ok(())
    }

    /// 发布候选状态前统一检查，包括同步导入的治理状态及普通、Guest 地址分配。
    pub fn check_view(
        &self,
        governance: &management::State,
        ipam: &State,
        wall: u64,
    ) -> Result<()> {
        if governance.network() != self.network || ipam.network() != self.network {
            return Err(Error::Rpc(RpcFailure::PeeringBadView));
        }
        // 治理停用会隐藏全部声明并禁止分配，必须允许写入这个拒绝状态。
        if governance.is_unavailable() {
            return Ok(());
        }
        if wall < self.wall {
            return Err(Error::Rpc(RpcFailure::PeeringBadView));
        }
        let mut occupied = BTreeMap::new();
        for row in self.issuances.values().filter(|row| row.expires > wall) {
            let (_, until, _) = occupied
                .entry((row.realm, row.address))
                .or_insert((row.member, 0, false));
            *until = (*until).max(row.expires);
        }
        if occupied.is_empty() {
            return Ok(());
        }
        for entry in ipam
            .entries()
            .into_iter()
            .filter(|entry| entry.phase.live())
        {
            if occupied
                .get(&(ipam.realm(), entry.address))
                .is_some_and(|(owner, _, _)| *owner != entry.node)
            {
                return Err(Error::Ipam(crate::IpamError::ClaimConflict));
            }
        }
        for claim in governance
            .claims()
            .into_iter()
            .filter(|claim| claim.valid_until > wall)
        {
            let key = (claim.realm, claim.address);
            if let Some((owner, until, reserved)) = occupied.get_mut(&key) {
                if *reserved
                    || claim.node != *owner
                    || !claim.kind.is_static()
                    || claim.valid_until < *until
                {
                    return Err(Error::Ipam(crate::IpamError::ClaimConflict));
                }
                *reserved = true;
            }
        }
        if occupied.values().any(|(_, _, reserved)| !reserved) {
            return Err(Error::Ipam(crate::IpamError::ClaimConflict));
        }
        Ok(())
    }

    pub(super) fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(MAGIC);
        out.extend_from_slice(&self.network);
        out.extend_from_slice(&self.wall.to_be_bytes());
        out.extend_from_slice(&(self.issuances.len() as u32).to_be_bytes());
        for (id, item) in &self.issuances {
            out.extend_from_slice(item.realm.as_bytes());
            match item.address {
                IpAddr::V4(ip) => {
                    out.push(4);
                    out.extend_from_slice(&ip.to_ipv6_mapped().octets());
                }
                IpAddr::V6(ip) => {
                    out.push(6);
                    out.extend_from_slice(&ip.octets());
                }
            }
            out.extend_from_slice(&item.member);
            out.extend_from_slice(id);
            out.extend_from_slice(&item.expires.to_be_bytes());
        }
        out
    }

    /// 镜像缺失或损坏时调用方必须停止签发和受影响地址的释放。
    pub fn decode(bytes: &[u8], network: NetworkId) -> Result<Self> {
        if bytes.len() < 22 || &bytes[..4] != MAGIC || bytes[4..10] != network || network == [0; 6]
        {
            return Err(Error::Decode(crate::DecodeError::InvalidValue {
                field: "peering occupancy store",
                reason: "malformed or inconsistent record",
            }));
        }
        let wall = u64::from_be_bytes(bytes[10..18].try_into().unwrap());
        let count = u32::from_be_bytes(bytes[18..22].try_into().unwrap()) as usize;
        if count > MAX_ISSUANCES || bytes.len() != 22 + count * RECORD_LEN {
            return Err(Error::Decode(crate::DecodeError::InvalidValue {
                field: "peering occupancy store",
                reason: "malformed or inconsistent record",
            }));
        }
        let mut issuances = BTreeMap::new();
        let mut owners = BTreeMap::new();
        let mut ids = BTreeSet::new();
        for row in bytes[22..].as_chunks::<RECORD_LEN>().0 {
            let realm = RealmId::new(row[..16].try_into().unwrap()).ok_or(Error::Decode(
                crate::DecodeError::InvalidValue {
                    field: "peering occupancy store",
                    reason: "malformed or inconsistent record",
                },
            ))?;
            let raw: [u8; 16] = row[17..33].try_into().unwrap();
            let address = match row[16] {
                4 if raw[..12] == Ipv4Addr::UNSPECIFIED.to_ipv6_mapped().octets()[..12] => {
                    IpAddr::V4(Ipv4Addr::new(raw[12], raw[13], raw[14], raw[15]))
                }
                6 => IpAddr::V6(Ipv6Addr::from(raw)),
                _ => {
                    return Err(Error::Decode(crate::DecodeError::InvalidValue {
                        field: "peering occupancy store",
                        reason: "malformed or inconsistent record",
                    }));
                }
            };
            let member: NodeId = row[33..65].try_into().unwrap();
            let id: [u8; 32] = row[65..97].try_into().unwrap();
            let expires = u64::from_be_bytes(row[97..105].try_into().unwrap());
            if member == [0; 32]
                || id == [0; 32]
                || expires <= wall
                || expires == u64::MAX
                || !ids.insert(id)
                || owners
                    .insert((realm, address), member)
                    .is_some_and(|owner| owner != member)
            {
                return Err(Error::Decode(crate::DecodeError::InvalidValue {
                    field: "peering occupancy store",
                    reason: "malformed or inconsistent record",
                }));
            }
            issuances.insert(
                id,
                Issuance {
                    realm,
                    address,
                    member,
                    expires,
                },
            );
        }
        Ok(Self {
            network,
            wall,
            issuances,
        })
    }
}
