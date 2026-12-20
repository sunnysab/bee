//! Read-only Android governance view. The signed offline snapshot cannot observe later
//! governance changes; importing a refreshed member package is required to update it.

use crate::access_gate::ManagementView;
use bee_core::management::GovernanceError;
use bee_core::{Error, NetworkId, NodeId, Result, ipam, management};
use std::{
    net::IpAddr,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::Instant,
};

/// Governance identity and scope authenticated by a snapshot.
pub(super) struct SnapshotContext {
    pub network: NetworkId,
    pub root: [u8; 32],
    pub epoch: u64,
    pub realm: management::RealmId,
}

/// Builds the same access-gate view as Linux without enabling its enrollment or store.
/// Only snapshot-backed static reservations are available; dynamic claims require sync.
pub(super) fn from_snapshot(
    context: SnapshotContext,
    owner: NodeId,
    snapshot: &[u8],
    wall: u64,
    now: u64,
) -> Result<ManagementView> {
    let SnapshotContext {
        network,
        root,
        epoch,
        realm,
    } = context;
    let mut state = management::State::new(network, root, epoch)?;
    state.install_snapshot(snapshot)?;
    let mut addresses = ipam::State::new(network, owner, realm)?;
    addresses.tick(&state, wall, now)?;
    Ok(ManagementView {
        state: Arc::new(state),
        ready: Arc::new(AtomicBool::new(true)),
        version: Arc::new(AtomicU64::new(1)),
        addresses: Arc::new(addresses),
        routes_required: false,
        routes_version: 0,
        transport_version: 1,
        wall,
        now,
        observed: Instant::now(),
        #[cfg(test)]
        simulated_clock: true,
    })
}

/// Advance the same IPAM conflict and expiry rules that Linux uses. A failed update fences
/// the existing view; no older authorization is left active after a reconciliation failure.
pub(super) fn advance(view: &mut ManagementView, wall: u64, now: u64) -> Result<()> {
    let effective_wall = view.wall_at(Some(now)).max(wall);
    let addresses = Arc::make_mut(&mut view.addresses);
    let revision = addresses.revision();
    if let Err(error) = addresses.tick(&view.state, effective_wall, now) {
        view.ready.store(false, Ordering::Release);
        return Err(error);
    }
    if revision != addresses.revision() {
        view.version.fetch_add(1, Ordering::AcqRel);
    }
    if wall > view.wall_at(Some(now)) {
        view.wall = wall;
        view.now = now;
        view.observed = Instant::now();
    }
    Ok(())
}

/// Select a destination only from conflict-free, active, still-authorized IPAM claims.
pub(super) fn destination(view: &ManagementView, address: IpAddr, now: u64) -> Result<NodeId> {
    if !view.active() {
        return Err(Error::Governance(GovernanceError::ViewUnavailable));
    }
    view.addresses
        .owner_at(address, &view.state, view.wall_at(Some(now)))
        .ok_or(Error::Rpc(bee_core::RpcFailure::ManagementAddressDenied))
}

/// 解析并校验 TUN 出站包，确保目标、源地址及成员 ACL 使用同一份治理视图。
#[cfg_attr(not(any(target_os = "android", test)), allow(dead_code))]
pub(super) fn packet_destination(
    gate: &crate::access_gate::AccessGate,
    local: NodeId,
    packet: &[u8],
    now: u64,
) -> Result<NodeId> {
    bee_core::session::validate_ip(packet)?;
    let address = if packet[0] >> 4 == 4 {
        IpAddr::V4(std::net::Ipv4Addr::from(
            <[u8; 4]>::try_from(&packet[16..20]).expect("validated IP"),
        ))
    } else {
        IpAddr::V6(std::net::Ipv6Addr::from(
            <[u8; 16]>::try_from(&packet[24..40]).expect("validated IP"),
        ))
    };
    let view = gate
        .management_view
        .as_ref()
        .ok_or(Error::Governance(GovernanceError::ViewUnavailable))?;
    let peer = destination(view, address, now)?;
    if peer == local {
        return Err(Error::Rpc(bee_core::RpcFailure::ManagementAddressDenied));
    }
    gate.check_management_access(local, peer, true, Some(now))?;
    gate.check_management_packet(local, peer, true, packet, Some(now))?;
    Ok(peer)
}

/// Exercise Android's actual access gate against an externally generated member snapshot.
#[cfg(feature = "test-support")]
#[doc(hidden)]
pub fn test_snapshot_access(
    context: (NetworkId, [u8; 32], u64, management::RealmId),
    snapshot: &[u8],
    local: NodeId,
    peer: NodeId,
    destination_address: IpAddr,
    wall: u64,
) -> Result<NodeId> {
    let (network, root, epoch, realm) = context;
    let mut view = from_snapshot(
        SnapshotContext {
            network,
            root,
            epoch,
            realm,
        },
        local,
        snapshot,
        wall,
        0,
    )?;
    advance(&mut view, wall, ipam::OBSERVE_MS)?;
    let owner = destination(&view, destination_address, ipam::OBSERVE_MS)?;
    let mut gate = crate::access_gate::AccessGate::new();
    gate.management_view = Some(view);
    gate.check_management_access(local, peer, true, Some(ipam::OBSERVE_MS))?;
    Ok(owner)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::access_gate::AccessGate;
    use bee_core::{
        identity::Identity,
        management::{
            Action, AddMember, AddressClaimKind, Effect, Op, OperationClaims, PERMANENT, PoolKind,
            PutAclRule, ReserveAddress, SetIpPool, node_resource,
        },
    };

    #[test]
    fn snapshot_view_enforces_acl_and_uses_ipam_arbitration() {
        let root = Identity::generate().unwrap();
        let identity_a = Identity::generate().unwrap();
        let identity_b = Identity::generate().unwrap();
        let identity_c = Identity::generate().unwrap();
        let a = identity_a.id();
        let b = identity_b.id();
        let c = identity_c.id();
        let outsider = Identity::generate().unwrap().id();
        let network = [7; 6];
        let realm = [1; 16].try_into().unwrap();
        let pool = [2; 16];
        let wall = 1_800_000_000;
        let ip_a: IpAddr = "10.94.0.1".parse().unwrap();
        let ip_b: IpAddr = "10.94.0.2".parse().unwrap();
        let mut state = management::State::new(network, root.public(), 1).unwrap();
        let mut actions: Vec<_> = [a, b, c]
            .into_iter()
            .map(|node| {
                Action::AddMember(AddMember {
                    group: None,
                    node,
                    expires: PERMANENT,
                    relay: true,
                    data: true,
                })
            })
            .collect();
        actions.push(Action::SetIpPool(SetIpPool {
            pool: pool.try_into().unwrap(),
            realm,
            address: "10.94.0.0".parse().unwrap(),
            prefix_len: 24,
            kind: PoolKind::Member,
            lease_secs: 3600,
        }));
        for (node, address, claim) in [(a, ip_a, [3; 32]), (b, ip_b, [4; 32])] {
            actions.push(Action::ReserveAddress(ReserveAddress {
                claim: bee_core::management::AddressClaimId::new(claim).unwrap(),
                realm,
                pool: pool.try_into().unwrap(),
                node,
                address,
                kind: AddressClaimKind::Static,
                generation: 1,
                valid_until: PERMANENT,
            }));
        }
        for (subject, target, rule) in [(a, b, [5; 16]), (b, a, [6; 16])] {
            actions.push(Action::PutAclRule(PutAclRule {
                rule: rule.try_into().unwrap(),
                subject,
                resource: node_resource(&target),
                effect: Effect::Allow,
                valid_until: PERMANENT,
            }));
        }
        for (index, action) in actions.into_iter().enumerate() {
            let op = Op::signed(
                &root,
                OperationClaims {
                    network,
                    epoch: 1,
                    author_seq: index as u64 + 1,
                    issued: wall,
                    expires: PERMANENT,
                    capability_proof: bee_core::management::OpId::NONE,
                    parents: vec![],
                },
                action,
            )
            .unwrap();
            let commit = state.prepare(op, &root, wall).unwrap();
            state.accept(commit).unwrap();
        }
        let snapshot = state.compact(&root).unwrap();
        let mut view = from_snapshot(
            SnapshotContext {
                network,
                root: root.public(),
                epoch: 1,
                realm,
            },
            b,
            &snapshot,
            wall,
            0,
        )
        .unwrap();
        let mut linux = ipam::State::new(network, b, realm).unwrap();
        linux.tick(&state, wall, 0).unwrap();
        assert!(destination(&view, ip_a, 0).is_err());
        advance(&mut view, wall, ipam::OBSERVE_MS).unwrap();
        linux.tick(&state, wall, ipam::OBSERVE_MS).unwrap();
        for address in [ip_a, ip_b, "10.94.0.3".parse().unwrap()] {
            assert_eq!(
                destination(&view, address, ipam::OBSERVE_MS).ok(),
                linux.owner_at(address, &state, wall)
            );
        }
        assert_eq!(destination(&view, ip_a, ipam::OBSERVE_MS).unwrap(), a);
        let mut gate = AccessGate::new();
        gate.management_view = Some(view);
        let mut packet = [0u8; 20];
        packet[0] = 0x45;
        packet[2..4].copy_from_slice(&20u16.to_be_bytes());
        packet[12..16].copy_from_slice(&[10, 94, 0, 1]);
        packet[16..20].copy_from_slice(&[10, 94, 0, 2]);
        assert!(
            gate.check_management_packet(b, a, false, &packet, Some(ipam::OBSERVE_MS))
                .is_ok()
        );
        assert_eq!(
            packet_destination(&gate, a, &packet, ipam::OBSERVE_MS).unwrap(),
            b
        );
        assert!(packet_destination(&gate, a, &packet[..10], ipam::OBSERVE_MS).is_err());
        packet[15] = 3;
        assert!(matches!(
            packet_destination(&gate, a, &packet, ipam::OBSERVE_MS),
            Err(Error::Rpc(bee_core::RpcFailure::ManagementAddressDenied))
        ));
        assert!(matches!(
            gate.check_management_packet(b, a, false, &packet, Some(ipam::OBSERVE_MS)),
            Err(Error::Rpc(bee_core::RpcFailure::ManagementAddressDenied))
        ));
        assert!(
            gate.check_management_access(b, a, false, Some(ipam::OBSERVE_MS))
                .is_ok()
        );
        assert!(
            gate.check_management_access(a, b, false, Some(ipam::OBSERVE_MS))
                .is_ok()
        );
        assert!(matches!(
            gate.check_management_access(b, outsider, false, Some(ipam::OBSERVE_MS)),
            Err(Error::Governance(GovernanceError::MemberDataDenied))
        ));
        assert!(matches!(
            gate.check_management_access(b, c, false, Some(ipam::OBSERVE_MS)),
            Err(Error::Governance(GovernanceError::AclDenied))
        ));

        // 根签名快照驱动实际 DATA 准入；ACL 没有授权的成员不得发送。
        let mut trust = bee_core::identity::Trust::new(network);
        for identity in [&identity_a, &identity_b, &identity_c] {
            trust.add(identity.public(), true, true);
        }
        let check_data = |gate: &AccessGate, source, action, hops: &[NodeId]| {
            gate.check_data_access(
                (b, source),
                action,
                ipam::OBSERVE_MS,
                (Some(hops), Ok(())),
                &trust,
                #[cfg(any(target_os = "linux", windows))]
                None,
            )
        };
        let deliver = bee_core::label::Action::Deliver {
            peer: a,
            epoch: [1; 16],
        };
        let forward = bee_core::label::Action::Forward {
            next: c,
            label: 1,
            mode: bee_wire::control::IngressMode::TrustedLab,
        };
        let denied = bee_core::label::Action::Deliver {
            peer: c,
            epoch: [1; 16],
        };
        assert!(check_data(&gate, a, deliver, &[a, b]).is_ok());
        assert!(check_data(&gate, a, forward, &[a, b, c]).is_ok());
        assert!(matches!(
            check_data(&gate, c, denied, &[c, b]),
            Err(Error::Governance(GovernanceError::AclDenied))
        ));
        let ready = gate.management_view.as_ref().unwrap().ready.clone();
        ready.store(false, Ordering::Release);
        assert!(matches!(
            check_data(&gate, a, deliver, &[a, b]),
            Err(Error::Governance(GovernanceError::ViewUnavailable))
        ));
        ready.store(true, Ordering::Release);
        assert!(check_data(&gate, a, deliver, &[a, b]).is_ok());

        // 管理加载失败的屏障独立于视图是否存在，并覆盖转发和本地接收。
        let mut unmanaged = AccessGate::new();
        for current in [&mut unmanaged, &mut gate] {
            assert!(check_data(current, a, deliver, &[a, b]).is_ok());
            assert!(check_data(current, a, forward, &[a, b, c]).is_ok());
            current.management_failed = true;
            assert!(matches!(
                check_data(current, a, deliver, &[a, b]),
                Err(Error::Governance(GovernanceError::ViewUnavailable))
            ));
            assert!(matches!(
                check_data(current, a, forward, &[a, b, c]),
                Err(Error::Governance(GovernanceError::ViewUnavailable))
            ));
            current.management_failed = false;
            assert!(check_data(current, a, deliver, &[a, b]).is_ok());
            assert!(check_data(current, a, forward, &[a, b, c]).is_ok());
        }
        println!(
            "A->B: allowed; B->A: allowed; unknown: MANAGEMENT_MEMBER_DATA_DENIED; member without rule: MANAGEMENT_ACL_DENIED"
        );
    }
}
