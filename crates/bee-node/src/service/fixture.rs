//! Explicit fresh local test identities. Authority secret stays in this process's RAM.
use bee_core::{
    Error, Result,
    identity::{Identity, network_id},
    management::{
        Action, AddMember, AddressClaimKind, DhtMode, Effect, GrantCapability, Op, OperationClaims,
        PERMANENT, PERMISSIONS, PoolKind, PutAclRule, ReserveAddress, Scope, SetConnectivityPolicy,
        SetGuestPolicy, SetIpPool, State, node_resource, principal_id,
    },
    membership::{Ticket, TicketClaims},
};
use bee_local_config::identity;
use serde_json::json;
use std::{
    fs::{self, DirBuilder, OpenOptions},
    io::Write,
    os::unix::fs::{DirBuilderExt, OpenOptionsExt},
    path::Path,
    time::{SystemTime, UNIX_EPOCH},
};
fn write(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)?;
    f.write_all(bytes)?;
    f.sync_all()?;
    Ok(())
}
pub fn create(directory: &Path, count: usize) -> Result<()> {
    if !directory.is_absolute() || !(2..=4).contains(&count) {
        return Err(Error::Invalid("BAD_SERVICE_FIXTURE_REQUEST"));
    }
    DirBuilder::new().mode(0o700).create(directory)?;
    let authority = Identity::generate()?;
    let network = network_id(&authority.public());
    let signer_file = directory.join("governance.id");
    let governance = identity::create(&signer_file)?;
    let mut identities = Vec::new();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| Error::Rpc(bee_core::RpcFailure::ProvisionClock))?
        .as_secs();
    let mut members = Vec::new();
    let mut owner_public = None;
    for index in 0..count {
        let id = identity::create(&directory.join(format!("node{index}.id")))?;
        if index == 0 {
            owner_public = Some(id.public());
        }
        let ticket = Ticket::sign(
            TicketClaims {
                network,
                subject: id.public(),
                revision: 1,
                not_before: now.saturating_sub(1),
                expires: now.saturating_add(3599),
                relay: true,
                data: true,
                revoked: false,
            },
            &authority,
        )?;
        write(
            &directory.join(format!("node{index}.ticket")),
            &ticket.encode()?,
        )?;
        let ipv4 = std::net::Ipv4Addr::new(172, 29, 0, index as u8 + 1);
        let ipv6 = std::net::Ipv6Addr::new(0xfd42, 6, 0, 0, 0, 0, 0, index as u16 + 1);
        identities.push((id.id(), id.public(), ipv4, ipv6));
        members.push(json!({"role":format!("node{index}"),"node":hex(&id.id()),"public":hex(&id.public()),"ipv4":ipv4,"ipv6":ipv6,"identity_file":directory.join(format!("node{index}.id")),"ticket_file":directory.join(format!("node{index}.ticket")),"management":{"state_file":directory.join(format!("node{index}.management")),"root":hex(&governance.public()),"epoch":1,"realm":hex(&[1;16]),"signer_file":signer_file,"initialize":false}}));
    }
    let namespace = [0x6d; 16];
    let service = bee_core::service::registry::service_id(
        network,
        &owner_public.expect("nonempty fixture"),
        &namespace,
    );
    let mut actions = Vec::new();
    for (pool, address, prefix_len, kind) in [
        ([1; 16], "172.29.0.0", 24, PoolKind::Member),
        ([2; 16], "fd42:6::", 64, PoolKind::Member),
        ([3; 16], "172.29.1.0", 24, PoolKind::Guest),
        ([4; 16], "fd42:6:0:1::", 64, PoolKind::Guest),
    ] {
        actions.push(Action::SetIpPool(SetIpPool {
            pool: pool.try_into()?,
            realm: [1; 16].try_into()?,
            address: address.parse().expect("fixture pool"),
            prefix_len,
            kind,
            lease_secs: 3600,
        }));
    }
    actions.push(Action::SetGuestPolicy(SetGuestPolicy {
        resource: service.try_into()?,
        enabled: true,
        max_lease_secs: 3600,
    }));
    for (index, (node, public, ipv4, ipv6)) in identities.iter().enumerate() {
        actions.push(Action::AddMember(AddMember {
            group: None,
            node: *node,
            expires: PERMANENT,
            relay: true,
            data: true,
        }));
        actions.push(Action::SetConnectivityPolicy(SetConnectivityPolicy {
            node: *node,
            mapping_allow: true,
            dht_allow: DhtMode::Announce,
        }));
        actions.push(Action::GrantCapability(GrantCapability {
            subject: principal_id(public),
            mask: PERMISSIONS,
            scope: Scope::Network,
            not_before: now,
            expires: PERMANENT,
        }));
        for (family, pool, address) in [(0, [1; 16], (*ipv4).into()), (1, [2; 16], (*ipv6).into())]
        {
            actions.push(Action::ReserveAddress(ReserveAddress {
                claim: bee_core::management::AddressClaimId::try_from(
                    [1 + 2 * index as u8 + family; 32],
                )?,
                realm: [1; 16].try_into()?,
                pool: pool.try_into()?,
                node: *node,
                address,
                kind: AddressClaimKind::Static,
                generation: 1,
                valid_until: PERMANENT,
            }));
        }
        for (other, _, _, _) in &identities {
            let mut rule = [0; 16];
            rule[..8].copy_from_slice(&(actions.len() as u64).to_be_bytes());
            actions.push(Action::PutAclRule(PutAclRule {
                rule: rule.try_into()?,
                subject: *node,
                resource: node_resource(other),
                effect: Effect::Allow,
                valid_until: PERMANENT,
            }));
        }
        let mut rule = [0; 16];
        rule[..8].copy_from_slice(&(actions.len() as u64).to_be_bytes());
        actions.push(Action::PutAclRule(PutAclRule {
            rule: rule.try_into()?,
            subject: *node,
            resource: service.try_into()?,
            effect: Effect::Allow,
            valid_until: PERMANENT,
        }));
    }
    let mut state = State::new(network, governance.public(), 1)?;
    for (index, action) in actions.into_iter().enumerate() {
        let operation = Op::signed(
            &governance,
            OperationClaims {
                network,
                epoch: 1,
                author_seq: index as u64 + 1,
                issued: now,
                expires: PERMANENT,
                capability_proof: bee_core::management::OpId::NONE,
                parents: Vec::new(),
            },
            action,
        )?;
        let commit = state.prepare(operation, &governance, now)?;
        state.accept(commit)?;
    }
    for (index, (owner, _, _, _)) in identities.iter().enumerate() {
        bee_local_config::management_store::initialize_rejoin(
            &bee_local_config::management_store::Config {
                state_file: directory.join(format!("node{index}.management")),
                governance_public: governance.public(),
                epoch: 1,
                realm: [1; 16].try_into()?,
                initialize: true,
            },
            network,
            *owner,
            state.clone(),
        )?;
    }
    write(&directory.join("public.json"),&(json!({"scope":"fresh local test fixture, not cross-host validation","network":hex(&network),"roots":[hex(&authority.public())],"members":members,"service":{"namespace":hex(&namespace),"id":hex(&service),"vip4":bee_core::service::registry::vip4(&service),"vip6":bee_core::service::registry::vip6(&service),"port":8443},"authority_private_exported":false}).to_string()+"\n").into_bytes())?;
    fs::File::open(directory)?.sync_all()?;
    Ok(())
}
fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn fixture_requires_new_absolute_directory_and_exports_no_authority_secret() {
        let path = std::env::temp_dir().join(format!(
            "bee-fixture-{}-{:x}",
            std::process::id(),
            u64::from_be_bytes(bee_core::random().unwrap())
        ));
        assert!(create(Path::new("relative"), 2).is_err());
        create(&path, 2).unwrap();
        assert!(create(&path, 2).is_err());
        let public: serde_json::Value =
            serde_json::from_slice(&fs::read(path.join("public.json")).unwrap()).unwrap();
        assert_eq!(public["authority_private_exported"], false);
        for index in 0..2 {
            assert!(identity::load(&path.join(format!("node{index}.id"))).is_ok());
        }
        fs::remove_dir_all(path).unwrap();
    }
}
