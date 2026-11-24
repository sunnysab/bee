//! Explicit fresh local test identities. Authority secret stays in this process's RAM.
use crate::identity;
use mesh_core::{
    Error, Result,
    identity::{Identity, network_id},
    membership::{Ticket, TicketClaims},
};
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
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| Error::Invalid("CLOCK"))?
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
        let ips = super::bridge::node_ips(id.id());
        members.push(json!({"role":format!("node{index}"),"node":hex(&id.id()),"public":hex(&id.public()),"ipv4":ips.0,"ipv6":ips.1,"identity_file":directory.join(format!("node{index}.id")),"ticket_file":directory.join(format!("node{index}.ticket"))}));
    }
    let namespace = [0x6d; 16];
    let service = mesh_core::service::registry::service_id(
        network,
        &owner_public.expect("nonempty fixture"),
        &namespace,
    );
    write(&directory.join("public.json"),&(json!({"scope":"fresh local test fixture, not cross-host validation","network":hex(&network),"roots":[hex(&authority.public())],"members":members,"service":{"namespace":hex(&namespace),"id":hex(&service),"vip4":mesh_core::service::registry::vip4(&service),"vip6":mesh_core::service::registry::vip6(&service),"port":8443},"authority_private_exported":false,"public_deployment_allowed":crate::PUBLIC_DEPLOYMENT_ALLOWED}).to_string()+"\n").into_bytes())?;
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
            u64::from_be_bytes(mesh_core::random().unwrap())
        ));
        assert!(create(Path::new("relative"), 2).is_err());
        create(&path, 2).unwrap();
        assert!(create(&path, 2).is_err());
        let public: serde_json::Value =
            serde_json::from_slice(&fs::read(path.join("public.json")).unwrap()).unwrap();
        assert_eq!(public["authority_private_exported"], false);
        assert_eq!(fs::read_dir(&path).unwrap().count(), 5);
        for index in 0..2 {
            assert!(identity::load(&path.join(format!("node{index}.id"))).is_ok());
        }
        fs::remove_dir_all(path).unwrap();
    }
}
