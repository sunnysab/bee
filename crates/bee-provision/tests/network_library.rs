#![cfg(target_os = "linux")]

use bee_provision::{JoinOptions, MemberAdd, add_member, create_network, join, refresh_member};
use std::{fs, net::IpAddr, os::unix::fs::PermissionsExt};

#[test]
fn member_package_exposes_address_and_refresh_revision() {
    let root = std::env::temp_dir().join(format!(
        "bee-library-{}-{}",
        std::process::id(),
        u64::from_le_bytes(bee_core::random().unwrap())
    ));
    fs::create_dir(&root).unwrap();
    fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
    let network = root.join("network");
    let device = root.join("device");
    fs::create_dir(&device).unwrap();
    fs::set_permissions(&device, fs::Permissions::from_mode(0o700)).unwrap();
    let identity = bee_local_config::identity::create(&device.join("identity")).unwrap();
    let created = create_network(
        "test",
        &["10.94.0.0/24"],
        Some(std::num::NonZeroU32::MIN),
        &network,
    )
    .unwrap();
    assert_eq!(created.directory, network);
    let output = root.join("package");
    let issued = add_member(&MemberAdd {
        network: &network,
        public: identity.public(),
        address: Some("10.94.0.1".parse().unwrap()),
        relay: false,
        access: bee_provision::MemberAccess::NetworkDefault,
        valid_seconds: 3600,
        out: &output,
    })
    .unwrap();
    assert_eq!(issued.address, Some("10.94.0.1".parse::<IpAddr>().unwrap()));
    assert_eq!(issued.node_id, identity.id());
    let refreshed = refresh_member(&network, identity.public(), &root.join("refresh")).unwrap();
    assert_eq!(refreshed.revision, issued.revision + 2);
    assert_eq!(refreshed.address, issued.address);
    let joined = join(JoinOptions::new(&output, &device)).unwrap();
    assert_eq!(joined.address, issued.address);
    assert_eq!(joined.node_id, identity.id());
    assert_eq!(joined.config_path, device.join("member.toml"));
    fs::remove_dir_all(root).unwrap();
}
