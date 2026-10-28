//! Regression tests for the protected discovery secret. Every fixture here is public and is not
//! a usable credential for any real network.
use super::secret::{
    DISCOVERY_OVERLAP_MS_MAX, DiscoverySecret, RECORD_BYTES, derive, read_record, write_record,
};
use mesh_core::NetworkId;
use std::{
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
};

const NETWORK: NetworkId = [7u8; 32];
const OTHER: NetworkId = [8u8; 32];

/// Frozen in `docs/evidence/connectivity/discovery-key-vectors.json`.
struct Vector {
    name: &'static str,
    network: &'static str,
    secret: &'static str,
    key: &'static str,
    record: &'static str,
}

const VECTORS: [Vector; 4] = [
    Vector {
        name: "sequential",
        network: "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
        secret: "202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f",
        key: "2b36563efc0206e6693980c0afa515c565c19d3a",
        record: "4d445331000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3fbc6a8a3b61d0b94398dac05c0b86eeb1658b2b3e163a0b593deaa371158dadaa",
    },
    Vector {
        name: "network_bit_changed",
        network: "010102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
        secret: "202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f",
        key: "b1c98c99f32c718710c540a07fa0b4e7eb56f3e4",
        record: "4d445331010102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f49412a43c9e0f5f39c69861362ab3d9216f4eb89510dfc61ff4094364909a5e9",
    },
    Vector {
        name: "secret_bit_changed",
        network: "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
        secret: "212122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f",
        key: "293b3f38c063e611bb4c8bf77d59c90f8b392c7b",
        record: "4d445331000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f212122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3faa23597545fe56add1304f44a0f42a2f5f9bf6a1d5590c5ca456c14e83ed6fd0",
    },
    Vector {
        name: "all_zero",
        network: "0000000000000000000000000000000000000000000000000000000000000000",
        secret: "0000000000000000000000000000000000000000000000000000000000000000",
        key: "b86ac9d8b167d62ee826bd3b9ebe53affb7dfb55",
        record: "4d445331000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000002bd6e93682b22a13421235192897d2b825ab0035a166835c5fd4b4deeeb27e54",
    },
];

fn unhex(value: &str) -> Vec<u8> {
    (0..value.len())
        .step_by(2)
        .map(|index| u8::from_str_radix(&value[index..index + 2], 16).unwrap())
        .collect()
}

fn array<const N: usize>(value: &str) -> [u8; N] {
    unhex(value).try_into().unwrap()
}

fn tempdir() -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "bee-connectivity-secret-{}-{:032x}",
        std::process::id(),
        u128::from_be_bytes(mesh_core::random::<16>().unwrap())
    ));
    std::fs::create_dir(&dir).unwrap();
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    dir
}

fn fifo(path: &Path) {
    let name = std::ffi::CString::new(path.as_os_str().as_encoded_bytes()).unwrap();
    // SAFETY: `name` is a NUL-terminated path and mkfifo has no other arguments.
    assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }, 0);
}

#[test]
fn archived_vectors_derive_twenty_byte_keys_and_exact_records() {
    for vector in &VECTORS {
        let network: NetworkId = array(vector.network);
        let secret: [u8; 32] = array(vector.secret);
        assert_eq!(
            derive(&secret, network).as_bytes(),
            &array::<20>(vector.key)[..],
            "{}",
            vector.name
        );
        let mut record = Vec::new();
        write_record(&mut record, network, &secret).unwrap();
        assert_eq!(record.len(), RECORD_BYTES);
        assert_eq!(record, unhex(vector.record), "{}", vector.name);
        let mut reader = record.as_slice();
        assert_eq!(
            &read_record(&mut reader, network).unwrap()[..],
            &secret[..],
            "{}",
            vector.name
        );
    }
}

#[test]
fn create_load_and_restart_forget_previous_keys() {
    let root = tempdir();
    let path = root.join("discovery");
    assert!(DiscoverySecret::load(&path, NETWORK).is_err());
    assert!(!path.exists());
    let first = {
        let manager = DiscoverySecret::create(&path, NETWORK).unwrap();
        assert!(manager.previous(0).unwrap().is_none());
        *manager.current().unwrap().as_bytes()
    };
    // create_new never replaces an existing record
    assert!(DiscoverySecret::create(&path, NETWORK).is_err());
    let metadata = std::fs::metadata(&path).unwrap();
    assert_eq!(metadata.len(), RECORD_BYTES as u64);
    assert_eq!(metadata.permissions().mode() & 0o777, 0o600);
    assert_eq!(
        DiscoverySecret::load(&path, NETWORK)
            .unwrap()
            .current()
            .unwrap()
            .as_bytes(),
        &first[..]
    );

    let mut manager = DiscoverySecret::load(&path, NETWORK).unwrap();
    manager.rotate(1_000, DISCOVERY_OVERLAP_MS_MAX).unwrap();
    let second = *manager.current().unwrap().as_bytes();
    assert_ne!(second, first);
    assert_eq!(
        manager.previous(600_999).unwrap().unwrap().as_bytes(),
        &first[..]
    );
    assert!(manager.previous(601_000).unwrap().is_none());
    drop(manager);

    let restarted = DiscoverySecret::load(&path, NETWORK).unwrap();
    assert_eq!(restarted.current().unwrap().as_bytes(), &second[..]);
    assert!(restarted.previous(1_001).unwrap().is_none());
    drop(restarted);
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn rotation_rejects_an_out_of_range_overlap_without_publishing() {
    let root = tempdir();
    let path = root.join("discovery");
    let mut manager = DiscoverySecret::create(&path, NETWORK).unwrap();
    let before = *manager.current().unwrap().as_bytes();
    assert!(manager.rotate(0, DISCOVERY_OVERLAP_MS_MAX + 1).is_err());
    assert_eq!(manager.current().unwrap().as_bytes(), &before[..]);
    assert!(manager.previous(1).unwrap().is_none());
    // zero overlap is allowed and keeps no previous key
    manager.rotate(5, 0).unwrap();
    assert!(manager.previous(5).unwrap().is_none());
    drop(manager);
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn unsafe_records_directories_and_locks_are_rejected() {
    let root = tempdir();
    let path = root.join("discovery");
    drop(DiscoverySecret::create(&path, NETWORK).unwrap());
    let original = std::fs::read(&path).unwrap();

    let mut corrupt = original.clone();
    corrupt[36] ^= 1;
    std::fs::write(&path, &corrupt).unwrap();
    assert!(DiscoverySecret::load(&path, NETWORK).is_err());

    std::fs::write(&path, &original).unwrap();
    assert!(DiscoverySecret::load(&path, OTHER).is_err());
    assert!(DiscoverySecret::load(&path, NETWORK).is_ok());

    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o640)).unwrap();
    assert!(DiscoverySecret::load(&path, NETWORK).is_err());
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();

    let mut longer = original.clone();
    longer.push(0);
    std::fs::write(&path, &longer).unwrap();
    assert!(DiscoverySecret::load(&path, NETWORK).is_err());
    std::fs::write(&path, &original[..RECORD_BYTES - 1]).unwrap();
    assert!(DiscoverySecret::load(&path, NETWORK).is_err());
    std::fs::write(&path, &original).unwrap();

    std::os::unix::fs::symlink(&path, root.join("link")).unwrap();
    assert!(DiscoverySecret::load(&root.join("link"), NETWORK).is_err());
    fifo(&root.join("pipe"));
    assert!(DiscoverySecret::load(&root.join("pipe"), NETWORK).is_err());
    fifo(&root.join("fifo.lock"));
    assert!(DiscoverySecret::load(&root.join("fifo"), NETWORK).is_err());

    std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o770)).unwrap();
    assert!(DiscoverySecret::load(&path, NETWORK).is_err());
    std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
    assert!(DiscoverySecret::load(&path, NETWORK).is_ok());
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn one_manager_holds_the_stable_lock_across_a_record_rename() {
    let root = tempdir();
    let path = root.join("discovery");
    let manager = DiscoverySecret::create(&path, NETWORK).unwrap();
    assert!(DiscoverySecret::load(&path, NETWORK).is_err());
    assert!(DiscoverySecret::create(&path, NETWORK).is_err());
    drop(manager);

    let mut manager = DiscoverySecret::load(&path, NETWORK).unwrap();
    manager.rotate(0, 1_000).unwrap();
    // The record inode changed; the lock must still cover the path.
    assert!(DiscoverySecret::load(&path, NETWORK).is_err());
    drop(manager);
    assert!(DiscoverySecret::load(&path, NETWORK).is_ok());
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn failed_persistence_never_publishes_or_reports_success() {
    let root = tempdir();
    let path = root.join("discovery");
    let mut manager = DiscoverySecret::create(&path, NETWORK).unwrap();
    let original = std::fs::read(&path).unwrap();
    let before = *manager.current().unwrap().as_bytes();

    std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o500)).unwrap();
    assert!(manager.rotate(1, 1_000).is_err());
    std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
    assert_eq!(manager.current().unwrap().as_bytes(), &before[..]);
    assert!(manager.previous(2).unwrap().is_none());
    assert_eq!(std::fs::read(&path).unwrap(), original);

    // A rename that cannot be followed by a directory fsync is not a success: the manager stops.
    manager.fail_next_dir_sync();
    assert!(manager.rotate(3, 1_000).is_err());
    assert!(manager.current().is_err());
    assert!(manager.previous(4).is_err());
    assert!(manager.rotate(5, 1_000).is_err());
    drop(manager);
    std::fs::remove_dir_all(root).unwrap();
}
