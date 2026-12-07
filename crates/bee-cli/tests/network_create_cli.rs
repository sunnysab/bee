//! Offline network creation and signed genesis snapshots.
#![cfg(target_os = "linux")]

mod common;

use bee_core::{
    identity::network_id,
    management::{PoolKind, State},
};
use common::{OwnedDir, bee_command, hex, mode};
use std::{fs, os::unix::process::CommandExt, path::Path, process::Output};

fn create(dir: &Path, name: &str, cidrs: &[&str]) -> Output {
    let mut command = bee_command();
    command.args(["network", "create", "--name", name]);
    for cidr in cidrs {
        command.args(["--cidr", cidr]);
    }
    command.arg(dir).output().unwrap()
}

fn success(output: &Output) {
    assert!(output.status.success(), "{output:?}");
}

fn rejected(output: &Output, message: &str) {
    assert!(!output.status.success(), "{output:?}");
    assert!(
        String::from_utf8_lossy(&output.stderr).contains(message),
        "{output:?}"
    );
}

fn snapshot(dir: &Path) -> State {
    let config: toml_edit::DocumentMut = fs::read_to_string(dir.join("network.toml"))
        .unwrap()
        .parse()
        .unwrap();
    let authority = bee_node::identity::load(&dir.join("authority.identity")).unwrap();
    let network = network_id(&authority.public());
    assert_eq!(config["network"].as_str(), Some(hex(&network).as_str()));
    assert_eq!(
        config["authority"].as_str(),
        Some(hex(&authority.public()).as_str())
    );
    let bytes = fs::read(dir.join("genesis.snap")).unwrap();
    assert_eq!(&bytes[..4], b"SNAP");
    let mut state = State::new(network, authority.public(), 1).unwrap();
    state.install_snapshot(&bytes).unwrap();
    let expected_pools = config["pools"].as_array_of_tables().unwrap().len();
    assert_eq!(state.head().0, expected_pools as u64);
    assert_eq!(state.pools().len(), expected_pools);
    assert_eq!(state.retained_commit_count(), 0);
    let mut corrupted = bytes.clone();
    *corrupted.last_mut().unwrap() ^= 1;
    let mut verifier = State::new(network, authority.public(), 1).unwrap();
    assert!(verifier.install_snapshot(&corrupted).is_err());
    assert!(state.configured_members().is_empty());
    assert!(state.claims().is_empty());
    state
}

#[test]
fn creates_private_identity_config_and_verified_snapshot() {
    let root = OwnedDir::new("bee-network-create");
    let dir = root.path().join("network");
    let output = create(&dir, "test-net", &["10.88.0.0/24"]);
    success(&output);
    assert_eq!(
        String::from_utf8_lossy(&output.stdout),
        "CIDR: 10.88.0.0/24\n"
    );
    assert_eq!(mode(&dir), 0o700);
    for file in ["authority.identity", "network.toml", "genesis.snap"] {
        assert_eq!(mode(&dir.join(file)), 0o600);
    }
    assert_eq!(fs::read_dir(&dir).unwrap().count(), 3);
    let config: toml_edit::DocumentMut = fs::read_to_string(dir.join("network.toml"))
        .unwrap()
        .parse()
        .unwrap();
    assert_eq!(config["name"].as_str(), Some("test-net"));
    assert_eq!(config["epoch"].as_integer(), Some(1));
    let pools = config["pools"].as_array_of_tables().unwrap();
    assert_eq!(pools.len(), 1);
    let pool = pools.get(0).unwrap();
    assert_eq!(pool["realm"].as_str(), config["realm"].as_str());
    assert_ne!(config["realm"].as_str().unwrap(), "0".repeat(32));
    assert_ne!(pool["pool"].as_str().unwrap(), "0".repeat(32));
    assert_eq!(pool["cidr"].as_str(), Some("10.88.0.0/24"));
    let state = snapshot(&dir);
    assert_eq!(state.head().0, 1);
    let pools = state.pools();
    assert_eq!(pools.len(), 1);
    assert_eq!(pools[0].address.to_string(), "10.88.0.0");
    assert_eq!(pools[0].prefix_len, 24);
    assert_eq!(pools[0].kind, PoolKind::Member);
    assert_eq!(pools[0].lease_secs, 3600);
}

#[test]
fn generates_ula_by_default_and_reports_copyable_cidr() {
    let root = OwnedDir::new("bee-network-ula");
    let dir = root.path().join("network");
    let output = create(&dir, "ula", &[]);
    success(&output);
    let config: toml_edit::DocumentMut = fs::read_to_string(dir.join("network.toml"))
        .unwrap()
        .parse()
        .unwrap();
    let cidr = config["pools"][0]["cidr"].as_str().unwrap();
    assert!(cidr.starts_with("fd") && cidr.ends_with("/48"));
    assert_eq!(
        String::from_utf8_lossy(&output.stdout),
        format!("CIDR: {cidr}\n")
    );
    assert_eq!(snapshot(&dir).pools().len(), 1);
}

#[test]
fn supports_ipv4_and_ipv6_pools_and_rejects_overlap_and_excess() {
    let root = OwnedDir::new("bee-network-multi");
    let dir = root.path().join("network");
    success(&create(
        &dir,
        "dual",
        &["10.88.0.0/24", "fd12:3456:789a::/48"],
    ));
    let state = snapshot(&dir);
    assert_eq!(state.head().0, 2);
    assert_eq!(state.pools().len(), 2);
    let overlap = root.path().join("overlap");
    rejected(
        &create(&overlap, "dual", &["10.88.0.0/24", "10.88.0.0/25"]),
        "must not overlap",
    );
    let excess = root.path().join("excess");
    rejected(
        &create(&excess, "dual", &["10.1.0.0/24"; 5]),
        "at most four",
    );
    assert!(!overlap.exists() && !excess.exists());
}

#[test]
fn rejects_existing_path_without_touching_contents() {
    let root = OwnedDir::new("bee-network-exists");
    let dir = root.path().join("existing");
    fs::create_dir(&dir).unwrap();
    fs::write(dir.join("keep"), b"unchanged").unwrap();
    rejected(
        &create(&dir, "test", &["10.88.0.0/24"]),
        "NETWORK_CREATE_PATH_EXISTS",
    );
    assert_eq!(fs::read(dir.join("keep")).unwrap(), b"unchanged");
    assert_eq!(fs::read_dir(&dir).unwrap().count(), 1);
    assert_eq!(fs::read_dir(root.path()).unwrap().count(), 1);
}

#[test]
fn rejects_invalid_names_and_cidrs_with_specific_reasons() {
    let root = OwnedDir::new("bee-network-invalid");
    let dir = root.path().join("network");
    for name in ["", "-bad", "bad name", &"a".repeat(65)] {
        rejected(
            &create(&dir, name, &["10.88.0.0/24"]),
            "NETWORK_NAME_INVALID",
        );
    }
    for (cidr, reason) in [
        ("not-a-cidr", "expected IP/prefix"),
        ("10.88.0.1/24", "host bits"),
        ("0.0.0.0/0", "default route"),
        ("127.0.0.0/8", "loopback"),
        ("198.18.0.0/16", "VIP"),
        ("2001:db8::/48", "ULA"),
        ("fd00::/32", "/48"),
    ] {
        let output = create(&dir, "test", &[cidr]);
        rejected(&output, "NETWORK_CIDR_INVALID");
        rejected(&output, reason);
    }
    assert!(!dir.exists());
    assert_eq!(fs::read_dir(root.path()).unwrap().count(), 0);
}

#[test]
fn write_failure_removes_temporary_directory() {
    let root = OwnedDir::new("bee-network-write-failure");
    let dir = root.path().join("network");
    let mut command = bee_command();
    command
        .args([
            "network",
            "create",
            "--name",
            "test",
            "--cidr",
            "10.88.0.0/24",
        ])
        .arg(&dir);
    // SAFETY: the child only calls async-signal-safe libc functions before exec.
    unsafe {
        command.pre_exec(|| {
            libc::signal(libc::SIGXFSZ, libc::SIG_IGN);
            let limit = libc::rlimit {
                rlim_cur: 1,
                rlim_max: 1,
            };
            if libc::setrlimit(libc::RLIMIT_FSIZE, &limit) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let output = command.output().unwrap();
    assert!(!output.status.success(), "{output:?}");
    assert!(!dir.exists());
    assert_eq!(fs::read_dir(root.path()).unwrap().count(), 0);
}
