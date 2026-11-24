//! One-shot CLI responses must be written before process exit.
#![cfg(target_os = "linux")]
use std::{fs, process::Command};

#[test]
fn guest_key_cli_finishes_its_json_response_before_exiting() {
    let nonce = u64::from_be_bytes(mesh_core::random().unwrap());
    let path = std::env::temp_dir().join(format!("bee-cli-guest-{}-{nonce:x}", std::process::id()));
    let network = "07".repeat(32);
    let output = Command::new(env!("CARGO_BIN_EXE_mesh-lab"))
        .args(["guest-key", &network])
        .arg(&path)
        .output()
        .unwrap();
    let cleanup = fs::remove_file(&path);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    cleanup.unwrap();
    let response: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(response["event"], "guest_key");
    assert_eq!(response["authority_private_exported"], false);
    assert_eq!(response["public"].as_str().unwrap().len(), 64);
    assert_eq!(response["guest"].as_str().unwrap().len(), 64);
}

#[test]
fn member_cli_does_not_offer_network_fixture_modes() {
    let run = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_mesh-lab"))
            .args(args)
            .env_clear()
            .output()
            .unwrap()
    };
    let help = run(&["--help"]);
    assert!(help.status.success());
    let help = String::from_utf8(help.stdout).unwrap();
    for mode in [
        "tun-forwarding",
        "nat_stun",
        "nat_peer",
        "nat_relay",
        "nat_hidden",
        "nat_dual",
        "nat_failover",
    ] {
        assert!(!help.split_whitespace().any(|word| word == mode), "{mode}");
        let rejected = run(&["--json", mode]);
        assert_eq!(rejected.status.code(), Some(2), "{mode}");
        assert!(rejected.stdout.is_empty(), "{mode}");
    }
}
