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
