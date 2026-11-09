//! Process-level refusal checks need no host network or existing credentials.
#![cfg(target_os = "linux")]
use serde_json::json;
use std::{
    fs,
    io::Write,
    os::unix::fs::{DirBuilderExt, OpenOptionsExt},
    process::Command,
};

#[test]
fn daemon_and_legacy_configs_cannot_silently_use_each_others_lifecycle() {
    let directory = std::env::temp_dir().join(format!(
        "bee-daemon-cli-{}-{:x}",
        std::process::id(),
        u64::from_be_bytes(mesh_core::random().unwrap())
    ));
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&directory)
        .unwrap();
    for (index, mode, cfg) in [
        (
            0,
            "member-daemon",
            json!({"duration_seconds": 1, "control_socket": directory.join("control.sock")}),
        ),
        (
            1,
            "member",
            json!({"duration_seconds": 1, "control_socket": directory.join("control.sock")}),
        ),
        (2, "member-daemon", json!({})),
        (
            3,
            "member-daemon",
            json!({"control_socket": "relative.sock"}),
        ),
    ] {
        let path = directory.join(format!("{index}.json"));
        let mut file = fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(&path)
            .unwrap();
        write!(file, "{cfg}").unwrap();
        let result = Command::new("timeout")
            .args([
                "--kill-after=1s",
                "10s",
                env!("CARGO_BIN_EXE_mesh-lab"),
                mode,
            ])
            .arg(&path)
            .output()
            .unwrap();
        assert_eq!(result.status.code(), Some(1), "{result:?}");
        assert!(result.stdout.is_empty());
        assert!(!directory.join("control.sock").exists());
    }
    fs::remove_dir_all(directory).unwrap();
}

#[test]
fn help_lists_the_daemon_and_local_control_entries() {
    let result = Command::new(env!("CARGO_BIN_EXE_mesh-lab"))
        .arg("--help")
        .output()
        .unwrap();
    assert!(result.status.success());
    let help = String::from_utf8(result.stdout).unwrap();
    for command in [
        "member-daemon <config>",
        "member-daemon-native <config> <permit>",
        "control <socket> <command-json>",
    ] {
        assert!(help.contains(command));
    }
}
