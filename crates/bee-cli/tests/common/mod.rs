//! Fixtures shared by the Linux CLI integration tests.
#![allow(
    dead_code,
    reason = "each integration test crate uses a subset of these fixtures"
)]

use std::{
    ffi::OsStr,
    fs::{self, DirBuilder, Permissions},
    io::Write,
    os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    process::{Command, Output},
    time::{SystemTime, UNIX_EPOCH},
};

pub struct OwnedDir(PathBuf);

impl OwnedDir {
    pub fn new(prefix: &str) -> Self {
        let nonce = u64::from_be_bytes(bee_core::random().unwrap());
        // The temp root may be a symlink. A short prefix leaves room for Unix socket names.
        let root = std::env::temp_dir().canonicalize().unwrap();
        Self(directory(&root, &format!("{prefix}-{nonce:016x}")))
    }

    pub fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for OwnedDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

pub fn directory(parent: &Path, name: &str) -> PathBuf {
    let path = parent.join(name);
    DirBuilder::new().mode(0o700).create(&path).unwrap();
    path
}

pub fn write(path: &Path, bytes: &[u8]) {
    fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .unwrap()
        .write_all(bytes)
        .unwrap();
}

/// Replace a test fixture, not an output file owned by the CLI.
pub fn rewrite(path: &Path, bytes: &[u8]) {
    fs::remove_file(path).unwrap();
    write(path, bytes);
}

pub fn mode(path: &Path) -> u32 {
    fs::symlink_metadata(path).unwrap().permissions().mode() & 0o777
}

pub fn set_mode(path: impl AsRef<Path>, mode: u32) {
    fs::set_permissions(path, Permissions::from_mode(mode)).unwrap();
}

pub fn bounded_bee(deadline: &str) -> Command {
    let mut command = Command::new("timeout");
    command.args(["--kill-after=1s", deadline, env!("CARGO_BIN_EXE_bee")]);
    command
}

pub fn bee_command() -> Command {
    bounded_bee("10s")
}

pub fn cli(args: &[impl AsRef<OsStr>]) -> Output {
    bee_command().args(args).output().unwrap()
}

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

pub fn wall() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

pub mod onboarding {
    use super::{Output, wall};
    use bee_core::{
        identity::Identity,
        membership::{Ticket, TicketClaims},
    };
    use serde_json::Value;

    pub fn ticket(
        authority: &Identity,
        network: [u8; 32],
        subject: [u8; 32],
        revoked: bool,
    ) -> Vec<u8> {
        Ticket::sign(
            TicketClaims {
                network,
                subject,
                revision: if revoked { 2 } else { 1 },
                not_before: wall().saturating_sub(1),
                expires: u64::MAX,
                relay: !revoked,
                data: !revoked,
                revoked,
            },
            authority,
        )
        .unwrap()
        .encode()
        .unwrap()
    }

    pub fn success(output: Output) -> Value {
        assert!(output.status.success(), "{output:?}");
        assert!(output.stderr.is_empty(), "{output:?}");
        let line = String::from_utf8(output.stdout).unwrap();
        assert_eq!(line.lines().count(), 1, "{line}");
        serde_json::from_str(&line).unwrap()
    }

    pub fn rejected(output: Output) -> String {
        assert_eq!(output.status.code(), Some(1), "{output:?}");
        assert!(output.stdout.is_empty(), "{output:?}");
        let error = String::from_utf8(output.stderr).unwrap();
        error
            .strip_prefix("ONBOARDING_FAILED: ")
            .unwrap_or_else(|| panic!("unexpected stderr: {error}"))
            .trim_end()
            .to_owned()
    }
}
