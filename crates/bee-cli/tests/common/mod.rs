//! Fixtures shared by the Linux CLI integration tests.
#![allow(dead_code, reason = "each integration test crate uses a subset of these fixtures")]

use std::{
    ffi::OsStr,
    fs::{self, DirBuilder, Permissions},
    io::Write,
    os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    process::{Command, Output},
    time::{SystemTime, UNIX_EPOCH},
};

pub struct OwnedDir(tempfile::TempDir);

impl OwnedDir {
    pub fn new(prefix: &str) -> Self {
        // 临时根目录可能是符号链接，短前缀为 Unix socket 留出空间。
        let root = std::env::temp_dir().canonicalize().unwrap();
        Self(tempfile::Builder::new().prefix(prefix).tempdir_in(root).unwrap())
    }

    pub fn path(&self) -> &Path {
        self.0.path()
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
    bee_core::encoding::hex(bytes)
}

pub fn wall() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs()
}

/// v2 控制帧测试端：读取真实请求帧并按方法编码响应帧。
pub mod control {
    use bee_control_json::response_from_value;
    use bee_control_protocol::{codec, frame, method_meta};
    use serde_json::Value;
    use std::io::{self, Read, Write};

    pub struct Request {
        pub id: String,
        pub method: String,
        pub params: Value,
        pub idempotency_key: Option<String>,
    }

    fn invalid(message: impl Into<String>) -> io::Error {
        io::Error::new(io::ErrorKind::InvalidData, message.into())
    }

    pub fn read_request(stream: &mut impl Read) -> io::Result<Request> {
        let mut header = [0u8; 6];
        stream.read_exact(&mut header)?;
        let length = u32::from_be_bytes(header[..4].try_into().expect("four bytes"));
        if !frame::valid_length_field(length) {
            return Err(invalid("invalid frame length"));
        }
        let payload_len = frame::validate_header(length, header[4], header[5])
            .map_err(|error| invalid(format!("invalid frame header: {}", error.message())))?;
        if header[5] != frame::KIND_REQUEST {
            return Err(invalid("expected request frame"));
        }
        let mut payload = vec![0u8; payload_len];
        stream.read_exact(&mut payload)?;
        let request = codec::decode_request(&payload)
            .map_err(|error| invalid(format!("invalid request: {}", error.message())))?;
        let params = bee_control_json::params_json(&request.operation);
        Ok(Request {
            id: request.id,
            method: request.method.name.to_owned(),
            params,
            idempotency_key: request.idempotency_key,
        })
    }

    pub fn write_response(stream: &mut impl Write, method: &str, envelope: &Value) -> io::Result<()> {
        let meta = method_meta(method).ok_or_else(|| invalid("unknown method"))?;
        let response = response_from_value(Some(meta), envelope)
            .map_err(|error| invalid(format!("invalid response: {}", error.message())))?;
        let encoded = codec::encode_response_frame(&response)
            .map_err(|error| invalid(format!("response encoding failed: {}", error.message())))?;
        stream.write_all(&encoded)
    }

    pub fn request_value(request: &Request) -> Value {
        let mut value = serde_json::json!({
            "v": 1,
            "id": request.id,
            "method": request.method,
            "params": request.params,
        });
        if let Some(key) = &request.idempotency_key {
            value["idempotency_key"] = Value::String(key.clone());
        }
        value
    }
}

pub mod onboarding {
    use super::{Output, wall};
    use bee_core::{
        identity::Identity,
        membership::{Ticket, TicketClaims},
    };
    use serde_json::Value;

    pub fn ticket(authority: &Identity, network: [u8; 6], subject: [u8; 32], revoked: bool) -> Vec<u8> {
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
