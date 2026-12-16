//! 宿主配置生成器的参数形状、绝对路径与写入权限。
#![cfg(target_os = "linux")]
use std::{
    ffi::OsStr,
    fs,
    os::unix::fs::DirBuilderExt,
    path::{Path, PathBuf},
    process::{Command, Output},
};

/// 每个测试自有的临时根目录；`temp_dir` 本身可能是符号链接，先规范化再用绝对路径。
struct Owned(PathBuf);
impl Owned {
    fn new(label: &str) -> Self {
        let path = std::env::temp_dir().join(format!(
            "bee-hostconfig-{label}-{}-{:x}",
            std::process::id(),
            u64::from_be_bytes(bee_core::random().unwrap())
        ));
        fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
        Self(path.canonicalize().unwrap())
    }
}
impl Drop for Owned {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn cli(arguments: &[&OsStr]) -> Output {
    Command::new("timeout")
        .args([
            "--kill-after=1s",
            "10s",
            env!("CARGO_BIN_EXE_bee"),
            "member",
            "host-config",
        ])
        .args(arguments)
        .output()
        .unwrap()
}

fn rejected(output: Output) -> String {
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty());
    let error = String::from_utf8(output.stderr).unwrap();
    error
        .strip_prefix("PROVISION_FAILED: ")
        .unwrap_or_else(|| panic!("unexpected stderr: {error}"))
        .trim_end()
        .to_owned()
}

fn host_config(dir: &Path) -> String {
    dir.join("host.toml").to_string_lossy().into_owned()
}

#[test]
fn missing_extra_or_relative_arguments_fail_before_any_file_is_written() {
    let owned = Owned::new("arguments");
    let dir = &owned.0;
    let output = host_config(dir);
    let output = output.as_str();
    let member = dir.join("member.toml").to_string_lossy().into_owned();
    // 每个用例自带一份期望错误码；形状由 `host-config` 后面的参数决定。
    for (arguments, expected) in [
        // 没有任何参数：连输出路径都没有。
        (&[][..], "BAD_PROVISION_ARGUMENTS"),
        // 选项缺值。
        (&["--prefix"][..], "BAD_PROVISION_ARGUMENTS"),
        // 未知选项。
        (
            &["--unknown", "value", output][..],
            "BAD_PROVISION_ARGUMENTS",
        ),
        // 输出路径之后仍须提供完整的选项值。
        (&[output, "--prefix"][..], "BAD_PROVISION_ARGUMENTS"),
        // 两个位置参数。
        (&[output, output][..], "BAD_PROVISION_ARGUMENTS"),
        // 缺 `--prefix` 的值之后还跟着位置参数。
        (
            &["--tun-name", "bee", output, "extra"][..],
            "BAD_PROVISION_ARGUMENTS",
        ),
        // 相对输出路径在参数阶段就被拒。
        (&["host.toml"][..], "BAD_PROVISION_CONFIG"),
        // 已移除指定成员配置的参数。
        (
            &["--member-config", "member.toml", output][..],
            "BAD_PROVISION_ARGUMENTS",
        ),
        // 旧参数即使给出完整的绝对路径也应被拒绝。
        (
            &["--member-config", member.as_str(), output][..],
            "BAD_PROVISION_ARGUMENTS",
        ),
        (
            &["--member-config", member.as_str()][..],
            "BAD_PROVISION_ARGUMENTS",
        ),
    ] {
        let arguments: Vec<&OsStr> = arguments.iter().map(OsStr::new).collect();
        let result = cli(&arguments);
        if expected == "BAD_PROVISION_ARGUMENTS" {
            assert_eq!(result.status.code(), Some(2), "{arguments:?}");
            assert!(result.stdout.is_empty());
            assert!(String::from_utf8_lossy(&result.stderr).starts_with("BAD_ARGUMENTS"));
        } else {
            assert_eq!(rejected(result), expected, "{arguments:?}");
        }
        assert!(!dir.join("host.toml").exists(), "{arguments:?}");
    }
}

#[test]
fn the_entry_needs_root_to_write_policy() {
    let owned = Owned::new("root");
    let dir = &owned.0;
    let output = host_config(dir);
    // 参数合法的普通用户请求在写文件前被拒。
    // 以 root 跑测试时这条不成立，此时跳过而不是假装通过。
    // SAFETY: geteuid 只读取本进程的有效用户 ID。
    if unsafe { libc::geteuid() } == 0 {
        return;
    }
    // 语义等价的 CIDR 拼写也必须走到同一个 root 检查，而不是在参数阶段被字符串规则拒绝。
    for prefix in ["172.29.0.0/16", "FD00::/8", "fd42:0006::/32", "10.0.0.0/08"] {
        assert_eq!(
            rejected(cli(&[
                OsStr::new("--prefix"),
                OsStr::new(prefix),
                OsStr::new(output.as_str()),
            ])),
            "HOST_CONFIG_REQUIRES_ROOT",
            "{prefix}"
        );
        assert!(!dir.join("host.toml").exists(), "{prefix}");
    }
}
