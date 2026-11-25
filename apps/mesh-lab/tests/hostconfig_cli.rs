//! 宿主配置生成器的非 root 路径：参数形状与绝对路径检查，不触碰服务账户或写入文件。
//!
//! 需要 root 的成功写入与账户解析不在这里跑：CI 既没有 root，也没有 `bee` 账户。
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
            u64::from_be_bytes(mesh_core::random().unwrap())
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
            env!("CARGO_BIN_EXE_mesh-lab"),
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
    dir.join("host.json").to_string_lossy().into_owned()
}

#[test]
fn missing_extra_or_relative_arguments_fail_before_any_file_is_written() {
    let owned = Owned::new("arguments");
    let dir = &owned.0;
    let output = host_config(dir);
    let output = output.as_str();
    let member = dir.join("member.json").to_string_lossy().into_owned();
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
        // 输出路径出现在选项之前。
        (
            &[output, "--prefix", "172.29.0.0/16"][..],
            "BAD_PROVISION_ARGUMENTS",
        ),
        // 两个位置参数。
        (&[output, output][..], "BAD_PROVISION_ARGUMENTS"),
        // 缺 `--prefix` 的值之后还跟着位置参数。
        (
            &["--tun-name", "bee", output, "extra"][..],
            "BAD_PROVISION_ARGUMENTS",
        ),
        // 相对输出路径在参数阶段就被拒。
        (&["host.json"][..], "BAD_PROVISION_CONFIG"),
        // 相对成员配置路径同样被拒。
        (
            &["--member-config", "member.json", output][..],
            "BAD_PROVISION_CONFIG",
        ),
        // 只是把绝对路径写错位置也不行。
        (
            &["--member-config", member.as_str()][..],
            "BAD_PROVISION_ARGUMENTS",
        ),
    ] {
        let arguments: Vec<&OsStr> = arguments.iter().map(OsStr::new).collect();
        assert_eq!(rejected(cli(&arguments)), expected, "{arguments:?}");
        assert!(!dir.join("host.json").exists(), "{arguments:?}");
    }
}

#[test]
fn the_entry_needs_root_before_it_touches_the_service_account() {
    let owned = Owned::new("root");
    let dir = &owned.0;
    let output = host_config(dir);
    // 参数本身合法，但普通用户的 euid 不是 0：先报 root 要求，再谈账户与写入。
    // 以 root 跑测试时这条不成立，此时跳过而不是假装通过。
    // SAFETY: geteuid 只读取本进程的有效用户 ID。
    if unsafe { libc::geteuid() } == 0 {
        return;
    }
    assert_eq!(
        rejected(cli(&[
            OsStr::new("--prefix"),
            OsStr::new("172.29.0.0/16"),
            OsStr::new(&output),
        ])),
        "HOST_CONFIG_REQUIRES_ROOT"
    );
    assert!(!dir.join("host.json").exists());
}
