//! 版本信息只在构建时读取。源码归档没有本仓库的 Git 元数据时省略提交号。
use std::{env, fs, path::PathBuf, process::Command};

fn commit() -> Option<String> {
    let root = PathBuf::from(env::var_os("CARGO_MANIFEST_DIR")?)
        .parent()?
        .parent()?
        .to_owned();
    if !root.join(".git").exists() {
        return None;
    }
    let git = |args: &[&str]| {
        let output = Command::new("git")
            .current_dir(&root)
            .args(args)
            .output()
            .ok()?;
        if !output.status.success() {
            return None;
        }
        String::from_utf8(output.stdout)
            .ok()
            .map(|line| line.trim().to_owned())
    };
    // 让 Git 定位工作树的 HEAD 和共享的分支引用，不扫描源码或工作区改动。
    let branch = git(&["symbolic-ref", "-q", "HEAD"]);
    for name in ["HEAD", "logs/HEAD", "packed-refs"]
        .into_iter()
        .chain(branch.as_deref())
    {
        let path = git(&["rev-parse", "--git-path", name])?;
        if !path.contains(['\r', '\n']) && root.join(&path).is_file() {
            println!("cargo:rerun-if-changed={}", root.join(path).display());
        }
    }
    git(&["rev-parse", "--verify", "HEAD"])
}

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    let target = env::var("TARGET").expect("Cargo target");
    let rustc = Command::new(env::var_os("RUSTC").expect("Cargo rustc"))
        .arg("--version")
        .output()
        .expect("rustc --version");
    assert!(rustc.status.success(), "rustc --version");
    let rustc = String::from_utf8(rustc.stdout).expect("rustc version");
    let path = PathBuf::from(env::var_os("OUT_DIR").expect("Cargo output directory"));
    fs::write(path.join("version.rs"), format!(
        "pub const TARGET: &str = {target:?};\npub const RUSTC: &str = {:?};\npub const COMMIT: Option<&str> = {:?};\n",
        rustc.trim(), commit(),
    )).expect("write build metadata");
}
