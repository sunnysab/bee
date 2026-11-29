//! 编译期记录编译器版本和可识别的 Git 标识。
//!
//! 运行时不调用 `git`；结果写成 `rustc-env`，`--version` 和实验 JSON 只读这些常量。
use std::{
    env, fs,
    path::{Path, PathBuf},
    process::Command,
};

// Bee 的布局固定：仓库根下的 `crates/bee-cli` 就是本包的清单目录。
const PACKAGE_PATH: &str = "crates/bee-cli";
fn main() {
    let rustc = env::var_os("RUSTC").expect("Cargo supplies RUSTC");
    let output = Command::new(rustc)
        .arg("--version")
        .output()
        .expect("query build compiler");
    assert!(
        output.status.success(),
        "build compiler version unavailable"
    );
    let version = String::from_utf8(output.stdout).expect("compiler version is UTF-8");
    println!("cargo:rustc-env=MESH_RUSTC_VERSION={}", version.trim());

    let manifest_dir = PathBuf::from(
        env::var_os("CARGO_MANIFEST_DIR").expect("Cargo supplies CARGO_MANIFEST_DIR"),
    );
    let source = Source::detect(&manifest_dir);
    println!(
        "cargo:rustc-env=MESH_GIT_COMMIT={}",
        source.commit.as_deref().unwrap_or("")
    );
    println!(
        "cargo:rustc-env=MESH_GIT_DIRTY={}",
        match source.dirty {
            Some(true) => "dirty",
            Some(false) => "clean",
            None => "unknown",
        }
    );

    println!("cargo:rerun-if-changed=build.rs");
    for path in &source.watch {
        println!("cargo:rerun-if-changed={}", path.display());
    }
}

struct Source {
    commit: Option<String>,
    dirty: Option<bool>,
    watch: Vec<PathBuf>,
}

impl Source {
    /// 只接受“仓库根下 `crates/bee-cli` 就是本包”的 Bee 检出。
    ///
    /// 源码归档放进别的仓库时，`crates/bee-cli` 不等于本包清单目录，自然不匹配，
    /// 于是没有提交号也没有 dirty 信息，而不是借用外层仓库的。
    fn detect(manifest_dir: &Path) -> Self {
        let mut source = Self {
            commit: None,
            dirty: None,
            watch: Vec::new(),
        };
        let Some(root) = git(manifest_dir, &["rev-parse", "--show-toplevel"]) else {
            return source;
        };
        let root = PathBuf::from(root);
        if !same_path(&root.join(PACKAGE_PATH), manifest_dir) || !is_bee_checkout(&root) {
            return source;
        }
        source.commit = git(&root, &["rev-parse", "--verify", "HEAD"]);
        // 只记录 tracked 文件有没有改动，不保存文件名、内容或哈希。
        source.dirty = git(&root, &["status", "--porcelain", "--untracked-files=no"])
            .map(|changes| !changes.is_empty());
        // 引用、index 和 packed-refs 的位置由 Git 报告，常见检出和 worktree 都适用。
        for option in ["HEAD", "index", "packed-refs"] {
            if let Some(path) = git_path(&root, option) {
                push_existing(&mut source.watch, path);
            }
        }
        if let Some(reference) = git(&root, &["symbolic-ref", "-q", "HEAD"])
            && let Some(path) = git_path(&root, &reference)
        {
            push_existing(&mut source.watch, path);
        }
        // 当前引用从 packed 变 loose 时，首次写入的是原本不存在的松散描述文件，
        // 监视单个文件的约定会漏掉这一次。`refs` 目录迟到的目录变更一般能触发重建，
        // 但不保证：若这次变化之后紧跟的构建不改任何 tracked 文件也不动 index，
        // dirty 快照可能仍来自上一轮。常规 commit/checkout 会改 index，在覆盖范围内。
        for name in ["refs", "logs/HEAD"] {
            if let Some(path) = git_path(&root, name) {
                push_existing(&mut source.watch, path);
            }
        }
        // dirty 覆盖所有已跟踪文件，直接用 Git 的清单，不递归扫描仓库。
        for file in git_nul(&root, &["ls-files", "-z"]) {
            push_existing(&mut source.watch, root.join(file));
        }
        source.watch.sort();
        source.watch.dedup();
        source
    }
}

/// 固定仓库标志：清单列出 `crates/bee-cli`，并且该目录有已跟踪文件。
fn is_bee_checkout(root: &Path) -> bool {
    let manifest = fs::read_to_string(root.join("Cargo.toml")).unwrap_or_default();
    manifest.lines().any(|line| line.trim() == "[workspace]")
        && manifest.contains("\"crates/bee-cli\"")
        && git(root, &["ls-files", "--", PACKAGE_PATH]).is_some_and(|files| !files.is_empty())
}

/// `rev-parse --git-path` 解析出引用、index 等实际位置，不按 `.git` 拼路径。
fn git_path(root: &Path, name: &str) -> Option<PathBuf> {
    let path = PathBuf::from(git(root, &["rev-parse", "--git-path", name])?);
    Some(if path.is_absolute() {
        path
    } else {
        root.join(path)
    })
}

/// 只在生成阶段使用；没有 git 或仓库不可信时都算不可识别来源。
fn git(directory: &Path, args: &[&str]) -> Option<String> {
    let output = git_output(directory, args)?;
    Some(String::from_utf8_lossy(&output).trim_end().to_string())
}

/// NUL 分隔的路径列表，空白或换行不会破坏文件名。
fn git_nul(directory: &Path, args: &[&str]) -> Vec<String> {
    git_output(directory, args).map_or_else(Vec::new, |output| {
        String::from_utf8_lossy(&output)
            .split('\0')
            .filter(|path| !path.is_empty())
            .map(str::to_owned)
            .collect()
    })
}

fn git_output(directory: &Path, args: &[&str]) -> Option<Vec<u8>> {
    let output = Command::new("git")
        // 不让 `status` 顺手刷新 index，否则监视的 index 每轮构建都变。
        .arg("--no-optional-locks")
        .arg("-C")
        .arg(directory)
        .args(args)
        .stderr(std::process::Stdio::null())
        .output()
        .ok()?;
    output.status.success().then_some(output.stdout)
}

fn same_path(left: &Path, right: &Path) -> bool {
    match (fs::canonicalize(left), fs::canonicalize(right)) {
        (Ok(left), Ok(right)) => left == right,
        _ => false,
    }
}

fn push_existing(paths: &mut Vec<PathBuf>, path: PathBuf) {
    // Cargo 指令一行一条；非 UTF-8 或含换行的路径不能编码为重建输入。
    if path
        .to_str()
        .is_some_and(|path| !path.contains(['\r', '\n']))
        && path.exists()
    {
        paths.push(path);
    }
}
