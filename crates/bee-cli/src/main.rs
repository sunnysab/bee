#[cfg(any(target_os = "linux", windows))]
mod bench_cli;
mod cli;
#[cfg(target_os = "linux")]
mod inspect;
#[cfg(target_os = "linux")]
mod onboarding;
#[cfg(target_os = "linux")]
mod provision;

/// 编译期记录的提交号；没有可识别 Git 来源时为空。
fn build_commit() -> Option<&'static str> {
    let commit = env!("MESH_GIT_COMMIT");
    (!commit.is_empty()).then_some(commit)
}

/// 编译期记录的 tracked 改动状态；来源不明时为 `None`，不假装干净。
fn build_dirty() -> Option<bool> {
    match env!("MESH_GIT_DIRTY") {
        "dirty" => Some(true),
        "clean" => Some(false),
        _ => None,
    }
}

/// 版本行只拼编译期常量，运行目录和本机是否有 git 都不影响结果。
fn version_line() -> String {
    let version = env!("CARGO_PKG_VERSION");
    let rustc = env!("MESH_RUSTC_VERSION");
    match build_commit() {
        Some(commit) => {
            // 只报告有没有 tracked 改动；来源不明时写明 unknown，不假定干净。
            let state = match build_dirty() {
                Some(true) => ", dirty",
                Some(false) => "",
                None => ", dirty unknown",
            };
            format!(
                "bee {version} (commit {}{state}; {rustc})",
                &commit[..commit.len().min(12)]
            )
        }
        None => format!("bee {version} (no build-time git source; {rustc})"),
    }
}

#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

fn main() -> std::process::ExitCode {
    let args: Vec<_> = std::env::args().skip(1).collect();
    cli::run(&args)
}
