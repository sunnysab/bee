//! 桥的可执行入口：从 fd 3 接管 systemd 传入的连接，服务到空闲超时。
//!
//! 生产环境里这个进程只由 `bee-apiary@.service` 的 `Accept=yes` 实例拉起，参数全部
//! 使用默认值；三个 socket 路径参数只供本机调试。

use bee_apiary_bridge::{
    Bridge, BridgeConfig,
    bee::SocketBee,
    key,
    systemd::SystemdUnit,
};
use std::{
    env,
    os::fd::FromRawFd,
    os::unix::net::UnixStream,
    path::PathBuf,
    process::ExitCode,
};

const USAGE: &str = "\
用法: bee-apiary-bridge [--member-socket PATH] [--admin-socket PATH] [--admin-key PATH]

由 bee-apiary.socket (Accept=yes) 拉起,从 fd 3 接管已接受的连接。
三个路径参数只用于本机调试,生产环境不需要。";

/// 程序入口。
fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("bee-apiary-bridge: {message}");
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<(), String> {
    let Some(arguments) = Arguments::parse(env::args().skip(1))? else {
        println!("{USAGE}");
        return Ok(());
    };
    let stream = activated_stream()?;
    let config = BridgeConfig {
        member_socket: arguments.member_socket,
        admin_socket: arguments.admin_socket,
        admin_key: arguments.admin_key,
        ..BridgeConfig::default()
    };
    let key = key::load(&config.admin_key);
    let bee = SocketBee::new(config.member_socket.clone(), config.admin_socket.clone());
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|error| format!("无法创建异步运行时: {error}"))?;
    let bridge = Bridge::new(bee, SystemdUnit::bee(), key, config);
    runtime
        .block_on(bridge.serve(stream))
        .map_err(|error| format!("连接处理失败: {error}"))
}

/// 命令行参数；`None` 表示只需要打印用法。
struct Arguments {
    member_socket: PathBuf,
    admin_socket: PathBuf,
    admin_key: PathBuf,
}

impl Arguments {
    fn parse(arguments: impl Iterator<Item = String>) -> Result<Option<Self>, String> {
        let defaults = BridgeConfig::default();
        let mut parsed = Self {
            member_socket: defaults.member_socket,
            admin_socket: defaults.admin_socket,
            admin_key: defaults.admin_key,
        };
        let mut arguments = arguments;
        while let Some(argument) = arguments.next() {
            let target = match argument.as_str() {
                "--member-socket" => &mut parsed.member_socket,
                "--admin-socket" => &mut parsed.admin_socket,
                "--admin-key" => &mut parsed.admin_key,
                "--help" | "-h" => return Ok(None),
                _ => return Err(format!("未知参数 {argument}\n\n{USAGE}")),
            };
            let value = arguments
                .next()
                .ok_or_else(|| format!("{argument} 缺少路径\n\n{USAGE}"))?;
            *target = PathBuf::from(value);
        }
        Ok(Some(parsed))
    }
}

/// 从 fd 3 接管 systemd 传入的已接受连接。
///
/// `bee-apiary@.service` 用 `Accept=yes` 起实例，systemd 设置 `LISTEN_PID`/
/// `LISTEN_FDS` 并把连接固定放在 fd 3。fd 3 从未被本进程打开过，接管后由
/// `UnixStream` 负责关闭。
fn activated_stream() -> Result<tokio::net::UnixStream, String> {
    let pid = env::var("LISTEN_PID")
        .ok()
        .and_then(|value| value.parse::<u32>().ok());
    if pid != Some(std::process::id()) {
        return Err("LISTEN_PID 不指向本进程；请由 bee-apiary.socket 拉起".to_owned());
    }
    if env::var("LISTEN_FDS").ok().as_deref() != Some("1") {
        return Err("需要恰好一个由 systemd 传入的套接字".to_owned());
    }
    // SAFETY: fcntl 只查询 fd 3 的描述符标志，没有指针参数。
    if unsafe { libc::fcntl(3, libc::F_GETFD) } < 0 {
        return Err("fd 3 未打开".to_owned());
    }
    // SAFETY: fd 3 由 systemd 按 LISTEN_FDS=1 传入，本进程此前没有打开过它。
    let stream = unsafe { UnixStream::from_raw_fd(3) };
    stream
        .set_nonblocking(true)
        .map_err(|error| format!("无法把 fd 3 设为非阻塞: {error}"))?;
    tokio::net::UnixStream::from_std(stream)
        .map_err(|error| format!("fd 3 不是可用的 Unix 套接字: {error}"))
}
