//! 由集成测试工具启动的隔离网络实验进程。
use std::process::ExitCode;

mod dual;
mod failover;
mod helpers;
mod hidden;
mod peer;
mod probe;
mod relay;
#[cfg(target_os = "linux")]
mod tun_forwarding;

#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

const USAGE: &str = "Usage:
  network-fixture [--json] <nat_stun|nat_peer|nat_relay|nat_hidden|nat_dual|nat_failover>
  network-fixture tun-forwarding <a-pid> <a-inode> <b-pid> <b-inode> [udp|tcp [1280|1500]]";

fn main() -> ExitCode {
    let args: Vec<_> = std::env::args().skip(1).collect();
    #[cfg(target_os = "linux")]
    if let [mode, rest @ ..] = args.as_slice()
        && mode == "tun-forwarding"
    {
        return match tun_forwarding::run(rest) {
            Ok(()) => ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("TUN_FORWARDING_FAILED: {error}");
                ExitCode::FAILURE
            }
        };
    }
    let mode = match args.as_slice() {
        [flag] if flag == "--help" || flag == "-h" => {
            println!("{USAGE}");
            return ExitCode::SUCCESS;
        }
        [mode] => mode.as_str(),
        [flag, mode] if flag == "--json" => mode.as_str(),
        _ => "",
    };
    let report = match mode {
        "nat_stun" => probe::run(),
        "nat_peer" => peer::run(),
        "nat_relay" => relay::run(),
        "nat_hidden" => hidden::run(),
        "nat_dual" => dual::run(),
        "nat_failover" => failover::run(),
        _ => {
            eprintln!("{USAGE}");
            return ExitCode::from(2);
        }
    };
    println!("{}", report.line());
    report.exit_code().into()
}
