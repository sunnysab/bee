//! 由集成测试工具启动的隔离网络实验进程。
use std::process::ExitCode;

mod dual;
mod failover;
mod hidden;
mod peer;
mod probe;
mod relay;
#[cfg(target_os = "linux")]
mod tun_forwarding;

#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

const USAGE: &str = "Usage: network-fixture [--json] <tun-forwarding|nat_stun|nat_peer|nat_relay|nat_hidden|nat_dual|nat_failover>";

fn main() -> ExitCode {
    let args: Vec<_> = std::env::args().skip(1).collect();
    let mode = match args.as_slice() {
        [flag] if flag == "--help" || flag == "-h" => {
            println!("{USAGE}");
            return ExitCode::SUCCESS;
        }
        [mode] => mode.as_str(),
        [flag, mode] if flag == "--json" => mode.as_str(),
        _ => "",
    };
    let (line, code) = match mode {
        #[cfg(target_os = "linux")]
        "tun-forwarding" => {
            return match tun_forwarding::run() {
                Ok(()) => ExitCode::SUCCESS,
                Err(error) => {
                    eprintln!("TUN_FORWARDING_FAILED: {error}");
                    ExitCode::FAILURE
                }
            };
        }
        "nat_stun" => {
            let report = probe::run();
            (report.line(), report.exit_code())
        }
        "nat_peer" => {
            let report = peer::run();
            (report.line(), report.exit_code().into())
        }
        "nat_relay" => {
            let report = relay::run();
            (report.line(), report.exit_code().into())
        }
        "nat_hidden" => {
            let report = hidden::run();
            (report.line(), report.exit_code().into())
        }
        "nat_dual" => {
            let report = dual::run();
            (report.line(), report.exit_code().into())
        }
        "nat_failover" => {
            let report = failover::run();
            (report.line(), report.exit_code().into())
        }
        _ => {
            eprintln!("{USAGE}");
            return ExitCode::from(2);
        }
    };
    println!("{line}");
    code
}
