#[cfg(feature = "lab")]
use bee_node::experiment::{SCENARIOS, run};
#[cfg(feature = "lab")]
use serde_json::json;
#[cfg(feature = "lab")]
use std::{
    process::Command,
    time::{SystemTime, UNIX_EPOCH},
};

#[cfg(target_os = "linux")]
mod bench_cli;
#[cfg(target_os = "linux")]
mod inspect;
#[cfg(target_os = "linux")]
mod mgmt_cli;
#[cfg(target_os = "linux")]
mod onboarding;
#[cfg(target_os = "linux")]
mod provision;

/// 命令名、用法和一句话说明；顶层帮助和子命令帮助只共用这一份。
type CommandHelp = (&'static str, &'static str, &'static str);

const COMMANDS: &[CommandHelp] = &[
    #[cfg(target_os = "linux")]
    (
        "status",
        "bee status [--socket PATH] [--admin-key FILE] [--json]",
        "Print node status from the running member daemon; bee node status is the same command",
    ),
    (
        "init",
        "bee init <profile> <state-dir>",
        "Create this device identity from a trusted network profile; never replaces it",
    ),
    (
        "join",
        "bee join --ticket FILE --network PROFILE [--bootstrap HOST:PORT] [--bind ADDR [--bind ADDR]...] \
[--announce] [--replace-config] [--node-config | --config-output PATH] <state-dir>",
        "Write local member.toml, node.toml, or an explicit path from a ticket and trusted join \
profile",
    ),
    (
        "discovery",
        "bee discovery [--announce] [--secret FILE] <profile> <state-dir>",
        "Create the discovery secret and seed list for the pinned trusted bootstrap",
    ),
    (
        "member",
        "bee member [--policy FILE] <config>",
        "Run a member with the supplied configuration",
    ),
    (
        "member-native",
        "bee member-native [--policy FILE] <config> [alias of member]",
        "Run a member against an explicit host policy file",
    ),
    (
        "member-daemon",
        "bee member-daemon [--policy FILE] <config>",
        "Run until a local stop command or SIGINT/SIGTERM",
    ),
    (
        "member-daemon-native",
        "bee member-daemon-native [--policy FILE] <config> [alias of member-daemon]",
        "Run until stopped or the explicit host policy retires",
    ),
    (
        "member-host",
        "bee member-host [--policy FILE] <host-config>",
        "Run with an administrator-owned host TUN policy; needs root",
    ),
    (
        "member-host-native",
        "bee member-host-native [--policy FILE] <host-config> [alias of member-host]",
        "Run a host member against an explicit host policy file; needs root",
    ),
    (
        "control",
        "bee control <socket> <command-json>",
        "Submit one command to a local member daemon; exit 0 delivered, 3 rejected, 4 unknown",
    ),
    (
        "show",
        "bee show [--socket <path>]",
        "Print a WireGuard-style view of local peers, routes and path traffic",
    ),
    (
        "stats",
        "bee stats [options]",
        "Print process-lifetime counters; \
exit 0 ok, 1 local failure, 3 rejected, 4 unknown, 5 without statistics",
    ),
    (
        "bench",
        "bee bench [options] <NodeID|IPv4|IPv6>",
        "Measure throughput to one permitted member over active paths; \
exit 0 ok, 1 local failure, 2 bad arguments, 3 rejected, 4 unknown, 5 incomplete",
    ),
    (
        "guest",
        "bee guest [--policy FILE] <config>",
        "Run a guest with the supplied configuration",
    ),
    (
        "guest-native",
        "bee guest-native [--policy FILE] <config> [alias of guest]",
        "Run a guest against an explicit host policy file",
    ),
    (
        "guest-key",
        "bee guest-key <network-id> <path>",
        "Create a new guest identity for a network",
    ),
    (
        "identity-create",
        "bee identity-create <path>",
        "Create a local identity without sharing its private key",
    ),
    (
        "identity-show",
        "bee identity-show <path>",
        "Show an identity's public key and identifiers",
    ),
    (
        "ticket-issue",
        "bee ticket-issue <config> | bee ticket-issue [options]",
        "Issue a membership ticket for a device's public key",
    ),
    (
        "network-profile",
        "bee network-profile --authority FILE --bootstrap-public HEX --bootstrap-ticket FILE \
--bind ADDR [--bind ADDR]... --endpoint HOST:PORT [--endpoint HOST:PORT]... \
[--dht-bootstrap IP:PORT]... [--alias NAME] <output>",
        "Write the trusted network profile a device needs before join (at most 4 --bind, \
4 --endpoint, 8 --dht-bootstrap)",
    ),
    (
        "host-config",
        "bee host-config [--member-config PATH] [--tun-name NAME] [--prefix CIDR]... \
[--coexist-tailscale] [--coexist-fwmark MARK/MASK@PRIO]... <output>",
        "Write the host policy for member-host; needs root and the bee service account",
    ),
    (
        "member-rejoin",
        "bee member-rejoin <config>",
        "Request a fresh identity for a managed member",
    ),
    (
        "member-rejoin-issue",
        "bee member-rejoin-issue <config>",
        "Authorize a managed member's rejoin request",
    ),
    #[cfg(all(target_os = "linux", feature = "lab"))]
    (
        "fixture",
        "bee fixture <directory> <count>",
        "Create fresh local test identities (2 to 4 nodes)",
    ),
    #[cfg(feature = "lab")]
    ("all", "bee [--json] all", "Run all loopback scenarios"),
];

const GLOBAL_OPTIONS: &str = "Options:
  -h, --help             Show help for this command or subcommand
  --version              Show build version and source identity
";
#[cfg(feature = "lab")]
const EXPERIMENT_OPTION: &str =
    "  --json                 Print machine-readable loopback results\n";

#[cfg(feature = "lab")]
fn is_scenario(name: &str) -> bool {
    name == "all" || SCENARIOS.contains(&name)
}

/// 顶层只给能直接粘贴的主路径；详尽签名和选项留在各命令的 `--help` 里。
const SHORT_PATHS: &[&str] = &[
    #[cfg(target_os = "linux")]
    "bee status",
    "bee init <profile> <state-dir>",
    "bee join --ticket FILE --network PROFILE \
--config-output /etc/bee/member/member.toml <state-dir>",
    "bee join --ticket FILE --network PROFILE <state-dir>",
    "bee member-daemon [--policy FILE] <config>",
    "bee show [--socket <path>]",
];

/// 其余命令按用户路径给一行名字索引；名字与 `COMMANDS` 的键一致，摘要不在顶层重复。
const INDEX: &str = "Join a network: discovery, network-profile, ticket-issue, guest-key, \
identity-create, identity-show
Run a member: member, member-host, guest
Inspect: stats, bench
Administer: host-config, member-rejoin, member-rejoin-issue
";

/// 顶层只补通用命令和兼容入口；其余 `*-native` 别名仍在各自帮助里。
const ADVANCED: &str = "Advanced:
  bee control <socket> <command-json>
  bee member-daemon-native [--policy FILE] <config>  compatibility alias of member-daemon
";

/// 顶层帮助先给主要路径，再用短分组索引其余命令；完整帮助由 `command_help` 提供。
fn help_text() -> String {
    let mut text = String::from("Bee Mesh\n\nUsage:\n");
    for path in SHORT_PATHS {
        text.push_str("  ");
        text.push_str(path);
        text.push('\n');
    }
    text.push('\n');
    text.push_str(INDEX);
    text.push('\n');
    text.push_str(ADVANCED);
    text.push('\n');
    text.push_str(GLOBAL_OPTIONS);
    #[cfg(feature = "lab")]
    {
        text.push_str("\nLab (built with --features lab, loopback only):\n");
        text.push_str(
            "  bee fixture <directory> <count>, bee [--json] <scenario>, bee --json all\n",
        );
        text.push_str("Scenarios: ");
        text.push_str(&SCENARIOS.join(", "));
        text.push('\n');
    }
    #[cfg(target_os = "linux")]
    {
        text.push('\n');
        text.push_str(mgmt_cli::USAGE);
    }
    text.push_str("\nFull syntax and options: bee <command> --help\n");
    text.push_str("Configuration and operating instructions: docs/operations.md\n");
    text
}

/// 只依赖参数本身的提前退出请求：不读配置、不查 root、不建 socket。
enum Early {
    Version,
    Help(String),
    UnknownHelp,
}

/// `-h`/`--help` 出现在任意位置都算请求帮助。
/// 未知名字带帮助时仍按未知参数失败。
fn early_request(args: &[String]) -> Option<Early> {
    // 内部子进程的参数由父进程控制，不参与面向用户的帮助判定。
    if args.first().is_some_and(|arg| {
        matches!(
            arg.as_str(),
            "__member-host-child" | "__host-service" | "__host-helper"
        )
    }) {
        return None;
    }
    let wants_help = args
        .iter()
        .any(|arg| matches!(arg.as_str(), "-h" | "--help"));
    let subject = help_subject(args);
    if wants_help {
        return Some(match subject {
            None => Early::Help(help_text()),
            Some(name) => command_help(name).map_or(Early::UnknownHelp, Early::Help),
        });
    }
    match (subject, args.len()) {
        (Some("--version"), 1) => Some(Early::Version),
        (None, 0) | (Some("help"), 1) => Some(Early::Help(help_text())),
        _ => None,
    }
}

/// 帮助请求指向的子命令：跳过全局开关和带值选项（`--socket`、`--admin-key`、`--channel`、`--policy`）的值。
fn help_subject(args: &[String]) -> Option<&str> {
    let mut index = 0;
    while index < args.len() {
        let arg = args[index].as_str();
        index += 1;
        match arg {
            "-h" | "--help" => {}
            "--json" if bench_requested(args) || management_requested(args) => {}
            #[cfg(feature = "lab")]
            "--json" if index == 1 && args.get(index).is_some_and(|name| is_scenario(name)) => {}
            "--socket" | "--admin-key" | "--channel" | "--policy" => index += 1,
            _ => return Some(arg),
        }
    }
    None
}

/// 子命令帮助从同一张 `COMMANDS` 表生成；场景帮助复用 `SCENARIOS`。
fn command_help(name: &str) -> Option<String> {
    if let Some(help) = platform_help(name) {
        return Some(help);
    }
    if let Some((_, usage, summary)) = COMMANDS.iter().find(|(known, _, _)| *known == name) {
        let (usage, options) = match name {
            "status" => (
                *usage,
                "  --socket PATH          Management socket; with --admin-key it defaults to\n                         /run/bee/admin.sock, otherwise /run/bee/member.sock\n  --admin-key FILE       Authenticate with this admin identity\n  --json                 Emit one machine-readable JSON document\n",
            ),
            "stats" => (
                "bee stats [--json] [--socket <path>]",
                "  --json                 Emit one bee.stats.v1 document\n",
            ),
            "ticket-issue" => (
                "bee ticket-issue <config> | bee ticket-issue --authority FILE --network HEX \
--subject HEX --out FILE [--revision N] [--valid-seconds N] [--relay] [--no-data] [--revoked]",
                "",
            ),
            #[cfg(feature = "lab")]
            "all" => (*usage, EXPERIMENT_OPTION),
            "join" => (
                *usage,
                "  --replace-config       Replace an existing configuration in place; the previous\n                         document is kept next to it as <name>.previous\n  --node-config          Write node.toml inside the state directory instead of member.toml\n  --config-output PATH   Write to this absolute path instead, while the state directory still\n                         holds the state and identity. PATH must be canonical, name a file, and\n                         sit directly in a real directory owned by you with no group or other\n                         access. It is mutually exclusive with --node-config. It does not change the service configuration.\n",
            ),
            _ => (*usage, ""),
        };
        return Some(format!(
            "Bee Mesh\n\nUsage:\n  {usage}\n\n{summary}.\n\n{GLOBAL_OPTIONS}{options}"
        ));
    }
    #[cfg(feature = "lab")]
    if SCENARIOS.contains(&name) {
        return Some(format!(
            "Bee Mesh\n\nUsage:\n  bee [--json] {name}\n\nRun the {name} loopback scenario.\n\n{GLOBAL_OPTIONS}{EXPERIMENT_OPTION}"
        ));
    }
    None
}

/// 平台专用子命令的帮助：目前只有 Linux 上的 `bench`。
#[cfg(target_os = "linux")]
fn platform_help(name: &str) -> Option<String> {
    match name {
        "bench" => Some(bench_cli::help_text()),
        "member" => Some(format!(
            "Usage: bee member [--policy FILE] <config>\n\n{}",
            mgmt_cli::HELP
        )),
        "node" | "mgmt" | "network" | "acl" | "peers" | "peer" | "ls" | "paths" | "config"
        | "ipam" | "policy" | "connectivity" | "audit" => Some(mgmt_cli::HELP.to_owned()),
        _ => None,
    }
}

#[cfg(not(target_os = "linux"))]
fn platform_help(_name: &str) -> Option<String> {
    None
}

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

/// 一次 loopback 场景实际使用的运输策略名，取自该场景自己的 `mode` 字段。
///
/// 场景用 `Node::bind` 时逐跳认证开着（`HOP_AUTH`），用 `Node::bind_trusted_lab` 时它关着
/// （`TRUSTED_LAB`）。这两个姿势不能都写成 `direct`：那是没有策略文件的成员入口的名字，
/// 与一个关闭了逐跳认证的本地实验不是一回事。
#[cfg(feature = "lab")]
fn transport_policy(evidence: &serde_json::Value) -> &'static str {
    match evidence.get("mode").and_then(serde_json::Value::as_str) {
        Some("HOP_AUTH") => "direct",
        Some("TRUSTED_LAB") => "trusted_lab",
        _ => "unknown",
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

#[cfg(feature = "lab")]
fn command_output(program: &str, args: &[&str]) -> Option<String> {
    let output = Command::new(program).args(args).output().ok()?;
    output
        .status
        .success()
        .then(|| String::from_utf8_lossy(&output.stdout).trim().to_string())
}

/// 这批参数是否交给 `bench`；只有 Linux 构建带这个子命令。
#[cfg(target_os = "linux")]
fn bench_requested(args: &[String]) -> bool {
    bench_cli::requested(args)
}

#[cfg(not(target_os = "linux"))]
fn bench_requested(_args: &[String]) -> bool {
    false
}

#[cfg(target_os = "linux")]
fn management_requested(args: &[String]) -> bool {
    mgmt_cli::requested(args)
}

#[cfg(not(target_os = "linux"))]
fn management_requested(_args: &[String]) -> bool {
    false
}

/// One local run entry: the configuration path plus the optional host policy file.
///
/// A run without a policy file uses the production `DirectPolicy`: any unicast target the
/// operator configured, with the shared rate ceilings and no address allowlist. A run with one
/// uses that verified policy file instead and therefore never widens what it declares.
#[cfg(target_os = "linux")]
struct RunEntry<'a> {
    config: &'a str,
    policy: Option<&'a str>,
}

/// `[--policy FILE] <config>`, plus the legacy `<config> <policy>` tail the `*-native` names
/// shipped with.
///
/// Both spellings name the same two values, so an existing unit file or script that calls a
/// `*-native` alias with the policy positionally keeps working while the option form stays the
/// documented one. The production names (`member`, `member-daemon`, `member-host`, `guest`)
/// deliberately accept only the option form: a truncated unit file with a stray second word must
/// fail as bad arguments instead of silently loading that word as a policy document.
#[cfg(target_os = "linux")]
fn run_entry(args: &[String], positional_policy: bool) -> Option<RunEntry<'_>> {
    let (config, policy) = match args {
        [config] if !config.starts_with("--") => (config, None),
        [flag, policy, config] if flag == "--policy" => (config, Some(policy)),
        [config, policy]
            if positional_policy && !config.starts_with("--") && !policy.starts_with("--") =>
        {
            (config, Some(policy))
        }
        _ => return None,
    };
    Some(RunEntry {
        config: config.as_str(),
        policy: policy.map(String::as_str),
    })
}

fn main() -> std::process::ExitCode {
    let args: Vec<_> = std::env::args().skip(1).collect();
    // 帮助与版本先于读取配置、检查 root、建 socket 和输出实验结果。
    match early_request(&args) {
        Some(Early::Version) => {
            println!("{}", version_line());
            return std::process::ExitCode::SUCCESS;
        }
        Some(Early::Help(help)) => {
            print!("{help}");
            return std::process::ExitCode::SUCCESS;
        }
        Some(Early::UnknownHelp) => {
            eprint!("{}", help_text());
            return std::process::ExitCode::from(2);
        }
        None => {}
    }
    #[cfg(feature = "lab")]
    let (args, structured) = {
        let mut args = args;
        // `bench` 自己解析 `--json`，前置写法原样交给它；场景才在这里去掉前缀。
        let structured = args.first().is_some_and(|arg| arg == "--json")
            && !bench_requested(&args)
            && !management_requested(&args);
        if structured {
            if !args.get(1).is_some_and(|name| is_scenario(name)) {
                eprintln!("--json requires a loopback scenario or all");
                return std::process::ExitCode::from(2);
            }
            args.remove(0);
        }
        (args, structured)
    };
    #[cfg(target_os = "linux")]
    if mgmt_cli::requested(&args) {
        return mgmt_cli::run(&args);
    }
    #[cfg(target_os = "linux")]
    if matches!(
        args.first().map(String::as_str),
        Some(
            "member-host"
                | "member-host-native"
                | "__member-host-child"
                | "__host-service"
                | "__host-helper"
        )
    ) {
        use std::path::Path;
        let result = match args.as_slice() {
            [mode, config, socket] if mode == "__host-service" => {
                bee_node::service::runtime::run_host_service(Path::new(config), Path::new(socket))
            }
            [mode, config, socket] if mode == "__host-helper" => {
                // SAFETY: this fresh process transfers its sole systemd activation descriptor.
                unsafe {
                    bee_node::service::runtime::run_host_activated(
                        Path::new(config),
                        Path::new(socket),
                    )
                }
            }
            [mode, fd, config, rest @ ..] if mode == "__member-host-child" && rest.len() <= 1 => {
                match fd.parse::<i32>() {
                    Ok(fd) if fd >= 3 => {
                        // SAFETY: this fresh process transfers the inherited CLI descriptor;
                        // the child entry validates its private root-parent socket before use.
                        unsafe {
                            bee_node::service::runtime::run_host_internal(
                                fd,
                                Path::new(config),
                                rest.first().map(Path::new),
                            )
                        }
                    }
                    _ => Err(bee_core::Error::Invalid("HOST_BAD_ARGUMENTS")),
                }
            }
            // `member-host` and its `member-host-native` alias route through one shape: both
            // accept `[--policy FILE] <host-config>` and a run without a policy file uses the
            // production direct policy. Only the `-native` alias keeps the legacy positional
            // `<host-config> <policy>` tail.
            [mode, rest @ ..] => {
                let positional = mode == "member-host-native";
                run_entry(rest, positional).map_or(
                    Err(bee_core::Error::Invalid("HOST_BAD_ARGUMENTS")),
                    |entry| {
                        bee_node::service::runtime::run_host(
                            Path::new(entry.config),
                            entry.policy.map(Path::new),
                        )
                    },
                )
            }
            [] => Err(bee_core::Error::Invalid("HOST_BAD_ARGUMENTS")),
        };
        return match result {
            Ok(()) => std::process::ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("MEMBER_HOST_FAILED: {error}");
                std::process::ExitCode::FAILURE
            }
        };
    }
    #[cfg(target_os = "linux")]
    if args
        .first()
        .is_some_and(|mode| matches!(mode.as_str(), "init" | "join" | "discovery"))
    {
        use std::io::Write;
        // 这些入口读取本地配置与票据，并写入身份、状态目录、成员配置或发现材料。
        let result = match args.as_slice() {
            [mode, profile, directory] if mode == "init" => onboarding::init(
                std::path::Path::new(profile),
                std::path::Path::new(directory),
            ),
            [mode, rest @ ..] if mode == "join" => onboarding::join_arguments(rest),
            [mode, rest @ ..] if mode == "discovery" => onboarding::discovery_arguments(rest),
            _ => Err(bee_core::Error::Invalid("BAD_ONBOARDING_ARGUMENTS")),
        };
        return match result {
            Ok(value) => match writeln!(std::io::stdout().lock(), "{value}") {
                Ok(()) => std::process::ExitCode::SUCCESS,
                Err(_) => std::process::ExitCode::FAILURE,
            },
            Err(error) => {
                eprintln!("ONBOARDING_FAILED: {error}");
                std::process::ExitCode::FAILURE
            }
        };
    }
    #[cfg(target_os = "linux")]
    if let [mode, socket, command] = args.as_slice()
        && mode == "control"
    {
        use std::io::Write;
        // 退出码区分明确拒绝、结果未知与本地失败，调用方不会重放可能已提交的变更。
        return match bee_node::service::runtime::control(std::path::Path::new(socket), command) {
            Ok(value) => {
                let rejected =
                    value.get("event").and_then(|event| event.as_str()) == Some("command_error");
                match writeln!(std::io::stdout().lock(), "{value}") {
                    Ok(()) => std::process::ExitCode::from(if rejected { 3 } else { 0 }),
                    // 结果已拿到但没能交付：只报告标识和 IO 原因，结果本身不能另存到 stderr。
                    Err(error) => {
                        eprintln!("CONTROL_RESULT_UNDELIVERED: {error}");
                        std::process::ExitCode::from(4)
                    }
                }
            }
            Err(error) => {
                eprintln!("CONTROL_FAILED: {error}");
                if matches!(error, bee_core::Error::Invalid("CONTROL_RESULT_UNKNOWN")) {
                    std::process::ExitCode::from(4)
                } else {
                    std::process::ExitCode::FAILURE
                }
            }
        };
    }
    // `--socket` 可以出现在命令之前；`bench` 有自己的参数解析与退出码，这里只认它的请求。
    #[cfg(target_os = "linux")]
    if bench_requested(&args) {
        return match bench_cli::run(&args) {
            Ok(()) => std::process::ExitCode::SUCCESS,
            Err(failure) => {
                eprintln!("BENCH_FAILED: {failure}");
                std::process::ExitCode::from(failure.exit_code())
            }
        };
    }
    // 只认第一个参数：`--socket` 可以出现在命令之前，其它位置一律不参与分派，免得
    // `identity-create show` 这类子命令的参数被这里提前判成参数错误。
    #[cfg(target_os = "linux")]
    if args
        .first()
        .is_some_and(|arg| matches!(arg.as_str(), "show" | "stats" | "--socket"))
    {
        use std::path::{Path, PathBuf};
        // `--json` 紧跟子命令，与顶层只接受 loopback 场景的 `--json` 前缀无关。
        let mut socket = PathBuf::from("/run/bee/member.sock");
        let mut command = None;
        let mut json = false;
        let mut seen_socket = false;
        let mut bad = false;
        let mut index = 0;
        while index < args.len() && !bad {
            let arg = args[index].as_str();
            index += 1;
            match arg {
                "show" | "stats" if command.is_none() => command = Some(arg),
                "--json" if command == Some("stats") && !json => json = true,
                "--socket" if !seen_socket => match args.get(index) {
                    Some(path) => {
                        seen_socket = true;
                        socket = PathBuf::from(path);
                        index += 1;
                    }
                    None => bad = true,
                },
                _ => bad = true,
            }
        }
        let Some(command) = command.filter(|_| !bad) else {
            eprintln!("SHOW_STATS_BAD_ARGUMENTS");
            return std::process::ExitCode::from(2);
        };
        let mut stdout = std::io::stdout().lock();
        let result = if command == "stats" {
            inspect::stats(Path::new(&socket), json, &mut stdout)
        } else {
            inspect::show(Path::new(&socket), &mut stdout)
        };
        return match result {
            Ok(()) => std::process::ExitCode::SUCCESS,
            Err(error) => {
                let prefix = if command == "stats" {
                    "STATS_FAILED"
                } else {
                    "SHOW_FAILED"
                };
                eprintln!("{prefix}: {error}");
                match error {
                    // 明确拒绝：命令没有提交，也不应该重放。
                    bee_core::Error::Invalid(
                        "SHOW_CONTROL_REJECTED" | "STATS_CONTROL_REJECTED",
                    ) => std::process::ExitCode::from(3),
                    // 已提交但没拿到结果。
                    bee_core::Error::Invalid("CONTROL_RESULT_UNKNOWN") => {
                        std::process::ExitCode::from(4)
                    }
                    // stdout 仍是完整可解析的 `bee.stats.v1`，只有 `statistics` 部分不可得，
                    // 因此不能与连接失败或坏响应共用退出码 1。
                    bee_core::Error::Invalid("STATS_STATISTICS_UNAVAILABLE") => {
                        std::process::ExitCode::from(5)
                    }
                    _ => std::process::ExitCode::FAILURE,
                }
            }
        };
    }
    #[cfg(target_os = "linux")]
    if matches!(
        args.first().map(String::as_str),
        Some("member-daemon" | "member-daemon-native")
    ) {
        // `member-daemon-native` is the historical name of the same entry: both take
        // `[--policy FILE] <config>`, and the policy file is the only thing that changes. The
        // legacy positional `<config> <policy>` tail stays on the `-native` alias only.
        let positional = args
            .first()
            .is_some_and(|mode| mode == "member-daemon-native");
        return match run_entry(&args[1..], positional) {
            Some(entry) => match bee_node::service::runtime::run_daemon(
                std::path::Path::new(entry.config),
                entry.policy.map(std::path::Path::new),
            ) {
                Ok(()) => std::process::ExitCode::SUCCESS,
                Err(error) => {
                    eprintln!("MEMBER_DAEMON_FAILED: {error}");
                    std::process::ExitCode::FAILURE
                }
            },
            None => {
                eprintln!("MEMBER_DAEMON_BAD_ARGUMENTS");
                std::process::ExitCode::FAILURE
            }
        };
    }
    #[cfg(target_os = "linux")]
    if let [mode, path] = args.as_slice()
        && matches!(mode.as_str(), "identity-create" | "identity-show")
    {
        return match provision::run(mode, std::path::Path::new(path)) {
            Ok(value) => {
                use std::io::Write;
                match writeln!(std::io::stdout().lock(), "{value}") {
                    Ok(()) => std::process::ExitCode::SUCCESS,
                    Err(_) => std::process::ExitCode::FAILURE,
                }
            }
            Err(error) => {
                eprintln!("PROVISION_FAILED: {error}");
                std::process::ExitCode::FAILURE
            }
        };
    }
    // `ticket-issue` 的 JSON 形式只有一个参数，参数化形式有多项选项：两种形状都交给同一段
    // 代码，只是入口不同。
    #[cfg(target_os = "linux")]
    if args
        .first()
        .is_some_and(|mode| matches!(mode.as_str(), "ticket-issue" | "network-profile"))
    {
        let result = match args.as_slice() {
            [mode, path] if mode == "ticket-issue" => {
                provision::run(mode, std::path::Path::new(path))
            }
            [mode, rest @ ..] => provision::arguments(mode, rest),
            [] => Err(bee_core::Error::Invalid("BAD_PROVISION_ARGUMENTS")),
        };
        return match result {
            Ok(value) => {
                use std::io::Write;
                match writeln!(std::io::stdout().lock(), "{value}") {
                    Ok(()) => std::process::ExitCode::SUCCESS,
                    Err(_) => std::process::ExitCode::FAILURE,
                }
            }
            Err(error) => {
                eprintln!("PROVISION_FAILED: {error}");
                std::process::ExitCode::FAILURE
            }
        };
    }
    #[cfg(target_os = "linux")]
    if args.first().is_some_and(|mode| mode == "host-config") {
        return match bee_node::hostconfig::run(&args[1..]) {
            Ok(value) => {
                use std::io::Write;
                match writeln!(std::io::stdout().lock(), "{value}") {
                    Ok(()) => std::process::ExitCode::SUCCESS,
                    Err(_) => std::process::ExitCode::FAILURE,
                }
            }
            Err(error) => {
                eprintln!("PROVISION_FAILED: {error}");
                std::process::ExitCode::FAILURE
            }
        };
    }
    #[cfg(target_os = "linux")]
    if let [mode, config] = args.as_slice()
        && matches!(mode.as_str(), "member-rejoin" | "member-rejoin-issue")
    {
        return match bee_node::rejoin::cli::run(
            std::path::Path::new(config),
            mode == "member-rejoin-issue",
        ) {
            Ok(()) => std::process::ExitCode::SUCCESS,
            Err(_) => std::process::ExitCode::FAILURE,
        };
    }
    #[cfg(all(target_os = "linux", feature = "lab"))]
    if let [mode, directory, count] = args.as_slice()
        && mode == "fixture"
    {
        return match count.parse::<usize>().ok().and_then(|count| {
            bee_node::service::fixture::create(std::path::Path::new(directory), count).ok()
        }) {
            Some(()) => std::process::ExitCode::SUCCESS,
            None => {
                eprintln!("FIXTURE_FAILED");
                std::process::ExitCode::FAILURE
            }
        };
    }
    // `member` and its `member-native` alias share one shape: without a policy file the run uses
    // the production direct policy, with one it uses that verified declaration. A policy file is
    // only accepted positionally on the `-native` alias; `member` takes the documented
    // `--policy FILE` form so a stray second word fails as bad arguments.
    #[cfg(target_os = "linux")]
    if matches!(
        args.first().map(String::as_str),
        Some("member" | "member-native")
    ) {
        let positional = args.first().is_some_and(|mode| mode == "member-native");
        return match run_entry(&args[1..], positional) {
            Some(entry) => {
                let config = std::path::Path::new(entry.config);
                let result = match entry.policy {
                    Some(policy) => {
                        bee_node::service::runtime::run_native(config, std::path::Path::new(policy))
                    }
                    None => bee_node::service::runtime::run(config),
                };
                match result {
                    Ok(()) => std::process::ExitCode::SUCCESS,
                    Err(error) => {
                        eprintln!("MEMBER_FAILED: {error}");
                        std::process::ExitCode::FAILURE
                    }
                }
            }
            None => {
                eprintln!("MEMBER_BAD_ARGUMENTS");
                std::process::ExitCode::from(2)
            }
        };
    }
    // `guest` and its `guest-native` alias likewise differ only in whether a policy file is named;
    // again only the `-native` alias keeps the legacy positional `<config> <policy>` tail.
    #[cfg(target_os = "linux")]
    if matches!(
        args.first().map(String::as_str),
        Some("guest" | "guest-native")
    ) {
        let positional = args.first().is_some_and(|mode| mode == "guest-native");
        return match run_entry(&args[1..], positional) {
            Some(entry) => {
                let config = std::path::Path::new(entry.config);
                let result = match entry.policy {
                    Some(policy) => {
                        bee_node::service::run_native_guest(config, std::path::Path::new(policy))
                    }
                    None => bee_node::service::run_guest(config),
                };
                match result {
                    Ok(()) => std::process::ExitCode::SUCCESS,
                    Err(error) => {
                        eprintln!("GUEST_FAILED: {error}");
                        std::process::ExitCode::FAILURE
                    }
                }
            }
            None => {
                eprintln!("GUEST_BAD_ARGUMENTS");
                std::process::ExitCode::from(2)
            }
        };
    }
    #[cfg(target_os = "linux")]
    if let [mode, network, path] = args.as_slice()
        && mode == "guest-key"
    {
        return match bee_node::service::create_guest_key(network, std::path::Path::new(path)) {
            Ok(()) => std::process::ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("GUEST_KEY_FAILED: {error}");
                std::process::ExitCode::FAILURE
            }
        };
    }
    #[cfg(feature = "lab")]
    if let [name] = args.as_slice()
        && is_scenario(name)
    {
        return run_scenarios(name, structured);
    }
    eprint!("{}", help_text());
    std::process::ExitCode::from(2)
}

#[cfg(feature = "lab")]
fn run_scenarios(name: &str, structured: bool) -> std::process::ExitCode {
    let scenarios: Vec<_> = if name == "all" {
        SCENARIOS.to_vec()
    } else {
        vec![name]
    };
    let timestamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock before Unix epoch");
    let run_id = format!("{}-{}", timestamp.as_nanos(), std::process::id());
    let context = json!({
        "run_id": run_id,
        "timestamp_utc": timestamp.as_secs(),
        "timestamp_format": "unix_seconds_utc",
        "version": env!("CARGO_PKG_VERSION"),
        "commit": build_commit(),
        // 与 `--version` 共用构建期快照，运行时不再调用 git。
        "source_dirty": build_dirty(),
        "rustc_version": env!("MESH_RUSTC_VERSION"),
        "os_kernel": command_output("uname", &["-sr"]),
    });
    let mut passed = true;
    for scenario in scenarios {
        let report = run(scenario);
        passed &= report.passed;
        if structured {
            let mut evidence = report.evidence;
            // The transport posture belongs to the scenario, not to the binary: two loopback
            // runs can differ (`hopauth` keeps per-hop authentication, the trusted-lab setups
            // turn it off), so a single constant would describe both as the same thing.
            let transport_policy = transport_policy(&evidence);
            evidence
                .as_object_mut()
                .expect("report object")
                .extend(context.as_object().expect("context object").clone());
            evidence["transport_policy"] = json!(transport_policy);
            println!("{evidence}");
            for line in report.lines {
                eprintln!("{line}");
            }
        } else {
            for line in report.lines {
                println!("{line}");
            }
        }
    }
    eprintln!("仅验证本机 loopback 通信，不测试 NAT 穿越或 TUN；不证明公网可达性。");
    if passed {
        std::process::ExitCode::SUCCESS
    } else {
        std::process::ExitCode::FAILURE
    }
}
