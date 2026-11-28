use mesh_lab::experiment::{SCENARIOS, run};
use serde_json::json;
use std::{
    process::Command,
    time::{SystemTime, UNIX_EPOCH},
};

#[cfg(target_os = "linux")]
mod bench_cli;
#[cfg(target_os = "linux")]
mod inspect;
#[cfg(target_os = "linux")]
mod onboarding;
#[cfg(target_os = "linux")]
mod provision;

/// 命令名、用法和一句话说明；顶层帮助和子命令帮助只共用这一份。
type CommandHelp = (&'static str, &'static str, &'static str);

const COMMANDS: &[CommandHelp] = &[
    (
        "init",
        "mesh-lab init <profile> <state-dir>",
        "Create this device identity from a trusted network profile; never replaces it",
    ),
    (
        "join",
        "mesh-lab join --ticket FILE --network PROFILE [--bootstrap HOST:PORT] [--bind ADDR] \
[--replace-config] <state-dir>",
        "Write the member configuration from a ticket and the trusted network profile",
    ),
    (
        "discovery",
        "mesh-lab discovery <profile> <state-dir>",
        "Create the private discovery secret and seed list for the pinned trusted bootstrap",
    ),
    (
        "member",
        "mesh-lab member <config>",
        "Run a member with the supplied configuration",
    ),
    (
        "member-native",
        "mesh-lab member-native <config> <permit>",
        "Run a member with an explicit host permit",
    ),
    (
        "member-daemon",
        "mesh-lab member-daemon <config>",
        "Run until a local stop command or SIGINT/SIGTERM",
    ),
    (
        "member-daemon-native",
        "mesh-lab member-daemon-native <config> <permit>",
        "Run until stopped or the explicit host permit retires",
    ),
    (
        "member-host",
        "mesh-lab member-host <host-config>",
        "Run with an administrator-owned host TUN policy; needs root",
    ),
    (
        "member-host-native",
        "mesh-lab member-host-native <host-config> <permit>",
        "Run a host member with an explicit native permit; needs root",
    ),
    (
        "control",
        "mesh-lab control <socket> <command-json>",
        "Submit one command to a local member daemon; exit 0 delivered, 3 rejected, 4 unknown",
    ),
    (
        "show",
        "mesh-lab show [--socket <path>]",
        "Print a WireGuard-style view of local peers, routes and path traffic",
    ),
    (
        "stats",
        "mesh-lab stats [--json] [--socket <path>]",
        "Print process-lifetime counters; --json emits one bee.stats.v1 document; \
exit 0 ok, 1 local failure, 3 rejected, 4 unknown, 5 without statistics",
    ),
    (
        "bench",
        "mesh-lab bench [--channel udp4|udp6|tcp4|tcp6] [--json] [--socket <path>] \
<NodeID|IPv4|IPv6>",
        "Measure one permitted member over the paths this member installed; \
exit 0 ok, 1 local failure, 2 bad arguments, 3 rejected, 4 unknown, 5 incomplete",
    ),
    (
        "guest",
        "mesh-lab guest <config>",
        "Run a guest with the supplied configuration",
    ),
    (
        "guest-native",
        "mesh-lab guest-native <config> <permit>",
        "Run a guest with an explicit host permit",
    ),
    (
        "guest-key",
        "mesh-lab guest-key <network-id> <path>",
        "Create a new guest identity for a network",
    ),
    (
        "identity-create",
        "mesh-lab identity-create <path>",
        "Create a local identity without sharing its private key",
    ),
    (
        "identity-show",
        "mesh-lab identity-show <path>",
        "Show an identity's public key and identifiers",
    ),
    (
        "ticket-issue",
        "mesh-lab ticket-issue <config> | mesh-lab ticket-issue --authority FILE --network HEX \
--subject HEX --out FILE [--revision N] [--valid-seconds N] [--relay] [--no-data] [--revoked]",
        "Issue a membership ticket for a device's public key",
    ),
    (
        "network-profile",
        "mesh-lab network-profile --authority FILE --bootstrap-public HEX --bootstrap-ticket FILE \
--bind ADDR --endpoint HOST:PORT [--endpoint HOST:PORT] [--dht-bootstrap IP:PORT] \
[--alias NAME] <output>",
        "Write the trusted network profile a device needs before join",
    ),
    (
        "host-config",
        "mesh-lab host-config [--member-config PATH] [--tun-name NAME] [--prefix CIDR]... \
<output>",
        "Write the host policy for member-host; needs root and the bee service account",
    ),
    (
        "member-rejoin",
        "mesh-lab member-rejoin <config>",
        "Request a fresh identity for a managed member",
    ),
    (
        "member-rejoin-issue",
        "mesh-lab member-rejoin-issue <config>",
        "Authorize a managed member's rejoin request",
    ),
    (
        "fixture",
        "mesh-lab fixture <directory> <count>",
        "Create fresh local test identities (2 to 4 nodes)",
    ),
    ("all", "mesh-lab [--json] all", "Run all loopback scenarios"),
];

const GLOBAL_OPTIONS: &str = "Options:
  -h, --help             Show help for this command or subcommand
  --version              Show build version and source identity
";
const EXPERIMENT_OPTION: &str =
    "  --json                 Print machine-readable loopback results\n";

fn is_scenario(name: &str) -> bool {
    name == "all" || SCENARIOS.contains(&name)
}

/// 顶层帮助由 `COMMANDS` 和 `SCENARIOS` 生成，不另维护一份命令清单。
fn help_text() -> String {
    let mut text = String::from("Bee Mesh\n\nUsage:\n");
    for (_, usage, _) in COMMANDS {
        text.push_str("  ");
        text.push_str(usage);
        text.push('\n');
    }
    text.push_str("  mesh-lab [--json] <scenario>\n");
    text.push_str("  mesh-lab --help\n  mesh-lab --version\n\nCommands:\n");
    for (name, _, summary) in COMMANDS {
        text.push_str(&format!("  {name:<22}{summary}\n"));
    }
    text.push_str(&format!(
        "\n{GLOBAL_OPTIONS}{EXPERIMENT_OPTION}\nScenarios:\n"
    ));
    for scenario in SCENARIOS {
        text.push_str(&format!("  {scenario}\n"));
    }
    text.push_str("\nConfiguration and operating instructions: docs/operations.md\n");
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

/// 帮助请求指向的子命令：跳过全局开关和带值选项（`--socket`、`--channel`）的值。
fn help_subject(args: &[String]) -> Option<&str> {
    let mut index = 0;
    while index < args.len() {
        let arg = args[index].as_str();
        index += 1;
        match arg {
            "-h" | "--help" | "--json" => {}
            "--socket" | "--channel" => index += 1,
            _ => return Some(arg),
        }
    }
    None
}

/// 子命令帮助从同一张 `COMMANDS` 表生成；场景帮助复用 `SCENARIOS`。
fn command_help(name: &str) -> Option<String> {
    if let Some((_, usage, summary)) = COMMANDS.iter().find(|(known, _, _)| *known == name) {
        // bench 的选项、限制与退出码只维护在它自己的实现里。
        if let Some(help) = platform_help(name) {
            return Some(help);
        }
        let options = if is_scenario(name) {
            EXPERIMENT_OPTION
        } else {
            ""
        };
        return Some(format!(
            "Bee Mesh\n\nUsage:\n  {usage}\n\n{summary}.\n\n{GLOBAL_OPTIONS}{options}"
        ));
    }
    SCENARIOS.contains(&name).then(|| {
        format!(
            "Bee Mesh\n\nUsage:\n  mesh-lab [--json] {name}\n\nRun the {name} loopback scenario.\n\n{GLOBAL_OPTIONS}{EXPERIMENT_OPTION}"
        )
    })
}

/// 平台专用子命令的帮助：目前只有 Linux 上的 `bench`。
#[cfg(target_os = "linux")]
fn platform_help(name: &str) -> Option<String> {
    (name == "bench").then(bench_cli::help_text)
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
                "mesh-lab {version} (commit {}{state}; {rustc})",
                &commit[..commit.len().min(12)]
            )
        }
        None => format!("mesh-lab {version} (no build-time git source; {rustc})"),
    }
}

#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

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

fn main() -> std::process::ExitCode {
    let mut args: Vec<_> = std::env::args().skip(1).collect();
    // `bench` 自己解析 `--json`，前置写法原样交给它；场景才在这里去掉前缀。
    let structured = args.first().is_some_and(|arg| arg == "--json") && !bench_requested(&args);
    if structured {
        if !args.get(1).is_some_and(|name| is_scenario(name)) {
            eprintln!("--json requires a loopback scenario or all");
            return std::process::ExitCode::from(2);
        }
        args.remove(0);
    }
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
            [mode, config] if mode == "member-host" => {
                mesh_lab::service::runtime::run_host(Path::new(config), None)
            }
            [mode, config, permit] if mode == "member-host-native" => {
                mesh_lab::service::runtime::run_host(Path::new(config), Some(Path::new(permit)))
            }
            [mode, config, socket] if mode == "__host-service" => {
                mesh_lab::service::runtime::run_host_service(Path::new(config), Path::new(socket))
            }
            [mode, config, socket] if mode == "__host-helper" => {
                // SAFETY: this fresh process transfers its sole systemd activation descriptor.
                unsafe {
                    mesh_lab::service::runtime::run_host_activated(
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
                            mesh_lab::service::runtime::run_host_internal(
                                fd,
                                Path::new(config),
                                rest.first().map(Path::new),
                            )
                        }
                    }
                    _ => Err(mesh_core::Error::Invalid("HOST_BAD_ARGUMENTS")),
                }
            }
            _ => Err(mesh_core::Error::Invalid("HOST_BAD_ARGUMENTS")),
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
        // 这些入口都只读本地配置与票据：不连网、不建状态，只写身份、成员配置或发现材料。
        let result = match args.as_slice() {
            [mode, profile, directory] if mode == "init" => onboarding::init(
                std::path::Path::new(profile),
                std::path::Path::new(directory),
            ),
            [mode, rest @ ..] if mode == "join" => onboarding::join_arguments(rest),
            [mode, profile, directory] if mode == "discovery" => onboarding::discovery(
                std::path::Path::new(profile),
                std::path::Path::new(directory),
            ),
            _ => Err(mesh_core::Error::Invalid("BAD_ONBOARDING_ARGUMENTS")),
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
        return match mesh_lab::service::runtime::control(std::path::Path::new(socket), command) {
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
                if matches!(error, mesh_core::Error::Invalid("CONTROL_RESULT_UNKNOWN")) {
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
                    mesh_core::Error::Invalid(
                        "SHOW_CONTROL_REJECTED" | "STATS_CONTROL_REJECTED",
                    ) => std::process::ExitCode::from(3),
                    // 已提交但没拿到结果。
                    mesh_core::Error::Invalid("CONTROL_RESULT_UNKNOWN") => {
                        std::process::ExitCode::from(4)
                    }
                    // stdout 仍是完整可解析的 `bee.stats.v1`，只有 `statistics` 部分不可得，
                    // 因此不能与连接失败或坏响应共用退出码 1。
                    mesh_core::Error::Invalid("STATS_STATISTICS_UNAVAILABLE") => {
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
        let entry = match args.as_slice() {
            [mode, config] if mode == "member-daemon" => Some((config, None)),
            [mode, config, permit] if mode == "member-daemon-native" => {
                Some((config, Some(permit)))
            }
            _ => None,
        };
        return match entry {
            Some((config, permit)) => match mesh_lab::service::runtime::run_daemon(
                std::path::Path::new(config),
                permit.map(std::path::Path::new),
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
            [] => Err(mesh_core::Error::Invalid("BAD_PROVISION_ARGUMENTS")),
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
        return match mesh_lab::hostconfig::run(&args[1..]) {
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
        return match mesh_lab::rejoin::cli::run(
            std::path::Path::new(config),
            mode == "member-rejoin-issue",
        ) {
            Ok(()) => std::process::ExitCode::SUCCESS,
            Err(_) => std::process::ExitCode::FAILURE,
        };
    }
    #[cfg(target_os = "linux")]
    if let [mode, directory, count] = args.as_slice()
        && mode == "fixture"
    {
        return match count.parse::<usize>().ok().and_then(|count| {
            mesh_lab::service::fixture::create(std::path::Path::new(directory), count).ok()
        }) {
            Some(()) => std::process::ExitCode::SUCCESS,
            None => {
                eprintln!("FIXTURE_FAILED");
                std::process::ExitCode::FAILURE
            }
        };
    }
    #[cfg(target_os = "linux")]
    if let [mode, config] = args.as_slice()
        && mode == "member"
    {
        return match mesh_lab::service::runtime::run(std::path::Path::new(config)) {
            Ok(()) => std::process::ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("MEMBER_FAILED: {error}");
                std::process::ExitCode::FAILURE
            }
        };
    }
    #[cfg(target_os = "linux")]
    if let [mode, config, permit] = args.as_slice()
        && mode == "member-native"
    {
        return match mesh_lab::service::runtime::run_native(
            std::path::Path::new(config),
            std::path::Path::new(permit),
        ) {
            Ok(()) => std::process::ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("MEMBER_NATIVE_FAILED: {error}");
                std::process::ExitCode::FAILURE
            }
        };
    }
    #[cfg(target_os = "linux")]
    if let [mode, config] = args.as_slice()
        && mode == "guest"
    {
        return match mesh_lab::service::run_guest(std::path::Path::new(config)) {
            Ok(()) => std::process::ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("GUEST_FAILED: {error}");
                std::process::ExitCode::FAILURE
            }
        };
    }
    #[cfg(target_os = "linux")]
    if let [mode, config, permit] = args.as_slice()
        && mode == "guest-native"
    {
        return match mesh_lab::service::run_native_guest(
            std::path::Path::new(config),
            std::path::Path::new(permit),
        ) {
            Ok(()) => std::process::ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("GUEST_NATIVE_FAILED: {error}");
                std::process::ExitCode::FAILURE
            }
        };
    }
    #[cfg(target_os = "linux")]
    if let [mode, network, path] = args.as_slice()
        && mode == "guest-key"
    {
        return match mesh_lab::service::create_guest_key(network, std::path::Path::new(path)) {
            Ok(()) => std::process::ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("GUEST_KEY_FAILED: {error}");
                std::process::ExitCode::FAILURE
            }
        };
    }
    let name = match args.as_slice() {
        [name] if is_scenario(name) => name.as_str(),
        _ => {
            eprint!("{}", help_text());
            return std::process::ExitCode::from(2);
        }
    };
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
        "controlled_public_relay_test_allowed": mesh_lab::CONTROLLED_PUBLIC_RELAY_TEST_ALLOWED,
        "public_deployment_allowed": mesh_lab::PUBLIC_DEPLOYMENT_ALLOWED,
        "os_kernel": command_output("uname", &["-sr"]),
    });
    let mut passed = true;
    for scenario in scenarios {
        let report = run(scenario);
        passed &= report.passed;
        if structured {
            let mut evidence = report.evidence;
            evidence
                .as_object_mut()
                .expect("report object")
                .extend(context.as_object().expect("context object").clone());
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
    eprintln!(
        "仅验证本机 loopback 通信，不测试 NAT 穿越或 TUN。controlled_public_relay_test_allowed=false public_deployment_allowed=false。"
    );
    if passed {
        std::process::ExitCode::SUCCESS
    } else {
        std::process::ExitCode::FAILURE
    }
}
