#[cfg(target_os = "linux")]
use super::management::{connection, signed};
#[cfg(target_os = "linux")]
use super::management::{flag, option, required};
use clap::{ArgMatches, Command};
use std::process::ExitCode;

#[cfg(target_os = "linux")]
pub(super) fn command() -> Command {
    let relation = || required("--relation", "HEX");
    let version = || required("--version", "N");
    let expected = || required("--expected-op", "HEX").help("当前操作 ID；首次创建使用 32 字节全零值");
    let expiry = || option("--expires", "UNIX_SECONDS|never").help("到期 Unix 秒数，默认永久有效");
    let enabled = || flag("--enabled").help("启用策略；不指定则禁用");
    let selector = |name| required(name, "node:HEX|group:N[:future]|all[:future]");
    let subcommands = vec![
        signed(connection(Command::new("put-relation").about("设置跨网关系"))).args([
            required("--remote-network", "HEX"),
            required("--remote-root", "HEX"),
            required("--generation", "N"),
            required("--not-before", "UNIX_SECONDS"),
            expiry(),
            expected(),
            enabled(),
        ]),
        signed(connection(Command::new("put-discovery").about("设置发现策略"))).args([
            relation(),
            version(),
            required("--visibility", "on-demand|list-allowed|shared-directory"),
            selector("--audience"),
            selector("--targets"),
            required("--fields", "MASK").help("字段位掩码：成员 1、服务 2、候选 4、转发 8"),
            required("--dht", "off|lookup|announce")
                .value_parser(["off", "lookup", "announce"])
                .help("关系 DHT 权限：off 禁用、lookup 仅查询、announce 允许公告与查询"),
            expiry(),
            expected(),
            enabled(),
        ]),
        signed(connection(Command::new("put-access").about("设置跨网访问规则"))).args([
            relation(),
            required("--rule", "HEX"),
            required("--direction", "local-to-remote|remote-to-local"),
            required("--effect", "allow|deny"),
            selector("--subject"),
            selector("--target"),
            option("--source", "CIDR"),
            option("--destination", "CIDR"),
            required("--protocol", "N").help("协议号：任意 0、ICMP 1、TCP 6、UDP 17、ICMPv6 58"),
            option("--source-ports", "START-END"),
            option("--destination-ports", "START-END"),
            version(),
            expiry(),
            expected(),
        ]),
        signed(connection(Command::new("remove-access").about("移除跨网访问规则"))).args([
            relation(),
            required("--rule", "HEX"),
            expected(),
        ]),
        signed(connection(Command::new("put-relay-policy").about("设置跨网中继策略"))).args([
            relation(),
            required("--role", "borrow|provide"),
            version(),
            selector("--members"),
            selector("--providers"),
            required("--max-circuits", "N"),
            required("--max-pending", "N"),
            required("--max-queued-bytes", "N"),
            required("--max-bytes-per-sec", "N"),
            expiry(),
            expected(),
            enabled(),
        ]),
        signed(connection(Command::new("put-resources").about("设置跨网资源策略"))).args([
            relation(),
            version(),
            flag("--access-forward").help("允许访问转发"),
            flag("--relay-forward").help("允许中继转发"),
            required("--max-sessions", "N"),
            required("--max-circuits", "N"),
            required("--max-pending", "N"),
            required("--max-queued-bytes", "N"),
            required("--max-bytes-per-sec", "N"),
            expiry(),
            expected(),
            enabled(),
        ]),
        connection(Command::new("install-access-credential").about("安装原始 PAC1 访问凭据"))
            .hide(true)
            .arg(clap::Arg::new("first").value_name("FILE").required(true))
            .arg(option("--key", "KEY").allow_hyphen_values(true)),
        connection(Command::new("install-revocation").about("安装原始 PRV1 撤销证明"))
            .hide(true)
            .arg(clap::Arg::new("first").value_name("FILE").required(true))
            .arg(option("--key", "KEY").allow_hyphen_values(true)),
        connection(Command::new("install-issuer-delegation").about("安装原始 PID1 签发委托"))
            .hide(true)
            .arg(clap::Arg::new("first").value_name("FILE").required(true))
            .arg(option("--key", "KEY").allow_hyphen_values(true)),
        connection(Command::new("set-bootstrap-endpoint").about("登记跨网关系发现入口"))
            .hide(true)
            .args([
                required("--relation", "HEX").help("关系 ID，64 位十六进制字符"),
                required("--bind-socket", "N").help("socket：本机 UDP 绑定索引"),
                required("--endpoint", "ADDR").help("发现入口 IP:port，IPv6 使用 [地址]:port"),
                option("--key", "KEY").allow_hyphen_values(true),
            ]),
        connection(Command::new("remove-bootstrap-endpoint").about("移除跨网关系固定发现入口"))
            .hide(true)
            .args([
                required("--relation", "HEX").help("关系 ID，64 位十六进制字符"),
                required("--bind-socket", "N").help("socket：本机 UDP 绑定索引"),
                required("--endpoint", "ADDR").help("发现入口 IP:port，IPv6 使用 [地址]:port"),
                option("--key", "KEY").allow_hyphen_values(true),
            ]),
        connection(Command::new("set-rendezvous-endpoint").about("登记隐私中继会合服务与本网会合密钥"))
            .hide(true)
            .args([
                required("--relation", "HEX").help("关系 ID，64 位十六进制字符"),
                required("--bind-socket", "N").help("socket：本机 UDP 绑定索引"),
                required("--endpoint", "ADDR").help("会合服务 IP:port，IPv6 使用 [地址]:port"),
                required("--key-file", "FILE").help("32 字节原始会合密钥文件"),
                option("--key", "KEY").allow_hyphen_values(true),
            ]),
        connection(
            Command::new("set-dht").about("替换关系 DHT 的完整绑定；至少指定一族，两族索引不能相同，off 也适用"),
        )
        .hide(true)
        .args([
            required("--relation", "HEX").help("关系 ID，64 位十六进制字符"),
            option("--ipv4-socket", "N").help("本机 IPv4 UDP 绑定索引"),
            option("--ipv6-socket", "N").help("本机 IPv6 UDP 绑定索引"),
            required("--mode", "MODE").value_parser(["off", "lookup", "announce"]),
            option("--key-file", "FILE").help("32 字节原始关系发现密钥文件"),
            option("--key-generation", "N").help("关系发现密钥代次"),
            option("--bootstrap", "ADDR")
                .action(clap::ArgAction::Append)
                .help("DHT 引导路由器 host:port，可重复"),
            option("--key", "KEY").allow_hyphen_values(true),
        ]),
        connection(Command::new("status").about("查看跨网关系、用途、材料、路径与缺失原因")).args([
            option("--relation", "HEX").help("只显示指定关系 ID"),
            option("--target", "IP").help("按目标地址投影首选路径"),
        ]),
    ];
    Command::new("peering")
        .about("管理跨网关系、策略与互联材料")
        .subcommand_required(true)
        .subcommands(subcommands)
}

#[cfg(not(target_os = "linux"))]
pub(super) fn command() -> Command {
    Command::new("peering")
        .about("管理跨网关系、策略与互联材料")
        .subcommand_required(true)
        .arg_required_else_help(true)
}

pub(super) fn dispatch(matches: &ArgMatches) -> ExitCode {
    match matches.subcommand() {
        #[cfg(target_os = "linux")]
        Some((action, args)) => super::admin::peering(action, args),
        _ => super::bad_arguments(),
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use bee_node::management_rpc::hex;

    #[test]
    fn network_id_uses_twelve_lowercase_hex_digits() {
        let network: bee_core::NetworkId = [0, 1, 0x23, 0xab, 0xcd, 0xef];
        let encoded = hex(&network);
        assert_eq!(encoded, "000123abcdef");
        assert_eq!(crate::cli::decode(&encoded).unwrap(), network);
        for invalid in [
            "000123abcde",
            "000123abcdef0",
            "000123ABCDEf",
            "000123abcdeg",
            &"01".repeat(32),
        ] {
            assert!(crate::cli::decode::<6>(invalid).is_err());
        }
    }
}
