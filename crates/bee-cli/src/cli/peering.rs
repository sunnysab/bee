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
        Command::new("sign-member-delegation")
            .about("离线签发成员本人使用的 PID1 委托")
            .long_about("离线签发成员本人使用的 PID1 委托。参数须来自已核验的当前治理状态或受信任导出；本命令不验证成员、地址归属、关系或期限是否仍有效。输出文件不可覆盖，安装前须核对。")
            .args([
                required("--root", "FILE").help("本网络当前治理根身份文件"),
                required("--network", "HEX").help("本网络 ID，12 位小写十六进制字符"),
                required("--relation", "HEX").help("关系 ID，64 位小写十六进制字符"),
                required("--member-public", "HEX").help("成员身份公钥，64 位小写十六进制字符"),
                required("--generation", "N").help("跨网关系代次"),
                required("--version", "N").help("根认证的证明版本，须高于相应已撤销水位"),
                required("--group", "N|none").help("成员组；无组时指定 none"),
                required("--role", "data|data-relay")
                    .value_parser(["data", "data-relay"])
                    .help("成员须具有 data 权限；同时具有 relay 权限时指定 data-relay"),
                required("--ipv4", "IP|none").help("成员拥有的 IPv4 地址；没有时指定 none"),
                required("--ipv6", "IP|none").help("成员拥有的 IPv6 地址；没有时指定 none"),
                required("--not-before", "UNIX_SECONDS").help("委托生效时间"),
                required("--expires", "UNIX_SECONDS").help("委托到期时间"),
                required("--output", "FILE").help("新建 PID1 公有证明文件，不覆盖已有文件"),
            ]),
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
        Some(("sign-member-delegation", args)) => sign_member_delegation(args),
        #[cfg(target_os = "linux")]
        Some((action, args)) => super::admin::peering(action, args),
        _ => super::bad_arguments(),
    }
}

#[cfg(target_os = "linux")]
fn sign_member_delegation(args: &ArgMatches) -> ExitCode {
    match write_member_delegation(args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("成员委托签发失败：{error:#}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(target_os = "linux")]
fn write_member_delegation(args: &ArgMatches) -> anyhow::Result<()> {
    use anyhow::{Context, ensure};
    use bee_core::peering::authorization::{MemberScope, PeeringIssuerDelegation, PeeringRelationId};
    use std::{
        fs::OpenOptions,
        io::Write,
        net::{Ipv4Addr, Ipv6Addr},
        path::Path,
    };

    let value = |name: &str| args.get_one::<String>(name).expect("required by clap").as_str();
    let network = super::decode::<6>(value("--network")).context("无效的网络 ID")?;
    let relation = PeeringRelationId::from_bytes(super::decode::<32>(value("--relation"))?).context("无效的关系 ID")?;
    let issuer = super::decode::<32>(value("--member-public")).context("无效的成员公钥")?;
    let generation = value("--generation").parse::<u64>().context("无效的关系代次")?;
    let version = value("--version").parse::<u64>().context("无效的证明版本")?;
    let group = match value("--group") {
        "none" => None,
        input => Some(input.parse::<u32>().context("无效的成员组")?),
    };
    let ipv4 = match value("--ipv4") {
        "none" => None,
        input => Some(input.parse::<Ipv4Addr>().context("无效的 IPv4 地址")?),
    };
    let ipv6 = match value("--ipv6") {
        "none" => None,
        input => Some(input.parse::<Ipv6Addr>().context("无效的 IPv6 地址")?),
    };
    ensure!(ipv4.is_some() || ipv6.is_some(), "至少指定一个成员拥有的地址");
    let not_before = value("--not-before").parse::<u64>().context("无效的生效时间")?;
    let expires = value("--expires").parse::<u64>().context("无效的到期时间")?;
    let scope = MemberScope {
        generation,
        version,
        group,
        relay: value("--role") == "data-relay",
        ipv4,
        ipv6,
    };
    let root = bee_local_config::identity::load(Path::new(value("--root"))).context("无法加载治理根身份")?;
    let delegation = PeeringIssuerDelegation::sign_member(&root, network, relation, issuer, scope, not_before, expires)
        .context("无法签发成员委托")?;
    let path = Path::new(value("--output"));
    let mut output = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .context("无法新建证明文件，现有文件不会被覆盖")?;
    output
        .write_all(&delegation.encode())
        .context("证明文件写入失败，输出文件可能不完整")?;
    output.sync_all().context("证明文件同步失败，输出文件状态不确定")?;
    Ok(())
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
