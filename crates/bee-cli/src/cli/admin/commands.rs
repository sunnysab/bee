//! 管理 RPC 的命令行参数和帮助。
use super::super::management::{connection, flag, option, required, signed};
use clap::{Arg, Command};

fn action(name: &'static str, about: &'static str) -> Command {
    Command::new(name).about(about)
}

fn group(name: &'static str, about: &'static str) -> Command {
    action(name, about).subcommand_required(true)
}

fn first(name: &'static str) -> Arg {
    Arg::new("first").value_name(name).required(true)
}
fn second(name: &'static str) -> Arg {
    Arg::new("second").value_name(name).required(true)
}
fn key() -> Arg {
    option("--key", "KEY").allow_hyphen_values(true).help("幂等请求键")
}
fn page(command: Command) -> Command {
    command.args([option("--limit", "N"), option("--cursor", "TOKEN")])
}

pub(in crate::cli) fn command() -> Command {
    connection(group("admin", "管理运行中的成员和网络治理")).subcommands([
        group("node", "管理本地节点").subcommands([
            action("peers", "列出邻居"),
            action("paths", "列出活动路径"),
            action("disconnect", "断开与指定节点的连接").arg(first("NODE")),
            action("stop", "通过管理 RPC 停止节点"),
        ]),
        group("config", "检查和重载节点配置").subcommands([
            action("get", "查看当前配置"),
            action("validate", "校验 TOML 配置补丁").args([option("--base-generation", "N"), first("PATCH")]),
            action("reload", "应用 TOML 配置补丁").args([
                option("--base-generation", "N"),
                flag("--durable"),
                first("PATCH"),
            ]),
            action("reload-status", "查看重载结果").arg(first("ID")),
        ]),
        governance(),
        group("dns", "管理网络 DNS 名称").subcommands([
            page(action("list", "分页列出 DNS 配置")),
            signed(action("set-domain", "设置网络域名"))
                .arg(required("--domain", "DOMAIN").help("小写单标签网络名加 .bee，例如 office.bee")),
            signed(action("set-node", "设置节点名称")).args([
                required("--node-id", "HEX"),
                required("--name", "NAME").help("节点单标签名称"),
            ]),
            signed(action("set-service", "设置服务名称")).args([
                required("--service", "HEX"),
                required("--name", "NAME").help("服务单标签名称"),
            ]),
            signed(action("set-alias", "设置区内 CNAME 别名")).args([
                required("--name", "NAME"),
                option("--target", "TARGET").help("目标短名，与 --node-id 二选一"),
                option("--node-id", "HEX").help("目标节点 ID，与 --target 二选一"),
            ]),
            signed(action("remove-alias", "删除 CNAME 别名")).arg(required("--name", "NAME")),
            signed(action("remove-node", "删除节点名称")).arg(required("--node-id", "HEX")),
            signed(action("remove-service", "删除服务名称")).arg(required("--service", "HEX")),
        ]),
        group("member", "管理成员授权").subcommands([
            action("list", "列出成员"),
            signed(action("add", "授予成员资格")).args([
                required("--node-id", "HEX"),
                flag("--relay"),
                flag("--data"),
                option("--expires", "UNIX_SECONDS|permanent").help("到期 Unix 秒数，省略时永久有效"),
            ]),
            signed(action("remove", "撤销成员资格")).arg(required("--node-id", "HEX")),
        ]),
        guest(),
        firewall(),
        acl(),
        ipam(),
        connectivity(),
        group("network", "管理网络声明").subcommands([
            action("export", "以 TOML 导出网络声明").arg(option("--output", "FILE")),
            action("plan", "预览网络声明变更").arg(first("FILE")),
            signed(action("apply", "应用网络声明")).arg(first("FILE")),
        ]),
        group("audit", "查看管理审计日志").subcommand(
            page(action("list", "读取一页审计事件，需要全网 DELEGATE_ADMIN 权限")).arg(option("--after-seq", "N")),
        ),
        tickets(),
        group("rejoin", "为运行中的成员换用新身份").subcommands([
            action("prepare", "创建会话并返回签名请求").args([option("--checkpoint-id", "HEX"), key()]),
            action("import", "将 RJNB 导入原会话").args([first("FILE"), required("--rejoin-id", "HEX"), key()]),
        ]),
        group("requests", "查询持久化写请求").subcommand(action("get", "按原始 JSON 参数查询结果").args([
            required("--method", "METHOD"),
            key().required(true),
            required("--params", "FILE"),
        ])),
        group("bench", "管理节点吞吐量测量").subcommands([
            action("start", "按节点 ID 或 IP 开始测量").args([
                first("TARGET"),
                option("--channel", "NAME").value_parser(bee_core::transport::TransportKind::NAMES),
                key(),
            ]),
            action("status", "读取一次测量快照").arg(first("RUN_ID")),
        ]),
        group("observability", "查看本地观测结果").subcommand(page(action("nodes", "读取一页已知节点"))),
    ])
}

fn governance() -> Command {
    use bee_core::management::{
        ALLOCATE_ADDRESSES, ALLOCATE_OWN_ADDRESS, DELEGATE_ADMIN, MANAGE_ACL, MANAGE_IP_POOLS, MANAGE_MEMBERS,
        MANAGE_PEERING, PUBLISH_SERVICES,
    };
    let mask_help = format!(
        "权限位
  MANAGE_MEMBERS {MANAGE_MEMBERS}
  MANAGE_ACL {MANAGE_ACL}
  ALLOCATE_ADDRESSES {ALLOCATE_ADDRESSES}
  MANAGE_IP_POOLS {MANAGE_IP_POOLS}
  PUBLISH_SERVICES {PUBLISH_SERVICES}
  MANAGE_PEERING {MANAGE_PEERING}
  DELEGATE_ADMIN {DELEGATE_ADMIN}
  ALLOCATE_OWN_ADDRESS {ALLOCATE_OWN_ADDRESS}"
    );
    group("governance", "管理治理操作与离线轮换").subcommands([
        action("head", "读取当前治理头"),
        action("commits", "列出治理提交"),
        signed(action("grant-capability", "授予主体治理权限"))
            .args([
                required("--principal", "HEX").help("主体 ID，区别于节点 ID"),
                required("--mask", "N").help("权限位按位或组合"),
                flag("--scope-network")
                    .required_unless_present("--scope-resource")
                    .conflicts_with("--scope-resource"),
                option("--scope-resource", "HEX"),
                option("--not-before", "SECS").help("起始 Unix 秒数，默认当前时间"),
                option("--expires", "SECS|never").help("到期 Unix 秒数，省略时永久有效"),
            ])
            .after_help(mask_help),
        signed(action("revoke-capability", "按授权操作 ID 撤销权限")).arg(required("--capability", "HEX")),
        action("op-status", "查询治理操作状态").arg(first("OP_ID")),
        action("wait", "等待提交或物化").args([
            option("--timeout", "MS"),
            flag("--require-materialized"),
            first("OP_ID"),
        ]),
        action("epoch-inspect", "离线检查治理存储").args([first("STATE_FILE"), option("--backup-dir", "DIR")]),
        action("epoch-export", "离线导出治理声明").args([
            first("STATE_FILE"),
            option("--realm", "HEX"),
            option("--output", "FILE"),
        ]),
        action("epoch-plan", "列出轮换将移除的文件").args([
            first("STATE_FILE"),
            required("--backup-dir", "DIR"),
            required("--epoch", "N"),
        ]),
        action("epoch-backup", "备份轮换涉及的文件并校验 SHA-256")
            .args([first("STATE_FILE"), required("--backup-dir", "DIR")]),
        action("epoch-apply", "核验备份并移除旧纪元文件").args([
            first("STATE_FILE"),
            required("--backup-dir", "DIR"),
            required("--epoch", "N"),
            required("--confirm", "rotate-epoch"),
            option("--force-reason", "REASON"),
        ]),
    ])
}

fn guest() -> Command {
    let selection = || [required("--grant", "HEX"), required("--index", "N")];
    group("guest", "管理访客授权与证明").subcommands([
        page(action("grants", "查看一页访客授权，需要资源级 MANAGE_ACL 权限")).arg(required("--resource", "HEX")),
        action("bindings", "查看本机访客绑定").arg(required("--resource", "HEX")),
        action("resource", "推导访客本地资源 ID").args([required("--guest", "HEX"), required("--service", "HEX")]),
        action("policy-put", "从 JSON 文件发布访客或服务策略").args([
            key(),
            first("SCOPE").value_parser(["service", "epoch", "local"]),
            second("FILE"),
        ]),
        action("grant", "从 JSON 文件发布访客授权").args([key(), first("FILE")]),
        action("revoke", "撤销授权或访客身份").args([
            key(),
            first("KIND").value_parser(["grant", "guest"]),
            second("TARGET"),
        ]),
        action("prepare-addresses", "为访客能力准备地址").args(selection()),
        action("bundle", "读取已有证明，不分配地址")
            .args(selection())
            .arg(option("--output", "FILE")),
        page(action("addresses", "列出节点级访客地址声明与本机生效状态")).arg(option("--guest-public", "HEX")),
        action("allocate-address", "由本机受权成员为动态访客声明分配或续期地址")
            .args([required("--guest-public", "HEX"), required("--pool", "ID")]),
        signed(action("set-address", "声明节点级访客固定或动态地址")).args([
            required("--claim", "ID"),
            required("--pool", "ID"),
            option("--realm", "HEX"),
            required("--guest-public", "HEX"),
            option("--address", "IP"),
            option("--generation", "N"),
            option("--valid-until", "SECS"),
        ]),
        signed(action("remove-address", "释放节点级访客地址声明")).arg(required("--claim", "ID")),
    ])
}

fn firewall() -> Command {
    let members = || flag("--members").help("对本网成员间的 IP 流量按发起方向执行有状态规则");
    let context = || {
        option("--context", "HEX")
            .required_unless_present("--members")
            .conflicts_with("--members")
            .help("跨网网关对的上下文 ID")
    };
    group("firewall", "管理本网成员和跨网防火墙规则").subcommands([
        action("list", "列出已提交的规则"),
        signed(action("set", "提交防火墙规则")).args([
            members(),
            context(),
            flag("--new-rule")
                .required_unless_present("--rule")
                .conflicts_with("--rule"),
            option("--rule", "ID").requires("--expected-op"),
            option("--expected-op", "OP_ID").requires("--rule"),
            option("--direction", "DIRECTION")
                .required_unless_present("--members")
                .conflicts_with("--members")
                .value_parser(["local-to-remote", "remote-to-local"]),
            required("--source", "CIDR"),
            required("--destination", "CIDR"),
            required("--protocol", "PROTO").value_parser(["tcp", "udp", "icmp", "icmp-echo"]),
            required("--effect", "EFFECT").value_parser(["allow", "deny"]),
            required("--priority", "N"),
            flag("--permanent")
                .required_unless_present("--ttl")
                .conflicts_with("--ttl"),
            option("--ttl", "SECONDS"),
            option("--source-ports", "RANGE"),
            option("--destination-ports", "RANGE"),
        ]),
        signed(action("remove", "删除防火墙规则")).args([
            members(),
            context(),
            required("--rule", "ID"),
            required("--expected-op", "OP_ID"),
        ]),
    ])
}

fn acl() -> Command {
    let put = |name, about| {
        signed(action(name, about)).args([
            required("--rule", "ID"),
            required("--effect", "EFFECT").value_parser(["allow", "deny"]),
            option("--valid-until", "SECS"),
        ])
    };
    let remove =
        |name, about| signed(action(name, about)).args([required("--rule", "ID"), option("--expected", "OP_ID")]);
    group("acl", "管理访问控制规则").subcommands([
        action("list", "列出访问控制规则"),
        signed(action("set-default", "设置本网成员间的默认访问策略"))
            .arg(required("--effect", "EFFECT").value_parser(["allow", "deny"])),
        action("evaluate", "判断资源访问权限，节点互通使用 node:节点ID").args([first("SUBJECT"), second("RESOURCE")]),
        action("multicast-resource", "离线计算组播或广播的治理资源 ID").args([
            required("--role", "ROLE").value_parser(["publish", "subscribe", "relay"]),
            required("--domain", "U32").help("虚拟域编号；当前运行时使用 1"),
            required("--group", "IP").help("精确组播或 IPv4 广播地址"),
            required("--source", "IP|any").help("any 表示组级规则；IP 表示来源级规则"),
        ]),
        put("put", "设置节点访问规则").args([required("--subject", "HEX"), required("--resource", "ID")]),
        put("put-packet", "设置报文规则，选择器支持 any、CIDR 和 node:HEX").args([
            required("--priority", "N"),
            required("--src", "SELECTOR"),
            required("--dst", "SELECTOR"),
            required("--proto", "PROTO"),
            option("--src-ports", "RANGE"),
            option("--dst-ports", "RANGE"),
        ]),
        remove("remove", "删除节点访问规则"),
        remove("remove-packet", "删除报文规则"),
    ])
}

fn ipam() -> Command {
    group("ipam", "管理地址池和地址声明").subcommands([
        action("pools", "列出地址池"),
        action("addresses", "列出地址"),
        action("claims", "列出地址声明"),
        signed(action("set-pool", "设置地址池")).args([
            required("--pool", "ID"),
            option("--realm", "HEX"),
            required("--cidr", "CIDR"),
            option("--kind", "KIND").value_parser(["member", "guest"]),
            required("--lease-secs", "N"),
        ]),
        signed(action("reserve", "静态预留地址")).args([
            required("--claim", "ID"),
            required("--pool", "ID"),
            option("--realm", "HEX"),
            required("--node-id", "HEX"),
            required("--address", "IP"),
            option("--generation", "N"),
            option("--valid-until", "SECS"),
        ]),
        signed(action("release", "释放地址声明")).arg(required("--claim", "ID")),
    ])
}

fn connectivity() -> Command {
    group("connectivity", "管理连通性策略和本机设置").subcommands([
        action("list", "列出连通性策略"),
        signed(action("set", "设置成员连通性策略")).args([
            required("--node-id", "HEX"),
            required("--mapping", "BOOL").value_parser(["true", "false"]),
            required("--dht", "MODE").value_parser(["off", "lookup", "announce"]),
        ]),
        action("mapping-set", "调整本机端口映射").args([
            required("--enabled", "BOOL").value_parser(["true", "false"]),
            option("--local-addr", "IP"),
            option("--gateway-addr", "IP"),
            option("--interface", "NAME"),
            option("--base-generation", "N"),
            key(),
        ]),
        action("dht-set", "替换本机 DHT 模式和引导列表").args([
            required("--mode", "MODE").value_parser(["off", "lookup", "announce"]),
            option("--base-generation", "N"),
            key(),
            first("BOOTSTRAP").required(false).num_args(1..=8),
        ]),
        action("seeds-replace", "替换当前选用的固定种子").args([
            required("--base-generation", "N"),
            key(),
            first("NODE_ID").num_args(1..=4),
        ]),
    ])
}

fn tickets() -> Command {
    let claims = || {
        [
            required("--authority-ref", "HEX"),
            required("--network", "HEX"),
            required("--subject", "HEX"),
            required("--revision", "N"),
            required("--valid-from", "SECONDS"),
            required("--expires", "SECONDS"),
            key(),
        ]
    };
    group("tickets", "验证、接纳、签发与撤销票据").subcommands([
        action("inspect", "验证二进制 TCKT 票据").arg(first("FILE")),
        action("admit", "接纳票据和主体的 64 字节签名").args([
            first("FILE"),
            required("--subject-proof", "FILE"),
            key(),
        ]),
        action("issue", "使用节点配置的签发身份签发票据")
            .args(claims())
            .args([flag("--relay"), flag("--data")]),
        signed(action("revoke", "移除成员并签发撤销票据")).args(claims()),
    ])
}
