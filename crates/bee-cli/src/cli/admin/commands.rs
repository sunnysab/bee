//! 管理命令树；参数定义与各域的用例放在一起。
use crate::cli::endpoint::Connection;
use clap::{Args, Command, Subcommand};

#[derive(Args)]
pub(super) struct Admin {
    #[command(flatten)]
    pub(super) connection: Connection,
    #[command(subcommand)]
    domain: Domain,
}
#[derive(Subcommand)]
enum Domain {
    /// 管理本地节点
    #[command(subcommand)]
    Node(super::local::Node),
    /// 检查和重载节点配置
    #[command(subcommand)]
    Config(super::local::Config),
    /// 管理本机服务代理
    #[command(subcommand)]
    Proxy(super::local::Proxy),
    /// 按有效租约管理本机端口暴露
    #[command(subcommand)]
    Exposure(super::local::Exposure),
    #[cfg_attr(target_os = "linux", doc = "管理治理操作与离线轮换")]
    #[cfg_attr(windows, doc = "管理治理操作")]
    #[command(subcommand)]
    Governance(super::governance::Governance),
    /// 管理网络 DNS 名称
    #[command(subcommand)]
    Dns(super::directory::Dns),
    /// 管理成员授权
    #[command(subcommand)]
    Member(super::directory::Member),
    /// 管理访客地址与策略
    #[command(subcommand)]
    Guest(super::operations::Guest),
    /// 管理有状态防火墙
    #[command(subcommand)]
    Firewall(super::policy::Firewall),
    /// 管理访问控制规则
    #[command(subcommand)]
    Acl(super::policy::Acl),
    /// 管理地址池与地址声明
    #[command(subcommand)]
    Ipam(super::directory::Ipam),
    /// 管理连通性策略和本机设置
    #[command(subcommand)]
    Connectivity(super::operations::Connectivity),
    /// 管理网络声明
    #[command(subcommand)]
    Network(super::declaration::Declaration),
    /// 查看管理审计日志
    #[command(subcommand)]
    Audit(super::local::Audit),
    /// 验证、接纳、签发与撤销票据
    #[command(subcommand)]
    Tickets(super::operations::Tickets),
    /// 为成员换用新身份
    #[command(subcommand)]
    Rejoin(super::operations::Rejoin),
    /// 查询持久化写请求
    #[command(subcommand)]
    Requests(super::operations::Requests),
    /// 管理吞吐量测量
    #[command(subcommand)]
    Bench(super::operations::Bench),
    /// 查看本地观测结果
    #[command(subcommand)]
    Observability(super::operations::Observability),
}
impl Admin {
    pub(super) fn run(self) -> anyhow::Result<()> {
        match self.domain {
            Domain::Node(op) => op.run(self.connection),
            Domain::Config(op) => op.run(self.connection),
            Domain::Proxy(op) => op.run(self.connection),
            Domain::Exposure(op) => op.run(self.connection),
            Domain::Governance(op) => op.run(self.connection),
            Domain::Dns(op) => op.run(self.connection),
            Domain::Member(op) => op.run(self.connection),
            Domain::Guest(op) => op.run(self.connection),
            Domain::Firewall(op) => op.run(self.connection),
            Domain::Acl(op) => op.run(self.connection),
            Domain::Ipam(op) => op.run(self.connection),
            Domain::Connectivity(op) => op.run(self.connection),
            Domain::Network(op) => op.run(self.connection),
            Domain::Audit(op) => op.run(self.connection),
            Domain::Tickets(op) => op.run(self.connection),
            Domain::Rejoin(op) => op.run(self.connection),
            Domain::Requests(op) => op.run(self.connection),
            Domain::Bench(op) => op.run(self.connection),
            Domain::Observability(op) => op.run(self.connection),
        }
    }
}
pub(in crate::cli) fn command() -> Command {
    Admin::augment_args(Command::new("admin").about("管理运行中的成员和网络治理")).mut_args(|arg| arg.global(true))
}
