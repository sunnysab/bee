//! 客户端方法的分级。
//!
//! 桥不实现"未知方法透传"：方法名先在这里分级，只有明确列出的方法才会被转发。
//! 只读方法分两档，因为 bee 的成员 socket 只免认证受理其中一小部分，其余读操作
//! 仍需要 admin 签名：
//!
//! - [`Route::Member`]：bee 成员 socket 直接受理的只读方法，原样直通。
//! - [`Route::AdminRead`]：只读但必须经 admin socket 认证的方法。
//! - [`Route::AdminWrite`]：显式允许的写方法，同样经 admin socket 认证。
//!
//! 新增一个方法就是在这里加一行；这是唯一需要改的授权点，README 的清单与之一一
//! 对应。`events.subscribe` 这类流式方法不在白名单里：桥的协议是一条请求一条响应。

/// 一个客户端方法在桥里的处置方式。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Route {
    /// 桥自己的方法，不转发给 bee。
    Local,
    /// 成员 socket 免认证受理的只读方法。
    Member,
    /// 需要 admin 签名的只读方法。
    AdminRead,
    /// 需要 admin 签名的显式写方法。
    AdminWrite,
    /// 不在任何白名单里：本地拒绝。
    Unsupported,
}

/// 桥自身状态与 bee socket 可达性。
pub const HEALTH: &str = "apiary.health";
/// 通过 D-Bus 请求 systemd 启动 `bee.service`。
pub const NODE_START: &str = "apiary.node.start";
/// 从 systemd 读取 `bee.service` 的单元状态。
pub const NODE_LIFECYCLE: &str = "apiary.node.lifecycle";

/// bee 成员 socket 免认证受理的只读方法。
///
/// 与 `crates/bee-node/src/service/mgmt_api.rs` 的 `authorize()` 里
/// `admin.is_none()` 分支保持同一份名单。
const MEMBER_READS: &[&str] = &[
    "node.status",
    "connectivity.status",
    "management.head",
    "management.op_status",
    "members.get",
    "acl.evaluate",
];

/// 只读但必须经 admin socket 认证的方法。
///
/// `config.validate` 不改任何状态，但 bee 要求 `admin_local_operator`，因此和
/// 本地配置操作放在同一档；`management.wait_commit` 会阻塞到提交可见，期限是 35 秒。
const ADMIN_READS: &[&str] = &[
    "config.get",
    "config.reload_status",
    "config.validate",
    "management.capabilities",
    "management.commits",
    "management.connectivity_policies",
    "management.wait_commit",
    "members.list",
    "acl.rules",
    "ipam.pools",
    "ipam.claims",
    "ipam.addresses",
    "observability.paths",
    "observability.neighbors",
    "observability.topology",
    "observability.statistics",
    "observability.nodes",
    "audit.list",
    "services.list",
    "services.candidates",
    "requests.get",
    "network.export",
    "proxy.status",
    "exposure.status",
    "guest.status",
    "guest.grant_status",
    "tickets.inspect",
];

/// 显式允许的写方法。
///
/// 只收 GUI 日常管理需要的动作：节点启停、断连、配置重载、治理提交、成员增删与
/// 服务发布。票据签发、设备重入、访客与暴露类写操作不在其中：它们要么需要 root
/// 流程，要么会扩大对外暴露面，应由本机运维完成。`node.stop` 还需要 bee 侧配置
/// `admin_local_operator = true`，见 README。
const ADMIN_WRITES: &[&str] = &[
    "node.stop",
    "node.disconnect",
    "config.reload",
    "management.prepare_op",
    "management.submit_op",
    "members.add",
    "members.remove",
    "services.definition_put",
    "services.instance_put",
    "services.policy_put",
    "services.withdraw",
];

/// 给方法分级。
pub fn route(method: &str) -> Route {
    match method {
        HEALTH | NODE_START | NODE_LIFECYCLE => Route::Local,
        _ if MEMBER_READS.contains(&method) => Route::Member,
        _ if ADMIN_READS.contains(&method) => Route::AdminRead,
        _ if ADMIN_WRITES.contains(&method) => Route::AdminWrite,
        _ => Route::Unsupported,
    }
}
