//! Apiary 本机直连方法的分级。
//!
//! Apiary 不实现"未知方法透传"：方法名先在这里分级，只有明确列出的方法才会被转发。
//! 只读方法分两档，因为 bee 的成员 socket 只免认证受理其中一小部分，其余读操作
//! 仍需要 admin 签名：
//!
//! - [`Route::Member`]：bee 成员 socket 直接受理的只读方法，原样直通。
//! - [`Route::AdminRead`]：只读但必须经 admin socket 认证的方法。
//! - [`Route::AdminWrite`]：显式允许的写方法，同样经 admin socket 认证。
//!
//! 新增一个方法就是在这里加一行；这是唯一需要改的授权点，文档的清单与之一一
//! 对应。`events.subscribe` 这类流式方法不在白名单里：Apiary 的调用是一请求一响应。
//!
//! # 与 bee 的对照结果
//!
//! 三档名单逐项对照过 `crates/bee-node/src/service/mgmt_api.rs`：
//!
//! - [`MEMBER_READS`] 与 `authorize()` 的 `admin.is_none()` 分支完全一致，
//!   6 个方法逐一对应。
//! - [`ADMIN_READS`] 与 [`ADMIN_WRITES`] 里的方法都不在该 6 个之列，因此必然要
//!   admin 签名；`authorize()` 对这些方法的每个分支都要求具体权限
//!   （`DELEGATE_ADMIN`/`MANAGE_MEMBERS`/`MANAGE_ACL`/`PUBLISH_SERVICES` 等），没有
//!   任何写方法被放进 [`ADMIN_READS`]。
//! - `node.stop` 在 `authorize()` 里额外要求 `admin.local_operator`；它只在
//!   [`ADMIN_WRITES`] 里，未误放进 [`ADMIN_READS`]。`node.bench_status`
//!   虽是读取，但同样被 `local()?` 门控，因此不在任何名单里。
//! - `events.subscribe`（`network(DELEGATE_ADMIN)` 的流式方法）不在任何名单里。
//!
//! 名称一致之外还有一处行为差异：成员 socket 会拒绝 `management.head` 的两个参数，
//! 见 [`member_param_error`]。

/// 一个客户端方法在 Apiary 里的处置方式。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Route {
    /// Apiary 自身的本机方法，不转发给 bee。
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

/// Apiary 自身状态、网络注册表与 bee socket 可达性。
pub const HEALTH: &str = "apiary.health";
/// Enumerate locally registered networks.
pub const UPSTREAMS: &str = "apiary.upstreams";
/// 用 admin 私钥签一段治理 op 的签名输入，只回签名与公钥。
pub const SIGN_OP: &str = "apiary.sign_op";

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
    "management.self",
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
    "observability.routing",
    "observability.statistics",
    "observability.nodes",
    "audit.list",
    "services.definition_template",
    "services.list",
    "services.candidates",
    "requests.get",
    "network.export",
    "proxy.status",
    "exposure.status",
    "guest.status",
    "guest.grant_status",
    "guest.address_status",
    "tickets.inspect",
];

/// 显式允许的写方法。
///
/// 只收 GUI 日常管理需要的动作：节点启停、断连、配置重载、治理提交、成员增删、
/// 服务发布、票据签发/撤销，以及节点级访客地址的分配/续期（`guest.allocate_address`
/// 仍要求管理员与目标本机成员签名者各自持有池权限）。设备重入、旧服务级访客授权与
/// 暴露类写操作不在其中：它们要么需要 root 流程，要么会扩大对外暴露面，应由本机运维完成。
/// `node.stop` 还需要 bee 侧配置 `admin_local_operator = true`，见 README。
///
/// 票据写操作放行的依据（逐条对照 `crates/bee-node/src/service/mgmt_api.rs`）：
///
/// - 权限只要求 `network(MANAGE_MEMBERS)`（`authorize()` 的
///   `"tickets.inspect" | "tickets.issue" | "tickets.revoke"` 分支），与
///   `members.add`/`members.remove` 同一档，没有额外的 `local_operator` 门控；
/// - 需要 admin 签名，也就是 Apiary 按注册项读取的、与 `admin_public_key` 匹配的
///   那把私钥；签名只落在 `tickets.issue` 的票据正本上，不改变准入 floor，也不新增
///   监听端口；
/// - 票据有效期硬性 ≤ 3600 秒、`authority_ref` 必须是本机配置的 Authority 公钥
///   （`admin_artifacts::issuance`），所以放行不能伪造任意签发者，也不能签发长期凭证。
///
/// `tickets.admit`、`rejoin.prepare`、`rejoin.import` 仍不放行：它们要求
/// `admin.local_operator`，属于本机 root 流程。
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
    "guest.allocate_address",
    "tickets.issue",
    "tickets.revoke",
];

/// bee 成员 socket 上不可用的参数。
///
/// 方法名一致不代表参数集一致：成员 socket 拒绝匿名调用者携带这些参数。Apiary 在
/// 转发前本地拒绝，否则调用方只会看到 bee 回的 `INVALID_ARGUMENT`，看不出真正原因。
///
/// `management.head` 的 `author_public`/`capability_proof` 只能用 admin 签名读取：
/// 见 `crates/bee-node/src/service/mgmt_api.rs` 的匿名 `authorize()` 分支，它对这两个参数直接
/// 返回 `BAD`。
pub fn member_param_error(operation: &bee_control_protocol::proto::request::Operation) -> Option<String> {
    let bee_control_protocol::proto::request::Operation::ManagementHead(params) = operation else {
        return None;
    };
    let offending = if params.author_public.is_some() {
        "author_public"
    } else if params.capability_proof.is_some() {
        "capability_proof"
    } else {
        return None;
    };
    Some(format!(
        "成员 socket 不接受 `management.head` 的 `{offending}` 参数，请改用需要签名的读取"
    ))
}

/// 给方法分级。
pub fn route(method: &str) -> Route {
    match method {
        HEALTH | UPSTREAMS | SIGN_OP => Route::Local,
        _ if MEMBER_READS.contains(&method) => Route::Member,
        _ if ADMIN_READS.contains(&method) => Route::AdminRead,
        _ if ADMIN_WRITES.contains(&method) => Route::AdminWrite,
        _ => Route::Unsupported,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    #[test]
    fn routes_follow_the_explicit_allow_lists() {
        for method in [HEALTH, UPSTREAMS, SIGN_OP] {
            assert_eq!(route(method), Route::Local);
        }
        for method in MEMBER_READS {
            assert_eq!(route(method), Route::Member);
        }
        for method in ADMIN_READS {
            assert_eq!(route(method), Route::AdminRead);
        }
        for method in ADMIN_WRITES {
            assert_eq!(route(method), Route::AdminWrite);
        }
        for method in ["events.subscribe", "node.bench_status", "unknown.method"] {
            assert_eq!(route(method), Route::Unsupported);
        }
    }

    #[test]
    fn allow_lists_do_not_overlap() {
        let mut seen = BTreeSet::new();
        for method in MEMBER_READS.iter().chain(ADMIN_READS).chain(ADMIN_WRITES) {
            assert!(seen.insert(*method), "duplicate method {method}");
        }
        for local in [HEALTH, UPSTREAMS, SIGN_OP] {
            assert!(!seen.contains(local), "local method {local} in allow lists");
        }
    }

    #[test]
    fn member_socket_forbidden_params_are_rejected_locally() {
        use bee_control_protocol::proto::{self, request::Operation};
        let params = proto::ManagementHeadRequest {
            author_public: Some(vec![0; 32]),
            capability_proof: None,
        };
        let error = member_param_error(&Operation::ManagementHead(params)).expect("forbidden parameter");
        assert!(error.contains("author_public"));
        assert!(member_param_error(&Operation::ManagementHead(proto::ManagementHeadRequest::default())).is_none());
        assert!(member_param_error(&Operation::NodeStatus(proto::NodeStatusRequest::default())).is_none());
    }
}
