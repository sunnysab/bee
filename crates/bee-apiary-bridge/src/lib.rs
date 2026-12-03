//! 按需拉起的 bee 管理 API 特权桥。
//!
//! 桌面 GUI 以登录用户身份运行，而 bee 的 control socket 要求同 UID：`/run/bee` 是
//! 0700、socket 是 0600，服务端还比对 `peer_cred().uid()`，而 `bee.service` 以
//! `User=bee` 运行。本桥由 systemd socket 单元按连接拉起、以 `bee` 身份运行，在
//! 30 秒无请求后自行退出：不常驻，不接信号托管，也不写日志文件。
//!
//! - [`policy`]：客户端方法的分级；未列出的方法一律本地拒绝，绝不透传。
//! - [`bee`]：到成员/admin socket 的传输；admin 路径用
//!   [`bee_apiary_core::auth`] 的挑战签名完成认证。
//! - [`key`]：从受保护的 Ed25519 密钥文件加载 admin 私钥，缺失时不用写操作。
//! - [`systemd`]：`apiary.node.start` 与 `apiary.node.lifecycle` 的 D-Bus 后端。
//! - [`bridge`]：连接循环、空闲退出与请求分派。
pub mod bee;
pub mod bridge;
pub mod key;
pub mod policy;
pub mod systemd;

pub use bridge::{Bridge, BridgeConfig};
