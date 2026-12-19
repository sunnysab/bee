//! 按需拉起的 bee 管理 API 特权桥。
//!
//! 桌面 GUI 以登录用户身份运行，而 bee 的 admin 签名密钥和网络注册表由 `bee.service` 的
//! `User=bee` 保护。本桥由 systemd socket 单元按需拉起单个进程、以 `bee` 身份运行，
//! 读取注册表并用受保护的私钥完成 admin 挑战签名；在同一进程内并发服务所有客户端连接。
//! 每个连接在断开或 30 秒无请求后关闭，最后一个连接结束后进程自行退出：不常驻，不接信号
//! 托管，也不写日志文件。
//!
//! - [`policy`]：客户端方法的分级；未列出的方法一律本地拒绝，绝不透传。
//! - [`bee`]：到成员/admin socket 的传输；admin 路径用
//!   [`bee_apiary_core::auth`] 的挑战签名完成认证。
//! - [`key`]：从受保护的 Ed25519 密钥文件加载 admin 私钥，缺失时不用写操作。
//! - [`bridge`]：连接循环、空闲退出与请求分派。
pub mod bee;
pub mod bridge;
mod envelope;
pub mod key;
pub mod policy;

pub use bridge::{Bridge, BridgeConfig};
