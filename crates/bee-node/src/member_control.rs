//! 成员本地控制协议的类型化请求与响应记录。
//!
//! 信封、错误体与字段上限复用 `bee-apiary-core` 的版本化 RPC；这里只定义本地成员控制
//! 自己的方法名、参数和结果，服务端与 CLI 共用这些记录。

use crate::management_rpc::{BenchStatus, GuestBundle, Hex};
use bee_core::{Error, Result, RpcFailure};
use serde::{Deserialize, Serialize};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

/// 读取成员本地状态。
pub const STATUS_METHOD: &str = "local.status";
/// 读取成员本地统计快照。
pub const STATISTICS_METHOD: &str = "local.statistics";
/// 停止当前成员。
pub const STOP_METHOD: &str = "local.stop";
/// 启动一轮本地测速。
pub const BENCH_START_METHOD: &str = "local.bench_start";
/// 查询一轮本地测速状态。
pub const BENCH_STATUS_METHOD: &str = "local.bench_status";
/// 提交一条已签名的治理提案。
pub const CONFIG_SUBMIT_METHOD: &str = "local.config_submit";
/// 读取治理与地址物化状态。
pub const CONFIG_STATUS_METHOD: &str = "local.config_status";
/// 发起一次 STUN 观测。
pub const STUN_METHOD: &str = "local.stun";
/// 读取现有 STUN 观测。
pub const STUN_STATUS_METHOD: &str = "local.stun_status";
/// 立即刷新 DHT 种子候选。
pub const DHT_SEEDS_REFRESH_METHOD: &str = "local.dht_seeds_refresh";
/// 轮换 DHT 发现密钥。
pub const DHT_SECRET_ROTATE_METHOD: &str = "local.dht_secret_rotate";
/// 断开指定成员的本机连接意图。
pub const DISCONNECT_METHOD: &str = "local.disconnect";
/// 提交服务定义。
pub const DEFINITION_METHOD: &str = "local.definition";
/// 提交服务实例。
pub const INSTANCE_METHOD: &str = "local.instance";
/// 提交策略事件。
pub const POLICY_METHOD: &str = "local.policy";
/// 查询服务候选。
pub const CANDIDATES_METHOD: &str = "local.candidates";
/// 启动本地服务代理。
pub const PROXY_METHOD: &str = "local.proxy";
/// 停止本地服务代理。
pub const STOP_PROXY_METHOD: &str = "local.stop_proxy";
/// 读取本地服务代理状态。
pub const PROXY_STATUS_METHOD: &str = "local.proxy_status";
/// 计算 Guest 本地服务资源 ID。
pub const GUEST_RESOURCE_METHOD: &str = "local.guest_resource";
/// 提交 Guest 授权。
pub const GUEST_GRANT_METHOD: &str = "local.guest_grant";
/// 读取 Guest 授权包。
pub const GUEST_BUNDLE_METHOD: &str = "local.guest_bundle";
/// 读取成员侧 Guest 转发状态。
pub const GUEST_STATUS_METHOD: &str = "local.guest_status";
/// 提交 Exposure 租约。
pub const EXPOSURE_LEASE_METHOD: &str = "local.exposure_lease";
/// 启动 Exposure 监听。
pub const EXPOSE_METHOD: &str = "local.expose";
/// 停止 Exposure 监听。
pub const STOP_EXPOSURE_METHOD: &str = "local.stop_exposure";
/// 读取 Exposure 监听状态。
pub const EXPOSURE_STATUS_METHOD: &str = "local.exposure_status";
/// 提交服务撤销。
pub const WITHDRAW_METHOD: &str = "local.withdraw";
/// 提交 Guest 撤销。
pub const REVOKE_METHOD: &str = "local.revoke";

/// `local.stop` 的结果；此时成员已完成清理。
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocalStopped {}

/// `local.bench_start` 的参数。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BenchStartParams {
    /// 完整节点 ID（小写十六进制）或 IP 字面量。
    pub target: String,
    /// 只测指定传输通道；缺省依次测试可用通道。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub channel: Option<String>,
}

/// `local.bench_status` 的参数。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BenchStatusParams {
    pub run_id: Hex<4>,
}

/// `local.bench_start` 的结果。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocalBenchStarted {
    pub run_id: Hex<4>,
    pub peer: Hex<32>,
}

/// `local.bench_status` 的结果。
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocalBenchStatus {
    pub peer: Hex<32>,
    pub status: BenchStatus,
}

/// 已编码治理对象的十六进制原文；解码时再校验长度与字符集。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct EncodedBody(pub String);

impl EncodedBody {
    pub fn decode(&self, max_bytes: usize) -> Result<Vec<u8>> {
        let text = &self.0;
        if text.len() > max_bytes.saturating_mul(2)
            || !text.len().is_multiple_of(2)
            || !text
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        {
            return Err(Error::Rpc(RpcFailure::InvalidArgument));
        }
        bee_core::encoding::decode_vec(text.as_bytes())
            .ok_or(Error::Rpc(RpcFailure::InvalidArgument))
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConfigSubmitParams {
    pub body: EncodedBody,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StunParams {
    pub socket: usize,
    pub server: SocketAddr,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DhtSecretRotateParams {
    #[serde(default)]
    pub overlap_ms: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DisconnectParams {
    pub peer: Hex<32>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DefinitionParams {
    pub body: EncodedBody,
    pub expires: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InstanceParams {
    pub body: EncodedBody,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyParams {
    pub body: EncodedBody,
    pub expires: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CandidatesParams {
    pub service: Hex<16>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProxyParams {
    pub service: Hex<16>,
    pub ipv6: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServiceParams {
    pub service: Hex<16>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GuestResourceParams {
    pub guest: Hex<32>,
    pub local_service: Hex<16>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GuestGrantParams {
    pub body: EncodedBody,
    pub expires: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GuestBundleParams {
    pub grant: Hex<32>,
    pub index: usize,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExposureLeaseParams {
    pub body: EncodedBody,
    pub expires: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithdrawParams {
    pub kind: u8,
    pub target: Hex<32>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RevokeParams {
    pub kind: u8,
    pub target: Hex<32>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExposureParams {
    pub exposure: Hex<16>,
}

/// 本地提交返回的新对象 ID。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocalObject {
    pub id: Hex<32>,
}

/// `local.config_submit` 的排队结果。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocalConfigQueued {
    pub id: Hex<32>,
    pub committed: bool,
}

/// `local.config_status` 中的地址条目。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocalConfigAddress {
    pub id: String,
    pub node: Hex<32>,
    pub address: IpAddr,
    pub kind: u8,
    pub valid_until: u64,
}

/// `local.config_status` 的治理与物化快照。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocalConfigStatus {
    pub head: u64,
    pub head_id: String,
    pub digest: Hex<32>,
    pub acl_materialized: bool,
    pub address_forwarding_ready: bool,
    pub kernel_route_version: Option<u64>,
    pub business_materialized: bool,
    pub addresses: Vec<LocalConfigAddress>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocalStunObservation {
    pub socket: u32,
    pub local_addr: SocketAddr,
    pub server: SocketAddr,
    pub external_addr: SocketAddr,
    pub observed_at: u64,
    pub expires_at: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocalStunStatus {
    pub observations: Vec<LocalStunObservation>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocalStunStarted {
    pub socket: usize,
    pub server: SocketAddr,
}

#[cfg(feature = "connectivity-dht")]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocalDhtSeedsRefreshed {
    pub seeds_count: usize,
}

#[cfg(feature = "connectivity-dht")]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocalDhtSecretQueued {
    pub overlap_ms: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocalDisconnected {
    pub peer: Hex<32>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocalCandidate {
    pub node: Hex<32>,
    pub port: u16,
    pub definition: Hex<32>,
    pub instance: Hex<32>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocalCandidates {
    pub items: Vec<LocalCandidate>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocalGuestResource {
    pub id: Hex<16>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocalGuestBundle {
    pub bundle: GuestBundle,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocalGuestBinding {
    pub grant: String,
    pub index: usize,
    pub guest: String,
    pub direction: u8,
    pub port: u16,
    pub guest4: Ipv4Addr,
    pub member4: Ipv4Addr,
    pub guest6: Ipv6Addr,
    pub member6: Ipv6Addr,
    pub proxies: usize,
    pub healthy_backends: usize,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum LocalGuestStatus {
    Disabled {
        enabled: bool,
        bindings: Vec<LocalGuestBinding>,
    },
    Enabled {
        enabled: bool,
        listen: Option<SocketAddr>,
        clients: usize,
        active_flows: usize,
        backpressure_drops: u64,
        rejected: u64,
        last_error: Option<String>,
        tun: String,
        bindings: Vec<LocalGuestBinding>,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocalProxyStarted {
    pub listen: SocketAddr,
    pub service: Hex<16>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocalProxyStopped {
    pub service: Hex<16>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocalProxyBackend {
    pub addr: SocketAddr,
    pub healthy: bool,
    pub selected: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocalProxyStatus {
    pub active: usize,
    pub bytes: u64,
    pub accepted: u64,
    pub rejected: u64,
    pub selections: u64,
    pub healthy: usize,
    pub backends: Vec<LocalProxyBackend>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocalExposed {
    pub exposure: Hex<16>,
    pub listen: SocketAddr,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocalExposureStopped {}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum LocalExposureStatus {
    Listening {
        listening: bool,
        active: usize,
        accepted: u64,
        rejected: u64,
        bytes: u64,
        selections: u64,
    },
    Stopped {
        listening: bool,
        active: u64,
    },
}
