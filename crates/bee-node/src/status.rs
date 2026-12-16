//! Linux 和 Windows 的成员状态。只公开资源计数，不暴露缓存的报文。
use crate::{Node, Resources, management_rpc::Hex};
use bee_core::{NetworkId, NodeId};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
};

mod id {
    use super::*;

    pub fn serialize<const N: usize, S: serde::Serializer>(
        bytes: &[u8; N],
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        Hex(*bytes).serialize(serializer)
    }

    pub fn deserialize<'de, const N: usize, D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> Result<[u8; N], D::Error> {
        Ok(Hex::deserialize(deserializer)?.0)
    }
}

/// 节点身份和当前已确认的本机地址。转发就绪不保证到任一对端的业务可达。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeStatus {
    #[serde(with = "id")]
    pub node_id: NodeId,
    #[serde(with = "id")]
    pub network_id: NetworkId,
    pub management_ready: bool,
    pub address_forwarding_ready: bool,
    #[serde(rename = "node_ipv4")]
    pub ipv4: Option<Ipv4Addr>,
    #[serde(rename = "node_ipv6")]
    pub ipv6: Option<Ipv6Addr>,
    pub resources: ResourceUsage,
}

/// 查询时的资源用量，不包括已经释放的资源。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResourceUsage {
    pub handshakes: usize,
    pub sessions: usize,
    pub hop_epochs: usize,
    pub paths: usize,
    pub labels: usize,
    pub pending: usize,
    pub reassembly_groups: usize,
    pub reassembly_reserved_bytes: usize,
    pub retained_packet_bytes: usize,
    pub path_metrics: usize,
}

/// 内核数据面角色的配置偏好。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum KernelPreference {
    Userspace,
    Kernel,
    Auto,
}

impl KernelPreference {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Userspace => "userspace",
            Self::Kernel => "kernel",
            Self::Auto => "auto",
        }
    }
}

/// 内核数据面报告的模式。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum KernelDataplaneMode {
    Unbound,
    Relay,
    Endpoint,
}

/// 内核端点或中继策略的选择与生效状态。
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct KernelPolicyStatus {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub active: bool,
    #[serde(default)]
    pub requested: Option<KernelPreference>,
    #[serde(default)]
    pub fallback_reason: Option<String>,
    #[serde(default)]
    pub active_paths: Option<u64>,
}

/// 内核数据面状态查询结果。查询失败时只携带错误码。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum KernelDataplaneStatus {
    Available {
        mode: KernelDataplaneMode,
        active: bool,
        active_endpoints: u64,
        #[serde(default)]
        counters: BTreeMap<String, u64>,
    },
    Unavailable {
        error: String,
    },
}

/// `node.status` 响应中的平台数据面扩展视图。
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlatformStatus {
    #[serde(default)]
    pub kernel_endpoint: Option<KernelPolicyStatus>,
    #[serde(default)]
    pub kernel_relay: Option<KernelPolicyStatus>,
    #[serde(default)]
    pub kernel_dataplane: Option<KernelDataplaneStatus>,
    #[serde(default)]
    pub kernel_route_version: Option<u64>,
    #[serde(default)]
    pub business_materialized: bool,
}

impl Resources {
    pub(crate) fn status(&self) -> ResourceUsage {
        ResourceUsage {
            handshakes: self.handshakes,
            sessions: self.sessions,
            hop_epochs: self.hop_epochs,
            paths: self.paths,
            labels: self.labels,
            pending: self.pending,
            reassembly_groups: self.reassembly_groups,
            reassembly_reserved_bytes: self.reassembly_reserved_bytes,
            retained_packet_bytes: self.retained_packet_bytes,
            path_metrics: self.path_metrics,
        }
    }
}

impl Node {
    /// 直接读取已发布视图，治理暂停时仍可查询节点状态。
    pub fn status(&self, wall: u64) -> NodeStatus {
        let node_id = self.id();
        NodeStatus {
            node_id,
            network_id: self.trust.network,
            management_ready: self.management_ready(),
            address_forwarding_ready: self.managed_business_ready(),
            ipv4: match self.business_ip(node_id, false, wall) {
                Some(IpAddr::V4(ip)) => Some(ip),
                _ => None,
            },
            ipv6: match self.business_ip(node_id, true, wall) {
                Some(IpAddr::V6(ip)) => Some(ip),
                _ => None,
            },
            resources: self.resources().status(),
        }
    }

    /// 平台数据面扩展视图，供管理 RPC 与诊断共用同一份字段定义。
    #[cfg(target_os = "linux")]
    pub fn platform_status(&self, now: u64) -> PlatformStatus {
        let route_version = self.kernel_route_version();
        PlatformStatus {
            kernel_endpoint: Some(self.kernel_status(crate::dco::Mode::Endpoint, now)),
            kernel_relay: Some(self.kernel_status(crate::dco::Mode::Relay, now)),
            kernel_dataplane: self.kernel_statistics(),
            kernel_route_version: route_version,
            business_materialized: route_version.is_some(),
        }
    }
}
