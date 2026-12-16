//! Linux 和 Windows 的成员状态。只公开资源计数，不暴露缓存的报文。
use crate::{Node, Resources, management_rpc::Hex};
use bee_core::{NetworkId, NodeId};
use serde::{Deserialize, Serialize};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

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
}
