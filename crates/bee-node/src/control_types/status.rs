use super::{Wire, wire};
use crate::{autonomy, management_rpc, member_status, metrics, status, telemetry};
use bee_control_protocol::proto as p;
use bee_core::{Error, Result, RpcFailure};
const BAD: Error = Error::Rpc(RpcFailure::InvalidArgument);

impl Wire<i32> for status::ManagementCondition {
    fn wire(self) -> Result<i32> {
        Ok(match self {
            Self::Ok => 1,
            Self::Busy => 2,
            Self::Capacity => 3,
            Self::Fork => 4,
            Self::Corrupt => 5,
            Self::Disabled => 6,
        })
    }
}

impl Wire<status::ManagementCondition> for i32 {
    fn wire(self) -> Result<status::ManagementCondition> {
        Ok(match self {
            1 => status::ManagementCondition::Ok,
            2 => status::ManagementCondition::Busy,
            3 => status::ManagementCondition::Capacity,
            4 => status::ManagementCondition::Fork,
            5 => status::ManagementCondition::Corrupt,
            6 => status::ManagementCondition::Disabled,
            _ => return Err(BAD),
        })
    }
}

impl Wire<i32> for status::ManagementExhaustion {
    fn wire(self) -> Result<i32> {
        Ok(match self {
            Self::Material => 1,
            Self::Image => 2,
            Self::Table => 3,
        })
    }
}

impl Wire<status::ManagementExhaustion> for i32 {
    fn wire(self) -> Result<status::ManagementExhaustion> {
        Ok(match self {
            1 => status::ManagementExhaustion::Material,
            2 => status::ManagementExhaustion::Image,
            3 => status::ManagementExhaustion::Table,
            _ => return Err(BAD),
        })
    }
}

impl Wire<i32> for status::PeeringRole {
    fn wire(self) -> Result<i32> {
        Ok(match self {
            Self::Member => 1,
            Self::Gateway => 2,
        })
    }
}

impl Wire<status::PeeringRole> for i32 {
    fn wire(self) -> Result<status::PeeringRole> {
        Ok(match self {
            1 => status::PeeringRole::Member,
            2 => status::PeeringRole::Gateway,
            _ => return Err(BAD),
        })
    }
}

impl Wire<i32> for status::PeeringHandshakeState {
    fn wire(self) -> Result<i32> {
        Ok(match self {
            Self::Waiting => 1,
            Self::Handshaking => 2,
            Self::Established => 3,
            Self::NotApplicable => 4,
        })
    }
}

impl Wire<status::PeeringHandshakeState> for i32 {
    fn wire(self) -> Result<status::PeeringHandshakeState> {
        Ok(match self {
            1 => status::PeeringHandshakeState::Waiting,
            2 => status::PeeringHandshakeState::Handshaking,
            3 => status::PeeringHandshakeState::Established,
            4 => status::PeeringHandshakeState::NotApplicable,
            _ => return Err(BAD),
        })
    }
}

impl Wire<i32> for status::PeeringTargetRoute {
    fn wire(self) -> Result<i32> {
        Ok(match self {
            Self::InvalidHost => 1,
            Self::Pending => 2,
            Self::Preferred => 3,
            Self::Alternate => 4,
        })
    }
}

impl Wire<status::PeeringTargetRoute> for i32 {
    fn wire(self) -> Result<status::PeeringTargetRoute> {
        Ok(match self {
            1 => status::PeeringTargetRoute::InvalidHost,
            2 => status::PeeringTargetRoute::Pending,
            3 => status::PeeringTargetRoute::Preferred,
            4 => status::PeeringTargetRoute::Alternate,
            _ => return Err(BAD),
        })
    }
}

impl Wire<i32> for status::KernelPreference {
    fn wire(self) -> Result<i32> {
        Ok(match self {
            Self::Userspace => 1,
            Self::Kernel => 2,
            Self::Auto => 3,
        })
    }
}

impl Wire<status::KernelPreference> for i32 {
    fn wire(self) -> Result<status::KernelPreference> {
        Ok(match self {
            1 => status::KernelPreference::Userspace,
            2 => status::KernelPreference::Kernel,
            3 => status::KernelPreference::Auto,
            _ => return Err(BAD),
        })
    }
}

impl Wire<i32> for status::KernelDataplaneMode {
    fn wire(self) -> Result<i32> {
        Ok(match self {
            Self::Unbound => 1,
            Self::Relay => 2,
            Self::Endpoint => 3,
        })
    }
}

impl Wire<status::KernelDataplaneMode> for i32 {
    fn wire(self) -> Result<status::KernelDataplaneMode> {
        Ok(match self {
            1 => status::KernelDataplaneMode::Unbound,
            2 => status::KernelDataplaneMode::Relay,
            3 => status::KernelDataplaneMode::Endpoint,
            _ => return Err(BAD),
        })
    }
}

impl Wire<i32> for management_rpc::StatisticsMode {
    fn wire(self) -> Result<i32> {
        Ok(match self {
            Self::Off => 1,
            Self::Builtin => 2,
            Self::Otel => 3,
        })
    }
}

impl Wire<management_rpc::StatisticsMode> for i32 {
    fn wire(self) -> Result<management_rpc::StatisticsMode> {
        Ok(match self {
            1 => management_rpc::StatisticsMode::Off,
            2 => management_rpc::StatisticsMode::Builtin,
            3 => management_rpc::StatisticsMode::Otel,
            _ => return Err(BAD),
        })
    }
}

impl Wire<i32> for management_rpc::ObservabilityNodeSource {
    fn wire(self) -> Result<i32> {
        Ok(match self {
            Self::Local => 1,
            Self::LocalGovernance => 2,
        })
    }
}

impl Wire<management_rpc::ObservabilityNodeSource> for i32 {
    fn wire(self) -> Result<management_rpc::ObservabilityNodeSource> {
        Ok(match self {
            1 => management_rpc::ObservabilityNodeSource::Local,
            2 => management_rpc::ObservabilityNodeSource::LocalGovernance,
            _ => return Err(BAD),
        })
    }
}

impl Wire<i32> for management_rpc::PathKind {
    fn wire(self) -> Result<i32> {
        Ok(match self {
            Self::Direct => 1,
            Self::Relay => 2,
        })
    }
}

impl Wire<management_rpc::PathKind> for i32 {
    fn wire(self) -> Result<management_rpc::PathKind> {
        Ok(match self {
            1 => management_rpc::PathKind::Direct,
            2 => management_rpc::PathKind::Relay,
            _ => return Err(BAD),
        })
    }
}

impl Wire<i32> for management_rpc::PathPolicyOrigin {
    fn wire(self) -> Result<i32> {
        Ok(match self {
            Self::Local => 1,
            Self::Governance => 2,
            Self::GovernanceDowngraded => 3,
            Self::LocalAndGovernance => 4,
        })
    }
}

impl Wire<management_rpc::PathPolicyOrigin> for i32 {
    fn wire(self) -> Result<management_rpc::PathPolicyOrigin> {
        Ok(match self {
            1 => management_rpc::PathPolicyOrigin::Local,
            2 => management_rpc::PathPolicyOrigin::Governance,
            3 => management_rpc::PathPolicyOrigin::GovernanceDowngraded,
            4 => management_rpc::PathPolicyOrigin::LocalAndGovernance,
            _ => return Err(BAD),
        })
    }
}

impl Wire<i32> for management_rpc::PathPolicyRoute {
    fn wire(self) -> Result<i32> {
        Ok(match self {
            Self::PreferDirect => 1,
            Self::PreferRelay => 2,
            Self::DirectOnly => 3,
            Self::RelayOnly => 4,
        })
    }
}

impl Wire<management_rpc::PathPolicyRoute> for i32 {
    fn wire(self) -> Result<management_rpc::PathPolicyRoute> {
        Ok(match self {
            1 => management_rpc::PathPolicyRoute::PreferDirect,
            2 => management_rpc::PathPolicyRoute::PreferRelay,
            3 => management_rpc::PathPolicyRoute::DirectOnly,
            4 => management_rpc::PathPolicyRoute::RelayOnly,
            _ => return Err(BAD),
        })
    }
}

impl Wire<i32> for management_rpc::PathPolicyFamily {
    fn wire(self) -> Result<i32> {
        Ok(match self {
            Self::Any => 1,
            Self::Ipv4Only => 2,
            Self::Ipv6Only => 3,
        })
    }
}

impl Wire<management_rpc::PathPolicyFamily> for i32 {
    fn wire(self) -> Result<management_rpc::PathPolicyFamily> {
        Ok(match self {
            1 => management_rpc::PathPolicyFamily::Any,
            2 => management_rpc::PathPolicyFamily::Ipv4Only,
            3 => management_rpc::PathPolicyFamily::Ipv6Only,
            _ => return Err(BAD),
        })
    }
}

impl Wire<i32> for management_rpc::OuterFamily {
    fn wire(self) -> Result<i32> {
        Ok(match self {
            Self::Ipv4 => 1,
            Self::Ipv6 => 2,
        })
    }
}

impl Wire<management_rpc::OuterFamily> for i32 {
    fn wire(self) -> Result<management_rpc::OuterFamily> {
        Ok(match self {
            1 => management_rpc::OuterFamily::Ipv4,
            2 => management_rpc::OuterFamily::Ipv6,
            _ => return Err(BAD),
        })
    }
}

impl Wire<i32> for management_rpc::RoutingAdvertiseMode {
    fn wire(self) -> Result<i32> {
        Ok(match self {
            Self::Exclusive => 1,
            Self::Failover => 2,
        })
    }
}

impl Wire<management_rpc::RoutingAdvertiseMode> for i32 {
    fn wire(self) -> Result<management_rpc::RoutingAdvertiseMode> {
        Ok(match self {
            1 => management_rpc::RoutingAdvertiseMode::Exclusive,
            2 => management_rpc::RoutingAdvertiseMode::Failover,
            _ => return Err(BAD),
        })
    }
}

impl Wire<i32> for management_rpc::RoutingRouteStatus {
    fn wire(self) -> Result<i32> {
        Ok(match self {
            Self::Active => 1,
            Self::ConflictSuppressed => 2,
        })
    }
}

impl Wire<management_rpc::RoutingRouteStatus> for i32 {
    fn wire(self) -> Result<management_rpc::RoutingRouteStatus> {
        Ok(match self {
            1 => management_rpc::RoutingRouteStatus::Active,
            2 => management_rpc::RoutingRouteStatus::ConflictSuppressed,
            _ => return Err(BAD),
        })
    }
}

impl Wire<p::PeerStatus> for status::PeerStatus {
    fn wire(self) -> Result<p::PeerStatus> {
        Ok(p::PeerStatus {
            node: Some(wire(self.node)?),
            name: self.name,
        })
    }
}

impl Wire<status::PeerStatus> for p::PeerStatus {
    fn wire(self) -> Result<status::PeerStatus> {
        Ok(status::PeerStatus {
            node: wire(self.node.ok_or(BAD)?)?,
            name: self.name,
        })
    }
}

impl Wire<p::ManagementCapacity> for status::ManagementCapacity {
    fn wire(self) -> Result<p::ManagementCapacity> {
        Ok(p::ManagementCapacity {
            ops: Some(u64::try_from(self.ops).map_err(|_| BAD)?),
            material_used: Some(u64::try_from(self.material_used).map_err(|_| BAD)?),
            material_limit: Some(u64::try_from(self.material_limit).map_err(|_| BAD)?),
            image_used: Some(u64::try_from(self.image_used).map_err(|_| BAD)?),
            image_limit: Some(u64::try_from(self.image_limit).map_err(|_| BAD)?),
            exhausted: self.exhausted.map(|v| -> Result<_> { wire(v) }).transpose()?,
            table: self.table,
        })
    }
}

impl Wire<status::ManagementCapacity> for p::ManagementCapacity {
    fn wire(self) -> Result<status::ManagementCapacity> {
        Ok(status::ManagementCapacity {
            ops: usize::try_from(self.ops.ok_or(BAD)?).map_err(|_| BAD)?,
            material_used: usize::try_from(self.material_used.ok_or(BAD)?).map_err(|_| BAD)?,
            material_limit: usize::try_from(self.material_limit.ok_or(BAD)?).map_err(|_| BAD)?,
            image_used: usize::try_from(self.image_used.ok_or(BAD)?).map_err(|_| BAD)?,
            image_limit: usize::try_from(self.image_limit.ok_or(BAD)?).map_err(|_| BAD)?,
            exhausted: self.exhausted.map(|v| -> Result<_> { wire(v) }).transpose()?,
            table: self.table,
        })
    }
}

impl Wire<p::ManagementStatus> for status::ManagementStatus {
    fn wire(self) -> Result<p::ManagementStatus> {
        Ok(p::ManagementStatus {
            enabled: Some(self.enabled),
            ready: Some(self.ready),
            unavailable_reason: Some(wire(self.condition)?),
            capacity: self.capacity.map(|v| -> Result<_> { wire(v) }).transpose()?,
        })
    }
}

impl Wire<status::ManagementStatus> for p::ManagementStatus {
    fn wire(self) -> Result<status::ManagementStatus> {
        Ok(status::ManagementStatus {
            enabled: self.enabled.ok_or(BAD)?,
            ready: self.ready.ok_or(BAD)?,
            condition: wire(self.unavailable_reason.ok_or(BAD)?)?,
            capacity: self.capacity.map(|v| -> Result<_> { wire(v) }).transpose()?,
        })
    }
}

impl Wire<p::TransportStatusResponse> for status::TransportStatusResponse {
    fn wire(self) -> Result<p::TransportStatusResponse> {
        Ok(p::TransportStatusResponse {
            state: Some(self.state),
            waiting: self
                .waiting
                .into_iter()
                .map(|v| -> Result<_> { wire(v) })
                .collect::<Result<Vec<_>>>()?,
        })
    }
}

impl Wire<status::TransportStatusResponse> for p::TransportStatusResponse {
    fn wire(self) -> Result<status::TransportStatusResponse> {
        Ok(status::TransportStatusResponse {
            state: self.state.ok_or(BAD)?,
            waiting: self
                .waiting
                .into_iter()
                .map(|v| -> Result<_> { wire(v) })
                .collect::<Result<Vec<_>>>()?,
        })
    }
}

impl Wire<p::TransportWaitResponse> for status::TransportWaitResponse {
    fn wire(self) -> Result<p::TransportWaitResponse> {
        Ok(p::TransportWaitResponse {
            declaration: self
                .declaration
                .map(|v| -> Result<_> { u64::try_from(v).map_err(|_| BAD) })
                .transpose()?,
            reason: Some(self.reason),
        })
    }
}

impl Wire<status::TransportWaitResponse> for p::TransportWaitResponse {
    fn wire(self) -> Result<status::TransportWaitResponse> {
        Ok(status::TransportWaitResponse {
            declaration: self
                .declaration
                .map(|v| -> Result<_> { usize::try_from(v).map_err(|_| BAD) })
                .transpose()?,
            reason: self.reason.ok_or(BAD)?,
        })
    }
}

impl Wire<p::WindowsTunStatus> for status::WindowsTunStatus {
    fn wire(self) -> Result<p::WindowsTunStatus> {
        Ok(p::WindowsTunStatus {
            name: Some(self.name),
            index: Some(self.index),
            mtu: Some(u64::try_from(self.mtu).map_err(|_| BAD)?),
            ring_full_drops: Some(self.ring_full_drops),
            waiting_packets: Some(u64::try_from(self.waiting_packets).map_err(|_| BAD)?),
            waiting_bytes: Some(u64::try_from(self.waiting_bytes).map_err(|_| BAD)?),
            applied: self.applied.map(|v| -> Result<_> { wire(v) }).transpose()?,
        })
    }
}

impl Wire<status::WindowsTunStatus> for p::WindowsTunStatus {
    fn wire(self) -> Result<status::WindowsTunStatus> {
        Ok(status::WindowsTunStatus {
            name: self.name.ok_or(BAD)?,
            index: self.index.ok_or(BAD)?,
            mtu: usize::try_from(self.mtu.ok_or(BAD)?).map_err(|_| BAD)?,
            ring_full_drops: self.ring_full_drops.ok_or(BAD)?,
            waiting_packets: usize::try_from(self.waiting_packets.ok_or(BAD)?).map_err(|_| BAD)?,
            waiting_bytes: usize::try_from(self.waiting_bytes.ok_or(BAD)?).map_err(|_| BAD)?,
            applied: self.applied.map(|v| -> Result<_> { wire(v) }).transpose()?,
        })
    }
}

impl Wire<p::WindowsTunApplied> for status::WindowsTunApplied {
    fn wire(self) -> Result<p::WindowsTunApplied> {
        Ok(p::WindowsTunApplied {
            version: Some(self.version),
            generation: Some(self.generation),
        })
    }
}

impl Wire<status::WindowsTunApplied> for p::WindowsTunApplied {
    fn wire(self) -> Result<status::WindowsTunApplied> {
        Ok(status::WindowsTunApplied {
            version: self.version.ok_or(BAD)?,
            generation: self.generation.ok_or(BAD)?,
        })
    }
}

impl Wire<p::PeeringStatus> for status::PeeringStatus {
    fn wire(self) -> Result<p::PeeringStatus> {
        Ok(p::PeeringStatus {
            configured: Some(self.configured),
            mappings: self
                .mappings
                .into_iter()
                .map(|v| -> Result<_> { wire(v) })
                .collect::<Result<Vec<_>>>()?,
            relations: self.relations.into_iter().map(wire).collect::<Result<Vec<_>>>()?,
            relay: if self.relay.is_empty() {
                None
            } else {
                Some(wire(self.relay)?)
            },
        })
    }
}

impl Wire<status::PeeringStatus> for p::PeeringStatus {
    fn wire(self) -> Result<status::PeeringStatus> {
        Ok(status::PeeringStatus {
            configured: self.configured.ok_or(BAD)?,
            mappings: self
                .mappings
                .into_iter()
                .map(|v| -> Result<_> { wire(v) })
                .collect::<Result<Vec<_>>>()?,
            relations: self.relations.into_iter().map(wire).collect::<Result<Vec<_>>>()?,
            relay: self.relay.map(wire).transpose()?.unwrap_or_default(),
        })
    }
}

impl Wire<p::PeeringPurposeStatus> for status::PeeringPurposeStatus {
    fn wire(self) -> Result<p::PeeringPurposeStatus> {
        Ok(p::PeeringPurposeStatus {
            approved: Some(self.approved),
            state: Some(self.state),
            reason: self.reason,
            version: Some(self.version),
            expires: Some(self.expires),
            rules: Some(self.rules),
        })
    }
}

impl Wire<status::PeeringPurposeStatus> for p::PeeringPurposeStatus {
    fn wire(self) -> Result<status::PeeringPurposeStatus> {
        Ok(status::PeeringPurposeStatus {
            approved: self.approved.ok_or(BAD)?,
            state: self.state.ok_or(BAD)?,
            reason: self.reason,
            version: self.version.ok_or(BAD)?,
            expires: self.expires.ok_or(BAD)?,
            rules: self.rules.ok_or(BAD)?,
        })
    }
}

impl Wire<p::PeeringRelationStatus> for status::PeeringRelationStatus {
    fn wire(self) -> Result<p::PeeringRelationStatus> {
        Ok(p::PeeringRelationStatus {
            relation: Some(self.relation),
            remote_network: Some(self.remote_network),
            remote_root: Some(self.remote_root),
            generation: Some(self.generation),
            active: Some(self.active),
            expires: Some(self.expires),
            discovery: Some(wire(self.discovery)?),
            access: Some(wire(self.access)?),
            relay: Some(wire(self.relay)?),
            resources: Some(wire(self.resources)?),
            member_sessions: Some(self.member_sessions),
            gateway_sessions: Some(self.gateway_sessions),
            relation_sessions: Some(self.relation_sessions),
            privacy_member_sessions: Some(self.privacy_member_sessions),
            forward_routes: Some(self.forward_routes),
            ready_paths: Some(self.ready_paths),
            active_flows: Some(self.active_flows),
            remote_members: Some(self.remote_members),
            peer_candidates: Some(self.peer_candidates),
            has_directory: Some(self.has_directory),
            local_member_credential: Some(self.local_member_credential),
            peer_access_credentials: Some(self.peer_access_credentials),
            selected_path: Some(self.selected_path),
            forwarded_frames: Some(self.forwarded_frames),
            forwarded_bytes: Some(self.forwarded_bytes),
            target_delivered: self.target_delivered,
            missing: self.missing,
        })
    }
}

impl Wire<status::PeeringRelationStatus> for p::PeeringRelationStatus {
    fn wire(self) -> Result<status::PeeringRelationStatus> {
        Ok(status::PeeringRelationStatus {
            relation: self.relation.ok_or(BAD)?,
            remote_network: self.remote_network.ok_or(BAD)?,
            remote_root: self.remote_root.ok_or(BAD)?,
            generation: self.generation.ok_or(BAD)?,
            active: self.active.ok_or(BAD)?,
            expires: self.expires.ok_or(BAD)?,
            discovery: wire(self.discovery.ok_or(BAD)?)?,
            access: wire(self.access.ok_or(BAD)?)?,
            relay: wire(self.relay.ok_or(BAD)?)?,
            resources: wire(self.resources.ok_or(BAD)?)?,
            member_sessions: self.member_sessions.ok_or(BAD)?,
            gateway_sessions: self.gateway_sessions.ok_or(BAD)?,
            relation_sessions: self.relation_sessions.ok_or(BAD)?,
            privacy_member_sessions: self.privacy_member_sessions.ok_or(BAD)?,
            forward_routes: self.forward_routes.ok_or(BAD)?,
            ready_paths: self.ready_paths.ok_or(BAD)?,
            active_flows: self.active_flows.ok_or(BAD)?,
            remote_members: self.remote_members.ok_or(BAD)?,
            peer_candidates: self.peer_candidates.ok_or(BAD)?,
            has_directory: self.has_directory.ok_or(BAD)?,
            local_member_credential: self.local_member_credential.ok_or(BAD)?,
            peer_access_credentials: self.peer_access_credentials.ok_or(BAD)?,
            selected_path: self.selected_path.ok_or(BAD)?,
            forwarded_frames: self.forwarded_frames.ok_or(BAD)?,
            forwarded_bytes: self.forwarded_bytes.ok_or(BAD)?,
            target_delivered: self.target_delivered,
            missing: self.missing,
        })
    }
}

impl Wire<p::PeeringRelayStatus> for status::PeeringRelayStatus {
    fn wire(self) -> Result<p::PeeringRelayStatus> {
        Ok(p::PeeringRelayStatus {
            configured: Some(u64::try_from(self.configured).map_err(|_| BAD)?),
            active: Some(u64::try_from(self.active).map_err(|_| BAD)?),
            forwarded_frames: Some(self.forwarded_frames),
            forwarded_bytes: Some(self.forwarded_bytes),
            rejected_frames: Some(self.rejected_frames),
            peers: self
                .peers
                .into_iter()
                .map(|v| -> Result<_> { wire(v) })
                .collect::<Result<Vec<_>>>()?,
        })
    }
}

impl Wire<status::PeeringRelayStatus> for p::PeeringRelayStatus {
    fn wire(self) -> Result<status::PeeringRelayStatus> {
        Ok(status::PeeringRelayStatus {
            configured: usize::try_from(self.configured.ok_or(BAD)?).map_err(|_| BAD)?,
            active: usize::try_from(self.active.ok_or(BAD)?).map_err(|_| BAD)?,
            forwarded_frames: self.forwarded_frames.ok_or(BAD)?,
            forwarded_bytes: self.forwarded_bytes.ok_or(BAD)?,
            rejected_frames: self.rejected_frames.ok_or(BAD)?,
            peers: self
                .peers
                .into_iter()
                .map(|v| -> Result<_> { wire(v) })
                .collect::<Result<Vec<_>>>()?,
        })
    }
}

impl Wire<p::PeeringRelayPeerStatus> for status::PeeringRelayPeerStatus {
    fn wire(self) -> Result<p::PeeringRelayPeerStatus> {
        Ok(p::PeeringRelayPeerStatus {
            peer: Some(wire(self.peer)?),
            relay: Some(wire(self.relay)?),
            remote_network: Some(wire(self.remote_network)?),
            synthetic: Some(wire(self.synthetic)?),
            valid_until: Some(self.valid_until),
        })
    }
}

impl Wire<status::PeeringRelayPeerStatus> for p::PeeringRelayPeerStatus {
    fn wire(self) -> Result<status::PeeringRelayPeerStatus> {
        Ok(status::PeeringRelayPeerStatus {
            peer: wire(self.peer.ok_or(BAD)?)?,
            relay: wire(self.relay.ok_or(BAD)?)?,
            remote_network: wire(self.remote_network.ok_or(BAD)?)?,
            synthetic: wire(self.synthetic.ok_or(BAD)?)?,
            valid_until: self.valid_until.ok_or(BAD)?,
        })
    }
}

impl Wire<p::PeeringTrafficStatus> for status::PeeringTrafficStatus {
    fn wire(self) -> Result<p::PeeringTrafficStatus> {
        Ok(p::PeeringTrafficStatus {
            tx_frames: Some(self.tx_frames),
            tx_bytes: Some(self.tx_bytes),
            rx_frames: Some(self.rx_frames),
            rx_bytes: Some(self.rx_bytes),
            tx_packets: Some(self.tx_packets),
            tx_fragmented_packets: Some(self.tx_fragmented_packets),
            rx_packets: Some(self.rx_packets),
            rx_reassembled_packets: Some(self.rx_reassembled_packets),
            relay_tx_frames: Some(self.relay_tx_frames),
            relay_tx_bytes: Some(self.relay_tx_bytes),
            relay_rx_frames: Some(self.relay_rx_frames),
            relay_rx_bytes: Some(self.relay_rx_bytes),
        })
    }
}

impl Wire<status::PeeringTrafficStatus> for p::PeeringTrafficStatus {
    fn wire(self) -> Result<status::PeeringTrafficStatus> {
        Ok(status::PeeringTrafficStatus {
            tx_frames: self.tx_frames.ok_or(BAD)?,
            tx_bytes: self.tx_bytes.ok_or(BAD)?,
            rx_frames: self.rx_frames.ok_or(BAD)?,
            rx_bytes: self.rx_bytes.ok_or(BAD)?,
            tx_packets: self.tx_packets.ok_or(BAD)?,
            tx_fragmented_packets: self.tx_fragmented_packets.ok_or(BAD)?,
            rx_packets: self.rx_packets.ok_or(BAD)?,
            rx_reassembled_packets: self.rx_reassembled_packets.ok_or(BAD)?,
            relay_tx_frames: self.relay_tx_frames.ok_or(BAD)?,
            relay_tx_bytes: self.relay_tx_bytes.ok_or(BAD)?,
            relay_rx_frames: self.relay_rx_frames.ok_or(BAD)?,
            relay_rx_bytes: self.relay_rx_bytes.ok_or(BAD)?,
        })
    }
}

impl Wire<p::PeeringControlStatus> for status::PeeringControlStatus {
    fn wire(self) -> Result<p::PeeringControlStatus> {
        Ok(p::PeeringControlStatus {
            sessions_established: Some(self.sessions_established),
            continuous_rekeys: Some(self.continuous_rekeys),
            keepalive_sent: Some(self.keepalive_sent),
            keepalive_acked: Some(self.keepalive_acked),
        })
    }
}

impl Wire<status::PeeringControlStatus> for p::PeeringControlStatus {
    fn wire(self) -> Result<status::PeeringControlStatus> {
        Ok(status::PeeringControlStatus {
            sessions_established: self.sessions_established.ok_or(BAD)?,
            continuous_rekeys: self.continuous_rekeys.ok_or(BAD)?,
            keepalive_sent: self.keepalive_sent.ok_or(BAD)?,
            keepalive_acked: self.keepalive_acked.ok_or(BAD)?,
        })
    }
}

impl Wire<p::PeerGatewayCandidate> for status::PeerGatewayCandidate {
    fn wire(self) -> Result<p::PeerGatewayCandidate> {
        Ok(p::PeerGatewayCandidate {
            gateway: Some(wire(self.gateway)?),
            context: Some(wire(self.context)?),
            advertised: Some(self.advertised),
            path_ready: Some(self.path_ready),
        })
    }
}

impl Wire<status::PeerGatewayCandidate> for p::PeerGatewayCandidate {
    fn wire(self) -> Result<status::PeerGatewayCandidate> {
        Ok(status::PeerGatewayCandidate {
            gateway: wire(self.gateway.ok_or(BAD)?)?,
            context: wire(self.context.ok_or(BAD)?)?,
            advertised: self.advertised.ok_or(BAD)?,
            path_ready: self.path_ready.ok_or(BAD)?,
        })
    }
}

impl Wire<p::PeeringDeclarationStatus> for status::PeeringDeclarationStatus {
    fn wire(self) -> Result<p::PeeringDeclarationStatus> {
        Ok(p::PeeringDeclarationStatus {
            phase: Some(self.phase),
            previous_until: self.previous_until,
            remote_version: Some(self.remote_version),
            remote_expires: Some(self.remote_expires),
            auto_renew: Some(self.auto_renew),
            local_version: Some(self.local_version),
            local_declaration_expires: self.local_declaration_expires,
            local_sequence: Some(self.local_sequence),
            local_expires: Some(self.local_expires),
            session_local_version: self.session_local_version,
            session_remote_version: self.session_remote_version,
        })
    }
}

impl Wire<status::PeeringDeclarationStatus> for p::PeeringDeclarationStatus {
    fn wire(self) -> Result<status::PeeringDeclarationStatus> {
        Ok(status::PeeringDeclarationStatus {
            phase: self.phase.ok_or(BAD)?,
            previous_until: self.previous_until,
            remote_version: self.remote_version.ok_or(BAD)?,
            remote_expires: self.remote_expires.ok_or(BAD)?,
            auto_renew: self.auto_renew.ok_or(BAD)?,
            local_version: self.local_version.ok_or(BAD)?,
            local_declaration_expires: self.local_declaration_expires,
            local_sequence: self.local_sequence.ok_or(BAD)?,
            local_expires: self.local_expires.ok_or(BAD)?,
            session_local_version: self.session_local_version,
            session_remote_version: self.session_remote_version,
        })
    }
}

impl Wire<p::PeeringKeepaliveStatus> for status::PeeringKeepaliveStatus {
    fn wire(self) -> Result<p::PeeringKeepaliveStatus> {
        Ok(p::PeeringKeepaliveStatus {
            interval_ms: Some(self.interval_ms),
            pending: Some(u64::try_from(self.pending).map_err(|_| BAD)?),
            local_mtu_blocked: Some(self.local_mtu_blocked),
            remote_mtu_blocked: Some(self.remote_mtu_blocked),
            deprioritized: Some(self.deprioritized),
        })
    }
}

impl Wire<status::PeeringKeepaliveStatus> for p::PeeringKeepaliveStatus {
    fn wire(self) -> Result<status::PeeringKeepaliveStatus> {
        Ok(status::PeeringKeepaliveStatus {
            interval_ms: self.interval_ms.ok_or(BAD)?,
            pending: usize::try_from(self.pending.ok_or(BAD)?).map_err(|_| BAD)?,
            local_mtu_blocked: self.local_mtu_blocked.ok_or(BAD)?,
            remote_mtu_blocked: self.remote_mtu_blocked.ok_or(BAD)?,
            deprioritized: self.deprioritized.ok_or(BAD)?,
        })
    }
}

impl Wire<p::PeeringTransitStatus> for status::PeeringTransitStatus {
    fn wire(self) -> Result<p::PeeringTransitStatus> {
        Ok(p::PeeringTransitStatus {
            configured: Some(u64::try_from(self.configured).map_err(|_| BAD)?),
            earliest_expires: Some(self.earliest_expires),
            expired: Some(u64::try_from(self.expired).map_err(|_| BAD)?),
            withdrawn: Some(u64::try_from(self.withdrawn).map_err(|_| BAD)?),
            root_revoked: Some(u64::try_from(self.root_revoked).map_err(|_| BAD)?),
            pending_ack: Some(u64::try_from(self.pending_ack).map_err(|_| BAD)?),
        })
    }
}

impl Wire<status::PeeringTransitStatus> for p::PeeringTransitStatus {
    fn wire(self) -> Result<status::PeeringTransitStatus> {
        Ok(status::PeeringTransitStatus {
            configured: usize::try_from(self.configured.ok_or(BAD)?).map_err(|_| BAD)?,
            earliest_expires: self.earliest_expires.ok_or(BAD)?,
            expired: usize::try_from(self.expired.ok_or(BAD)?).map_err(|_| BAD)?,
            withdrawn: usize::try_from(self.withdrawn.ok_or(BAD)?).map_err(|_| BAD)?,
            root_revoked: usize::try_from(self.root_revoked.ok_or(BAD)?).map_err(|_| BAD)?,
            pending_ack: usize::try_from(self.pending_ack.ok_or(BAD)?).map_err(|_| BAD)?,
        })
    }
}

impl Wire<p::MtuStatus> for status::MtuStatus {
    fn wire(self) -> Result<p::MtuStatus> {
        Ok(p::MtuStatus {
            direction: Some(self.direction),
            family: Some(self.family),
            socket: Some(u64::try_from(self.socket).map_err(|_| BAD)?),
            state: Some(self.state),
            confirmed_frame_bytes: self
                .confirmed_frame_bytes
                .map(|v| -> Result<_> { Ok(u32::from(v)) })
                .transpose()?,
            observed_cap_bytes: self
                .observed_cap_bytes
                .map(|v| -> Result<_> { u64::try_from(v).map_err(|_| BAD) })
                .transpose()?,
            probe_size_bytes: self
                .probe_size_bytes
                .map(|v| -> Result<_> { Ok(u32::from(v)) })
                .transpose()?,
            probe_count: Some(u32::from(self.probe_count)),
            last_event: Some(self.last_event),
            valid_for_ms: self.valid_for_ms,
        })
    }
}

impl Wire<status::MtuStatus> for p::MtuStatus {
    fn wire(self) -> Result<status::MtuStatus> {
        Ok(status::MtuStatus {
            direction: self.direction.ok_or(BAD)?,
            family: self.family.ok_or(BAD)?,
            socket: usize::try_from(self.socket.ok_or(BAD)?).map_err(|_| BAD)?,
            state: self.state.ok_or(BAD)?,
            confirmed_frame_bytes: self
                .confirmed_frame_bytes
                .map(|v| -> Result<_> { u16::try_from(v).map_err(|_| BAD) })
                .transpose()?,
            observed_cap_bytes: self
                .observed_cap_bytes
                .map(|v| -> Result<_> { usize::try_from(v).map_err(|_| BAD) })
                .transpose()?,
            probe_size_bytes: self
                .probe_size_bytes
                .map(|v| -> Result<_> { u16::try_from(v).map_err(|_| BAD) })
                .transpose()?,
            probe_count: u8::try_from(self.probe_count.ok_or(BAD)?).map_err(|_| BAD)?,
            last_event: self.last_event.ok_or(BAD)?,
            valid_for_ms: self.valid_for_ms,
        })
    }
}

impl Wire<p::ConnectivitySummary> for status::ConnectivitySummary {
    fn wire(self) -> Result<p::ConnectivitySummary> {
        Ok(p::ConnectivitySummary {
            dht: Some(wire(self.dht)?),
            mapping: self.mapping.map(|v| -> Result<_> { wire(v) }).transpose()?,
            mapping_samples: self
                .mapping_samples
                .into_iter()
                .map(|v| -> Result<_> { wire(v) })
                .collect::<Result<Vec<_>>>()?,
            punch: self
                .punch
                .into_iter()
                .map(|v| -> Result<_> { wire(v) })
                .collect::<Result<Vec<_>>>()?,
            punch_announcement_rejections: self
                .punch_announcement_rejections
                .into_iter()
                .map(|v| -> Result<_> { wire(v) })
                .collect::<Result<Vec<_>>>()?,
            direct_probe_events: self
                .direct_probe_events
                .into_iter()
                .map(|v| -> Result<_> { wire(v) })
                .collect::<Result<Vec<_>>>()?,
            stun: self
                .stun
                .into_iter()
                .map(|v| -> Result<_> { wire(v) })
                .collect::<Result<Vec<_>>>()?,
        })
    }
}

impl Wire<status::ConnectivitySummary> for p::ConnectivitySummary {
    fn wire(self) -> Result<status::ConnectivitySummary> {
        Ok(status::ConnectivitySummary {
            dht: wire(self.dht.ok_or(BAD)?)?,
            mapping: self.mapping.map(|v| -> Result<_> { wire(v) }).transpose()?,
            mapping_samples: self
                .mapping_samples
                .into_iter()
                .map(|v| -> Result<_> { wire(v) })
                .collect::<Result<Vec<_>>>()?,
            punch: self
                .punch
                .into_iter()
                .map(|v| -> Result<_> { wire(v) })
                .collect::<Result<Vec<_>>>()?,
            punch_announcement_rejections: self
                .punch_announcement_rejections
                .into_iter()
                .map(|v| -> Result<_> { wire(v) })
                .collect::<Result<Vec<_>>>()?,
            direct_probe_events: self
                .direct_probe_events
                .into_iter()
                .map(|v| -> Result<_> { wire(v) })
                .collect::<Result<Vec<_>>>()?,
            stun: self
                .stun
                .into_iter()
                .map(|v| -> Result<_> { wire(v) })
                .collect::<Result<Vec<_>>>()?,
        })
    }
}

impl Wire<p::DhtUnsupported> for status::DhtUnsupported {
    fn wire(self) -> Result<p::DhtUnsupported> {
        Ok(p::DhtUnsupported {
            enabled: Some(self.enabled),
            feature_available: Some(self.feature_available),
        })
    }
}

impl Wire<status::DhtUnsupported> for p::DhtUnsupported {
    fn wire(self) -> Result<status::DhtUnsupported> {
        Ok(status::DhtUnsupported {
            enabled: self.enabled.ok_or(BAD)?,
            feature_available: self.feature_available.ok_or(BAD)?,
        })
    }
}

impl Wire<p::DhtAvailable> for status::DhtAvailable {
    fn wire(self) -> Result<p::DhtAvailable> {
        Ok(p::DhtAvailable {
            enabled: Some(self.enabled),
            read_only: self.read_only,
            cleanup_pending: Some(self.cleanup_pending),
            local: self.local.map(|v| -> Result<_> { Ok(v.to_string()) }).transpose()?,
            announce_enabled: Some(self.announce_enabled),
            sequence: self.sequence,
            generation: self.generation,
            hints_count: self
                .hints_count
                .map(|v| -> Result<_> { u64::try_from(v).map_err(|_| BAD) })
                .transpose()?,
            last_error: self.last_error,
            last_announce_error: self.last_announce_error,
        })
    }
}

impl Wire<status::DhtAvailable> for p::DhtAvailable {
    fn wire(self) -> Result<status::DhtAvailable> {
        Ok(status::DhtAvailable {
            enabled: self.enabled.ok_or(BAD)?,
            read_only: self.read_only,
            cleanup_pending: self.cleanup_pending.ok_or(BAD)?,
            local: self
                .local
                .map(|v| -> Result<_> { v.parse().map_err(|_| BAD) })
                .transpose()?,
            announce_enabled: self.announce_enabled.ok_or(BAD)?,
            sequence: self.sequence,
            generation: self.generation,
            hints_count: self
                .hints_count
                .map(|v| -> Result<_> { usize::try_from(v).map_err(|_| BAD) })
                .transpose()?,
            last_error: self.last_error,
            last_announce_error: self.last_announce_error,
        })
    }
}

impl Wire<p::MappingObservationStatus> for status::MappingObservationStatus {
    fn wire(self) -> Result<p::MappingObservationStatus> {
        Ok(p::MappingObservationStatus {
            socket: Some(u64::try_from(self.socket).map_err(|_| BAD)?),
            local: Some(self.local.to_string()),
            external: Some(self.external.to_string()),
            generation: Some(self.generation),
            observed_at: Some(self.observed_at),
            expires_at: Some(self.expires_at),
            public_reachability_proven: Some(self.public_reachability_proven),
        })
    }
}

impl Wire<status::MappingObservationStatus> for p::MappingObservationStatus {
    fn wire(self) -> Result<status::MappingObservationStatus> {
        Ok(status::MappingObservationStatus {
            socket: usize::try_from(self.socket.ok_or(BAD)?).map_err(|_| BAD)?,
            local: self.local.ok_or(BAD)?.parse().map_err(|_| BAD)?,
            external: self.external.ok_or(BAD)?.parse().map_err(|_| BAD)?,
            generation: self.generation.ok_or(BAD)?,
            observed_at: self.observed_at.ok_or(BAD)?,
            expires_at: self.expires_at.ok_or(BAD)?,
            public_reachability_proven: self.public_reachability_proven.ok_or(BAD)?,
        })
    }
}

impl Wire<p::MappingSummaryStatus> for status::MappingSummaryStatus {
    fn wire(self) -> Result<p::MappingSummaryStatus> {
        Ok(p::MappingSummaryStatus {
            socket: Some(u64::try_from(self.socket).map_err(|_| BAD)?),
            generation: Some(self.generation),
            local: Some(wire(self.local)?),
            state: Some(self.state),
            distinct_target_ips: Some(u64::try_from(self.distinct_target_ips).map_err(|_| BAD)?),
            distinct_target_endpoints: Some(u64::try_from(self.distinct_target_endpoints).map_err(|_| BAD)?),
            samples: self
                .samples
                .into_iter()
                .map(|v| -> Result<_> { wire(v) })
                .collect::<Result<Vec<_>>>()?,
        })
    }
}

impl Wire<status::MappingSummaryStatus> for p::MappingSummaryStatus {
    fn wire(self) -> Result<status::MappingSummaryStatus> {
        Ok(status::MappingSummaryStatus {
            socket: usize::try_from(self.socket.ok_or(BAD)?).map_err(|_| BAD)?,
            generation: self.generation.ok_or(BAD)?,
            local: wire(self.local.ok_or(BAD)?)?,
            state: self.state.ok_or(BAD)?,
            distinct_target_ips: usize::try_from(self.distinct_target_ips.ok_or(BAD)?).map_err(|_| BAD)?,
            distinct_target_endpoints: usize::try_from(self.distinct_target_endpoints.ok_or(BAD)?).map_err(|_| BAD)?,
            samples: self
                .samples
                .into_iter()
                .map(|v| -> Result<_> { wire(v) })
                .collect::<Result<Vec<_>>>()?,
        })
    }
}

impl Wire<p::MappingSampleStatus> for status::MappingSampleStatus {
    fn wire(self) -> Result<p::MappingSampleStatus> {
        Ok(p::MappingSampleStatus {
            source: Some(self.source),
            observer: self.observer.map(|v| -> Result<_> { wire(v) }).transpose()?,
            target: Some(wire(self.target)?),
            external: Some(wire(self.external)?),
            observed_at: Some(self.observed_at),
            expires_at: Some(self.expires_at),
        })
    }
}

impl Wire<status::MappingSampleStatus> for p::MappingSampleStatus {
    fn wire(self) -> Result<status::MappingSampleStatus> {
        Ok(status::MappingSampleStatus {
            source: self.source.ok_or(BAD)?,
            observer: self.observer.map(|v| -> Result<_> { wire(v) }).transpose()?,
            target: wire(self.target.ok_or(BAD)?)?,
            external: wire(self.external.ok_or(BAD)?)?,
            observed_at: self.observed_at.ok_or(BAD)?,
            expires_at: self.expires_at.ok_or(BAD)?,
        })
    }
}

impl Wire<p::StunObservationStatus> for status::StunObservationStatus {
    fn wire(self) -> Result<p::StunObservationStatus> {
        Ok(p::StunObservationStatus {
            socket: Some(self.socket),
            generation: Some(self.generation),
            local: Some(wire(self.local)?),
            server: Some(wire(self.server)?),
            external: Some(wire(self.external)?),
            observed_at: Some(self.observed_at),
            expires_at: Some(self.expires_at),
        })
    }
}

impl Wire<status::StunObservationStatus> for p::StunObservationStatus {
    fn wire(self) -> Result<status::StunObservationStatus> {
        Ok(status::StunObservationStatus {
            socket: self.socket.ok_or(BAD)?,
            generation: self.generation.ok_or(BAD)?,
            local: wire(self.local.ok_or(BAD)?)?,
            server: wire(self.server.ok_or(BAD)?)?,
            external: wire(self.external.ok_or(BAD)?)?,
            observed_at: self.observed_at.ok_or(BAD)?,
            expires_at: self.expires_at.ok_or(BAD)?,
        })
    }
}

impl Wire<p::PunchAnnouncementRejectionStatus> for status::PunchAnnouncementRejectionStatus {
    fn wire(self) -> Result<p::PunchAnnouncementRejectionStatus> {
        Ok(p::PunchAnnouncementRejectionStatus {
            at_ms: Some(self.at_ms),
            peer: Some(wire(self.peer)?),
            ingress: Some(wire(self.ingress)?),
            source: Some(wire(self.source)?),
            message_id: Some(wire(self.message_id)?),
            phase: Some(u32::from(self.phase)),
            referenced_sequence: Some(self.referenced_sequence),
            directory_sequence: self.directory_sequence,
            directory_candidates: self
                .directory_candidates
                .map(|v| -> Result<_> { u64::try_from(v).map_err(|_| BAD) })
                .transpose()?,
            node_sequence: self.node_sequence,
            node_udp_candidates: self
                .node_udp_candidates
                .map(|v| -> Result<_> { u64::try_from(v).map_err(|_| BAD) })
                .transpose()?,
        })
    }
}

impl Wire<status::PunchAnnouncementRejectionStatus> for p::PunchAnnouncementRejectionStatus {
    fn wire(self) -> Result<status::PunchAnnouncementRejectionStatus> {
        Ok(status::PunchAnnouncementRejectionStatus {
            at_ms: self.at_ms.ok_or(BAD)?,
            peer: wire(self.peer.ok_or(BAD)?)?,
            ingress: wire(self.ingress.ok_or(BAD)?)?,
            source: wire(self.source.ok_or(BAD)?)?,
            message_id: wire(self.message_id.ok_or(BAD)?)?,
            phase: u8::try_from(self.phase.ok_or(BAD)?).map_err(|_| BAD)?,
            referenced_sequence: self.referenced_sequence.ok_or(BAD)?,
            directory_sequence: self.directory_sequence,
            directory_candidates: self
                .directory_candidates
                .map(|v| -> Result<_> { usize::try_from(v).map_err(|_| BAD) })
                .transpose()?,
            node_sequence: self.node_sequence,
            node_udp_candidates: self
                .node_udp_candidates
                .map(|v| -> Result<_> { usize::try_from(v).map_err(|_| BAD) })
                .transpose()?,
        })
    }
}

impl Wire<p::DirectProbeEventStatus> for status::DirectProbeEventStatus {
    fn wire(self) -> Result<p::DirectProbeEventStatus> {
        Ok(p::DirectProbeEventStatus {
            peer: Some(wire(self.peer)?),
            message_id: Some(wire(self.message_id)?),
            phase: Some(u32::from(self.phase)),
            socket: Some(u64::try_from(self.socket).map_err(|_| BAD)?),
            at_ms: Some(self.at_ms),
            stage: Some(self.stage),
            verified: Some(self.verified),
            error: self.error,
        })
    }
}

impl Wire<status::DirectProbeEventStatus> for p::DirectProbeEventStatus {
    fn wire(self) -> Result<status::DirectProbeEventStatus> {
        Ok(status::DirectProbeEventStatus {
            peer: wire(self.peer.ok_or(BAD)?)?,
            message_id: wire(self.message_id.ok_or(BAD)?)?,
            phase: u8::try_from(self.phase.ok_or(BAD)?).map_err(|_| BAD)?,
            socket: usize::try_from(self.socket.ok_or(BAD)?).map_err(|_| BAD)?,
            at_ms: self.at_ms.ok_or(BAD)?,
            stage: self.stage.ok_or(BAD)?,
            verified: self.verified.ok_or(BAD)?,
            error: self.error,
        })
    }
}

impl Wire<p::ResourceUsage> for status::ResourceUsage {
    fn wire(self) -> Result<p::ResourceUsage> {
        Ok(p::ResourceUsage {
            handshakes: Some(u64::try_from(self.handshakes).map_err(|_| BAD)?),
            sessions: Some(u64::try_from(self.sessions).map_err(|_| BAD)?),
            hop_epochs: Some(u64::try_from(self.hop_epochs).map_err(|_| BAD)?),
            paths: Some(u64::try_from(self.paths).map_err(|_| BAD)?),
            labels: Some(u64::try_from(self.labels).map_err(|_| BAD)?),
            pending: Some(u64::try_from(self.pending).map_err(|_| BAD)?),
            reassembly_groups: Some(u64::try_from(self.reassembly_groups).map_err(|_| BAD)?),
            reassembly_reserved_bytes: Some(u64::try_from(self.reassembly_reserved_bytes).map_err(|_| BAD)?),
            retained_packet_bytes: Some(u64::try_from(self.retained_packet_bytes).map_err(|_| BAD)?),
            path_metrics: Some(u64::try_from(self.path_metrics).map_err(|_| BAD)?),
        })
    }
}

impl Wire<status::ResourceUsage> for p::ResourceUsage {
    fn wire(self) -> Result<status::ResourceUsage> {
        Ok(status::ResourceUsage {
            handshakes: usize::try_from(self.handshakes.ok_or(BAD)?).map_err(|_| BAD)?,
            sessions: usize::try_from(self.sessions.ok_or(BAD)?).map_err(|_| BAD)?,
            hop_epochs: usize::try_from(self.hop_epochs.ok_or(BAD)?).map_err(|_| BAD)?,
            paths: usize::try_from(self.paths.ok_or(BAD)?).map_err(|_| BAD)?,
            labels: usize::try_from(self.labels.ok_or(BAD)?).map_err(|_| BAD)?,
            pending: usize::try_from(self.pending.ok_or(BAD)?).map_err(|_| BAD)?,
            reassembly_groups: usize::try_from(self.reassembly_groups.ok_or(BAD)?).map_err(|_| BAD)?,
            reassembly_reserved_bytes: usize::try_from(self.reassembly_reserved_bytes.ok_or(BAD)?).map_err(|_| BAD)?,
            retained_packet_bytes: usize::try_from(self.retained_packet_bytes.ok_or(BAD)?).map_err(|_| BAD)?,
            path_metrics: usize::try_from(self.path_metrics.ok_or(BAD)?).map_err(|_| BAD)?,
        })
    }
}

impl Wire<p::KernelPolicyStatus> for status::KernelPolicyStatus {
    fn wire(self) -> Result<p::KernelPolicyStatus> {
        Ok(p::KernelPolicyStatus {
            enabled: Some(self.enabled),
            active: Some(self.active),
            requested: self.requested.map(|v| -> Result<_> { wire(v) }).transpose()?,
            fallback_reason: self.fallback_reason,
            active_paths: self.active_paths,
        })
    }
}

impl Wire<status::KernelPolicyStatus> for p::KernelPolicyStatus {
    fn wire(self) -> Result<status::KernelPolicyStatus> {
        Ok(status::KernelPolicyStatus {
            enabled: self.enabled.ok_or(BAD)?,
            active: self.active.ok_or(BAD)?,
            requested: self.requested.map(|v| -> Result<_> { wire(v) }).transpose()?,
            fallback_reason: self.fallback_reason,
            active_paths: self.active_paths,
        })
    }
}

impl Wire<p::GovernanceDnsStatus> for member_status::GovernanceDnsStatus {
    fn wire(self) -> Result<p::GovernanceDnsStatus> {
        Ok(p::GovernanceDnsStatus {
            domain: self.domain,
            members: self
                .members
                .into_iter()
                .map(|v| -> Result<_> { wire(v) })
                .collect::<Result<Vec<_>>>()?,
        })
    }
}

impl Wire<member_status::GovernanceDnsStatus> for p::GovernanceDnsStatus {
    fn wire(self) -> Result<member_status::GovernanceDnsStatus> {
        Ok(member_status::GovernanceDnsStatus {
            domain: self.domain,
            members: self
                .members
                .into_iter()
                .map(|v| -> Result<_> { wire(v) })
                .collect::<Result<Vec<_>>>()?,
        })
    }
}

impl Wire<p::GovernanceDnsMember> for member_status::GovernanceDnsMember {
    fn wire(self) -> Result<p::GovernanceDnsMember> {
        Ok(p::GovernanceDnsMember {
            node: Some(wire(self.node)?),
            name: Some(self.name),
        })
    }
}

impl Wire<member_status::GovernanceDnsMember> for p::GovernanceDnsMember {
    fn wire(self) -> Result<member_status::GovernanceDnsMember> {
        Ok(member_status::GovernanceDnsMember {
            node: wire(self.node.ok_or(BAD)?)?,
            name: self.name.ok_or(BAD)?,
        })
    }
}

impl Wire<p::CapabilityStatus> for member_status::CapabilityStatus {
    fn wire(self) -> Result<p::CapabilityStatus> {
        Ok(p::CapabilityStatus {
            native: Some(self.native),
            closed: Some(self.closed),
        })
    }
}

impl Wire<member_status::CapabilityStatus> for p::CapabilityStatus {
    fn wire(self) -> Result<member_status::CapabilityStatus> {
        Ok(member_status::CapabilityStatus {
            native: self.native.ok_or(BAD)?,
            closed: self.closed.ok_or(BAD)?,
        })
    }
}

impl Wire<p::UdpSocketStatus> for member_status::UdpSocketStatus {
    fn wire(self) -> Result<p::UdpSocketStatus> {
        Ok(p::UdpSocketStatus {
            socket: Some(u64::try_from(self.socket).map_err(|_| BAD)?),
            local: self.local.map(|v| -> Result<_> { wire(v) }).transpose()?,
            cookie: self.cookie,
            receive: self.receive.map(|v| -> Result<_> { wire(v) }).transpose()?,
        })
    }
}

impl Wire<member_status::UdpSocketStatus> for p::UdpSocketStatus {
    fn wire(self) -> Result<member_status::UdpSocketStatus> {
        Ok(member_status::UdpSocketStatus {
            socket: usize::try_from(self.socket.ok_or(BAD)?).map_err(|_| BAD)?,
            local: self.local.map(|v| -> Result<_> { wire(v) }).transpose()?,
            cookie: self.cookie,
            receive: self.receive.map(|v| -> Result<_> { wire(v) }).transpose()?,
        })
    }
}

impl Wire<p::UdpReceiveStatus> for member_status::UdpReceiveStatus {
    fn wire(self) -> Result<p::UdpReceiveStatus> {
        Ok(p::UdpReceiveStatus {
            memory_bytes: Some(self.memory_bytes),
            buffer_bytes: Some(self.buffer_bytes),
            drops: Some(self.drops),
        })
    }
}

impl Wire<member_status::UdpReceiveStatus> for p::UdpReceiveStatus {
    fn wire(self) -> Result<member_status::UdpReceiveStatus> {
        Ok(member_status::UdpReceiveStatus {
            memory_bytes: self.memory_bytes.ok_or(BAD)?,
            buffer_bytes: self.buffer_bytes.ok_or(BAD)?,
            drops: self.drops.ok_or(BAD)?,
        })
    }
}

impl Wire<p::PathMetricsRecord> for member_status::PathMetricsRecord {
    fn wire(self) -> Result<p::PathMetricsRecord> {
        Ok(p::PathMetricsRecord {
            path: Some(wire(self.path)?),
            metrics: Some(wire(self.metrics)?),
        })
    }
}

impl Wire<member_status::PathMetricsRecord> for p::PathMetricsRecord {
    fn wire(self) -> Result<member_status::PathMetricsRecord> {
        Ok(member_status::PathMetricsRecord {
            path: wire(self.path.ok_or(BAD)?)?,
            metrics: wire(self.metrics.ok_or(BAD)?)?,
        })
    }
}

impl Wire<p::DiagnosticsStatus> for member_status::DiagnosticsStatus {
    fn wire(self) -> Result<p::DiagnosticsStatus> {
        Ok(p::DiagnosticsStatus {
            bind: self
                .bind
                .into_iter()
                .map(|v| -> Result<_> { wire(v) })
                .collect::<Result<Vec<_>>>()?,
            bootstrap_observations: self
                .bootstrap_observations
                .into_iter()
                .map(|v| -> Result<_> { wire(v) })
                .collect::<Result<Vec<_>>>()?,
            tcp_carriers: Some(u64::try_from(self.tcp_carriers).map_err(|_| BAD)?),
            reachable: self
                .reachable
                .into_iter()
                .map(|v| -> Result<_> { wire(v) })
                .collect::<Result<Vec<_>>>()?,
            neighbors: self
                .neighbors
                .into_iter()
                .map(|v| -> Result<_> { wire(v) })
                .collect::<Result<Vec<_>>>()?,
            resources: Some(wire(self.resources)?),
        })
    }
}

impl Wire<member_status::DiagnosticsStatus> for p::DiagnosticsStatus {
    fn wire(self) -> Result<member_status::DiagnosticsStatus> {
        Ok(member_status::DiagnosticsStatus {
            bind: self
                .bind
                .into_iter()
                .map(|v| -> Result<_> { wire(v) })
                .collect::<Result<Vec<_>>>()?,
            bootstrap_observations: self
                .bootstrap_observations
                .into_iter()
                .map(|v| -> Result<_> { wire(v) })
                .collect::<Result<Vec<_>>>()?,
            tcp_carriers: usize::try_from(self.tcp_carriers.ok_or(BAD)?).map_err(|_| BAD)?,
            reachable: self
                .reachable
                .into_iter()
                .map(|v| -> Result<_> { wire(v) })
                .collect::<Result<Vec<_>>>()?,
            neighbors: self
                .neighbors
                .into_iter()
                .map(|v| -> Result<_> { wire(v) })
                .collect::<Result<Vec<_>>>()?,
            resources: wire(self.resources.ok_or(BAD)?)?,
        })
    }
}

impl Wire<p::BootstrapObservationStatus> for member_status::BootstrapObservationStatus {
    fn wire(self) -> Result<p::BootstrapObservationStatus> {
        Ok(p::BootstrapObservationStatus {
            bootstrap: Some(wire(self.bootstrap)?),
            socket: Some(u64::try_from(self.socket).map_err(|_| BAD)?),
            local: Some(wire(self.local)?),
            server: Some(wire(self.server)?),
            external: Some(wire(self.external)?),
            observed_at: Some(self.observed_at),
            expires_at: Some(self.expires_at),
        })
    }
}

impl Wire<member_status::BootstrapObservationStatus> for p::BootstrapObservationStatus {
    fn wire(self) -> Result<member_status::BootstrapObservationStatus> {
        Ok(member_status::BootstrapObservationStatus {
            bootstrap: wire(self.bootstrap.ok_or(BAD)?)?,
            socket: usize::try_from(self.socket.ok_or(BAD)?).map_err(|_| BAD)?,
            local: wire(self.local.ok_or(BAD)?)?,
            server: wire(self.server.ok_or(BAD)?)?,
            external: wire(self.external.ok_or(BAD)?)?,
            observed_at: self.observed_at.ok_or(BAD)?,
            expires_at: self.expires_at.ok_or(BAD)?,
        })
    }
}

impl Wire<p::ReachablePeerStatus> for member_status::ReachablePeerStatus {
    fn wire(self) -> Result<p::ReachablePeerStatus> {
        Ok(p::ReachablePeerStatus {
            peer: Some(wire(self.peer)?),
            active_paths: Some(u64::try_from(self.active_paths).map_err(|_| BAD)?),
        })
    }
}

impl Wire<member_status::ReachablePeerStatus> for p::ReachablePeerStatus {
    fn wire(self) -> Result<member_status::ReachablePeerStatus> {
        Ok(member_status::ReachablePeerStatus {
            peer: wire(self.peer.ok_or(BAD)?)?,
            active_paths: usize::try_from(self.active_paths.ok_or(BAD)?).map_err(|_| BAD)?,
        })
    }
}

impl Wire<p::NeighborStatus> for member_status::NeighborStatus {
    fn wire(self) -> Result<p::NeighborStatus> {
        Ok(p::NeighborStatus {
            peer: Some(wire(self.peer)?),
            configured: self
                .configured
                .into_iter()
                .map(|v| -> Result<_> { wire(v) })
                .collect::<Result<Vec<_>>>()?,
            live_endpoints: self
                .live_endpoints
                .into_iter()
                .map(|v| -> Result<_> { wire(v) })
                .collect::<Result<Vec<_>>>()?,
            probes: self
                .probes
                .into_iter()
                .map(|v| -> Result<_> { wire(v) })
                .collect::<Result<Vec<_>>>()?,
            pmtu: self
                .pmtu
                .into_iter()
                .map(|v| -> Result<_> { wire(v) })
                .collect::<Result<Vec<_>>>()?,
            hop_epoch_installed: Some(self.hop_epoch_installed),
            live_validated_tuples: Some(u64::try_from(self.live_validated_tuples).map_err(|_| BAD)?),
        })
    }
}

impl Wire<member_status::NeighborStatus> for p::NeighborStatus {
    fn wire(self) -> Result<member_status::NeighborStatus> {
        Ok(member_status::NeighborStatus {
            peer: wire(self.peer.ok_or(BAD)?)?,
            configured: self
                .configured
                .into_iter()
                .map(|v| -> Result<_> { wire(v) })
                .collect::<Result<Vec<_>>>()?,
            live_endpoints: self
                .live_endpoints
                .into_iter()
                .map(|v| -> Result<_> { wire(v) })
                .collect::<Result<Vec<_>>>()?,
            probes: self
                .probes
                .into_iter()
                .map(|v| -> Result<_> { wire(v) })
                .collect::<Result<Vec<_>>>()?,
            pmtu: self
                .pmtu
                .into_iter()
                .map(|v| -> Result<_> { wire(v) })
                .collect::<Result<Vec<_>>>()?,
            hop_epoch_installed: self.hop_epoch_installed.ok_or(BAD)?,
            live_validated_tuples: usize::try_from(self.live_validated_tuples.ok_or(BAD)?).map_err(|_| BAD)?,
        })
    }
}

impl Wire<p::NeighborProbeStatus> for member_status::NeighborProbeStatus {
    fn wire(self) -> Result<p::NeighborProbeStatus> {
        Ok(p::NeighborProbeStatus {
            address: Some(wire(self.address)?),
            socket: Some(u64::try_from(self.socket).map_err(|_| BAD)?),
            transport: Some(self.transport),
            metrics: Some(wire(self.metrics)?),
        })
    }
}

impl Wire<member_status::NeighborProbeStatus> for p::NeighborProbeStatus {
    fn wire(self) -> Result<member_status::NeighborProbeStatus> {
        Ok(member_status::NeighborProbeStatus {
            address: wire(self.address.ok_or(BAD)?)?,
            socket: usize::try_from(self.socket.ok_or(BAD)?).map_err(|_| BAD)?,
            transport: self.transport.ok_or(BAD)?,
            metrics: wire(self.metrics.ok_or(BAD)?)?,
        })
    }
}

impl Wire<p::SchedulerStatus> for member_status::SchedulerStatus {
    fn wire(self) -> Result<p::SchedulerStatus> {
        Ok(p::SchedulerStatus {
            mode: self.mode,
            policy_generation: Some(self.policy_generation),
            policy_state: Some(self.policy_state),
            blocked_peers: self
                .blocked_peers
                .into_iter()
                .map(|v| -> Result<_> { wire(v) })
                .collect::<Result<Vec<_>>>()?,
            fallback_count: Some(self.fallback_count),
            bind_stale: Some(self.bind_stale),
            aggregate: self.aggregate.map(|v| -> Result<_> { wire(v) }).transpose()?,
            aggregate_queue: self
                .aggregate_queue
                .into_iter()
                .map(|v| -> Result<_> { wire(v) })
                .collect::<Result<Vec<_>>>()?,
            paths_total: Some(u64::try_from(self.paths_total).map_err(|_| BAD)?),
            path_report_limit: Some(u64::try_from(self.path_report_limit).map_err(|_| BAD)?),
            flows_total: Some(u64::try_from(self.flows_total).map_err(|_| BAD)?),
            flow_report_limit: Some(u64::try_from(self.flow_report_limit).map_err(|_| BAD)?),
            paths: self
                .paths
                .into_iter()
                .map(|v| -> Result<_> { wire(v) })
                .collect::<Result<Vec<_>>>()?,
            flows: self
                .flows
                .into_iter()
                .map(|v| -> Result<_> { wire(v) })
                .collect::<Result<Vec<_>>>()?,
        })
    }
}

impl Wire<member_status::SchedulerStatus> for p::SchedulerStatus {
    fn wire(self) -> Result<member_status::SchedulerStatus> {
        Ok(member_status::SchedulerStatus {
            mode: self.mode,
            policy_generation: self.policy_generation.ok_or(BAD)?,
            policy_state: self.policy_state.ok_or(BAD)?,
            blocked_peers: self
                .blocked_peers
                .into_iter()
                .map(|v| -> Result<_> { wire(v) })
                .collect::<Result<Vec<_>>>()?,
            fallback_count: self.fallback_count.ok_or(BAD)?,
            bind_stale: self.bind_stale.ok_or(BAD)?,
            aggregate: self.aggregate.map(|v| -> Result<_> { wire(v) }).transpose()?,
            aggregate_queue: self
                .aggregate_queue
                .into_iter()
                .map(|v| -> Result<_> { wire(v) })
                .collect::<Result<Vec<_>>>()?,
            paths_total: usize::try_from(self.paths_total.ok_or(BAD)?).map_err(|_| BAD)?,
            path_report_limit: usize::try_from(self.path_report_limit.ok_or(BAD)?).map_err(|_| BAD)?,
            flows_total: usize::try_from(self.flows_total.ok_or(BAD)?).map_err(|_| BAD)?,
            flow_report_limit: usize::try_from(self.flow_report_limit.ok_or(BAD)?).map_err(|_| BAD)?,
            paths: self
                .paths
                .into_iter()
                .map(|v| -> Result<_> { wire(v) })
                .collect::<Result<Vec<_>>>()?,
            flows: self
                .flows
                .into_iter()
                .map(|v| -> Result<_> { wire(v) })
                .collect::<Result<Vec<_>>>()?,
        })
    }
}

impl Wire<p::AggregateStatus> for member_status::AggregateStatus {
    fn wire(self) -> Result<p::AggregateStatus> {
        Ok(p::AggregateStatus {
            flow: Some(wire(self.flow)?),
            capacity_bps: self
                .capacity_bps
                .into_iter()
                .map(|v| -> Result<_> { Ok(v) })
                .collect::<Result<Vec<_>>>()?,
            latency_us: self
                .latency_us
                .into_iter()
                .map(|v| -> Result<_> { Ok(v) })
                .collect::<Result<Vec<_>>>()?,
            latency_source: Some(self.latency_source),
        })
    }
}

impl Wire<member_status::AggregateStatus> for p::AggregateStatus {
    fn wire(self) -> Result<member_status::AggregateStatus> {
        Ok(member_status::AggregateStatus {
            flow: wire(self.flow.ok_or(BAD)?)?,
            capacity_bps: self
                .capacity_bps
                .into_iter()
                .map(|v| -> Result<_> { Ok(v) })
                .collect::<Result<Vec<_>>>()?
                .try_into()
                .map_err(|_| BAD)?,
            latency_us: self
                .latency_us
                .into_iter()
                .map(|v| -> Result<_> { Ok(v) })
                .collect::<Result<Vec<_>>>()?
                .try_into()
                .map_err(|_| BAD)?,
            latency_source: self.latency_source.ok_or(BAD)?,
        })
    }
}

impl Wire<p::AggregateFlowStatus> for member_status::AggregateFlowStatus {
    fn wire(self) -> Result<p::AggregateFlowStatus> {
        Ok(p::AggregateFlowStatus {
            source: Some(wire(self.source)?),
            destination: Some(wire(self.destination)?),
            source_port: Some(u32::from(self.source_port)),
            destination_port: Some(u32::from(self.destination_port)),
            protocol: Some(u32::from(self.protocol)),
        })
    }
}

impl Wire<member_status::AggregateFlowStatus> for p::AggregateFlowStatus {
    fn wire(self) -> Result<member_status::AggregateFlowStatus> {
        Ok(member_status::AggregateFlowStatus {
            source: wire(self.source.ok_or(BAD)?)?,
            destination: wire(self.destination.ok_or(BAD)?)?,
            source_port: u16::try_from(self.source_port.ok_or(BAD)?).map_err(|_| BAD)?,
            destination_port: u16::try_from(self.destination_port.ok_or(BAD)?).map_err(|_| BAD)?,
            protocol: u8::try_from(self.protocol.ok_or(BAD)?).map_err(|_| BAD)?,
        })
    }
}

impl Wire<p::AggregateQueueStatus> for member_status::AggregateQueueStatus {
    fn wire(self) -> Result<p::AggregateQueueStatus> {
        Ok(p::AggregateQueueStatus {
            path: Some(wire(self.path)?),
            estimated_wait_us: Some(self.estimated_wait_us),
        })
    }
}

impl Wire<member_status::AggregateQueueStatus> for p::AggregateQueueStatus {
    fn wire(self) -> Result<member_status::AggregateQueueStatus> {
        Ok(member_status::AggregateQueueStatus {
            path: wire(self.path.ok_or(BAD)?)?,
            estimated_wait_us: self.estimated_wait_us.ok_or(BAD)?,
        })
    }
}

impl Wire<p::SchedulerPathStatus> for member_status::SchedulerPathStatus {
    fn wire(self) -> Result<p::SchedulerPathStatus> {
        Ok(p::SchedulerPathStatus {
            path: Some(wire(self.path)?),
            peer: Some(wire(self.peer)?),
            epoch: Some(wire(self.epoch)?),
            next_hop: Some(wire(self.next_hop)?),
            kind: Some(self.kind),
            label: Some(u32::from(self.label)),
            generation: Some(self.generation),
            socket: Some(u64::try_from(self.socket).map_err(|_| BAD)?),
            local: Some(wire(self.local)?),
            remote: Some(wire(self.remote)?),
            expires_at_ms: Some(self.expires_at_ms),
            dev: self.dev,
            rule_origin: self.rule_origin,
            route_constraint: self.route_constraint,
            family_constraint: Some(self.family_constraint),
            outer_family: Some(self.outer_family),
            fallback_reason: self.fallback_reason,
        })
    }
}

impl Wire<member_status::SchedulerPathStatus> for p::SchedulerPathStatus {
    fn wire(self) -> Result<member_status::SchedulerPathStatus> {
        Ok(member_status::SchedulerPathStatus {
            path: wire(self.path.ok_or(BAD)?)?,
            peer: wire(self.peer.ok_or(BAD)?)?,
            epoch: wire(self.epoch.ok_or(BAD)?)?,
            next_hop: wire(self.next_hop.ok_or(BAD)?)?,
            kind: self.kind.ok_or(BAD)?,
            label: u16::try_from(self.label.ok_or(BAD)?).map_err(|_| BAD)?,
            generation: self.generation.ok_or(BAD)?,
            socket: usize::try_from(self.socket.ok_or(BAD)?).map_err(|_| BAD)?,
            local: wire(self.local.ok_or(BAD)?)?,
            remote: wire(self.remote.ok_or(BAD)?)?,
            expires_at_ms: self.expires_at_ms.ok_or(BAD)?,
            dev: self.dev,
            rule_origin: self.rule_origin,
            route_constraint: self.route_constraint,
            family_constraint: self.family_constraint.ok_or(BAD)?,
            outer_family: self.outer_family.ok_or(BAD)?,
            fallback_reason: self.fallback_reason,
        })
    }
}

impl Wire<p::SchedulerFlowStatus> for member_status::SchedulerFlowStatus {
    fn wire(self) -> Result<p::SchedulerFlowStatus> {
        Ok(p::SchedulerFlowStatus {
            source: Some(wire(self.source)?),
            destination: Some(wire(self.destination)?),
            source_port: Some(u32::from(self.source_port)),
            destination_port: Some(u32::from(self.destination_port)),
            protocol: Some(u32::from(self.protocol)),
            path: Some(wire(self.path)?),
        })
    }
}

impl Wire<member_status::SchedulerFlowStatus> for p::SchedulerFlowStatus {
    fn wire(self) -> Result<member_status::SchedulerFlowStatus> {
        Ok(member_status::SchedulerFlowStatus {
            source: wire(self.source.ok_or(BAD)?)?,
            destination: wire(self.destination.ok_or(BAD)?)?,
            source_port: u16::try_from(self.source_port.ok_or(BAD)?).map_err(|_| BAD)?,
            destination_port: u16::try_from(self.destination_port.ok_or(BAD)?).map_err(|_| BAD)?,
            protocol: u8::try_from(self.protocol.ok_or(BAD)?).map_err(|_| BAD)?,
            path: wire(self.path.ok_or(BAD)?)?,
        })
    }
}

impl Wire<p::BridgeStatus> for member_status::BridgeStatus {
    fn wire(self) -> Result<p::BridgeStatus> {
        Ok(p::BridgeStatus {
            reads: Some(self.reads),
            writes: Some(self.writes),
            no_tun: Some(self.no_tun),
            dropped: Some(self.dropped),
            membership_controls: Some(self.membership_controls),
            membership_accepted: Some(self.membership_accepted),
            membership_rejected: Some(self.membership_rejected),
            membership_transitions: Some(self.membership_transitions),
            membership_authorized: Some(self.membership_authorized),
            membership_denied: Some(self.membership_denied),
            membership_last_rejection: self.membership_last_rejection,
            membership_last_denial: self.membership_last_denial,
            sent: Some(self.sent),
            queued: Some(self.queued),
            queued_packets: Some(u64::try_from(self.queued_packets).map_err(|_| BAD)?),
            queued_retained_bytes: Some(u64::try_from(self.queued_retained_bytes).map_err(|_| BAD)?),
            queue_peak_bytes: Some(u64::try_from(self.queue_peak_bytes).map_err(|_| BAD)?),
            paced: Some(self.paced),
            path_wait: Some(wire(self.path_wait)?),
            path_wait_expired: Some(self.path_wait_expired),
            aggregate_queue: Some(wire(self.aggregate_queue)?),
        })
    }
}

impl Wire<member_status::BridgeStatus> for p::BridgeStatus {
    fn wire(self) -> Result<member_status::BridgeStatus> {
        Ok(member_status::BridgeStatus {
            reads: self.reads.ok_or(BAD)?,
            writes: self.writes.ok_or(BAD)?,
            no_tun: self.no_tun.ok_or(BAD)?,
            dropped: self.dropped.ok_or(BAD)?,
            membership_controls: self.membership_controls.ok_or(BAD)?,
            membership_accepted: self.membership_accepted.ok_or(BAD)?,
            membership_rejected: self.membership_rejected.ok_or(BAD)?,
            membership_transitions: self.membership_transitions.ok_or(BAD)?,
            membership_authorized: self.membership_authorized.ok_or(BAD)?,
            membership_denied: self.membership_denied.ok_or(BAD)?,
            membership_last_rejection: self.membership_last_rejection,
            membership_last_denial: self.membership_last_denial,
            sent: self.sent.ok_or(BAD)?,
            queued: self.queued.ok_or(BAD)?,
            queued_packets: usize::try_from(self.queued_packets.ok_or(BAD)?).map_err(|_| BAD)?,
            queued_retained_bytes: usize::try_from(self.queued_retained_bytes.ok_or(BAD)?).map_err(|_| BAD)?,
            queue_peak_bytes: usize::try_from(self.queue_peak_bytes.ok_or(BAD)?).map_err(|_| BAD)?,
            paced: self.paced.ok_or(BAD)?,
            path_wait: wire(self.path_wait.ok_or(BAD)?)?,
            path_wait_expired: self.path_wait_expired.ok_or(BAD)?,
            aggregate_queue: wire(self.aggregate_queue.ok_or(BAD)?)?,
        })
    }
}

impl Wire<p::QueueStatus> for member_status::QueueStatus {
    fn wire(self) -> Result<p::QueueStatus> {
        Ok(p::QueueStatus {
            pending: Some(u64::try_from(self.pending).map_err(|_| BAD)?),
            sent: Some(self.sent),
            total_wait_ms: Some(self.total_wait_ms),
            max_wait_ms: Some(self.max_wait_ms),
            full: Some(self.full),
            invalidated: Some(self.invalidated),
            send_failed: Some(self.send_failed),
        })
    }
}

impl Wire<member_status::QueueStatus> for p::QueueStatus {
    fn wire(self) -> Result<member_status::QueueStatus> {
        Ok(member_status::QueueStatus {
            pending: usize::try_from(self.pending.ok_or(BAD)?).map_err(|_| BAD)?,
            sent: self.sent.ok_or(BAD)?,
            total_wait_ms: self.total_wait_ms.ok_or(BAD)?,
            max_wait_ms: self.max_wait_ms.ok_or(BAD)?,
            full: self.full.ok_or(BAD)?,
            invalidated: self.invalidated.ok_or(BAD)?,
            send_failed: self.send_failed.ok_or(BAD)?,
        })
    }
}

impl Wire<p::EgressStatus> for member_status::EgressStatus {
    fn wire(self) -> Result<p::EgressStatus> {
        Ok(p::EgressStatus {
            enabled: Some(self.enabled),
            configured_limit_bps: Some(self.configured_limit_bps),
            relay_limit_bps: Some(self.relay_limit_bps),
            safe_rate_bps: Some(self.safe_rate_bps),
            available_for_new_plan_bps: Some(self.available_for_new_plan_bps),
            local_rate_bps: Some(self.local_rate_bps),
            relay_rate_bps: Some(self.relay_rate_bps),
            queued_frames: Some(u64::try_from(self.queued_frames).map_err(|_| BAD)?),
            queued_bytes: Some(u64::try_from(self.queued_bytes).map_err(|_| BAD)?),
            queue_peak_bytes: Some(u64::try_from(self.queue_peak_bytes).map_err(|_| BAD)?),
            queue_full: Some(self.queue_full),
            queue_expired: Some(self.queue_expired),
            queue_invalidated: Some(self.queue_invalidated),
            would_block: Some(self.would_block),
            queued: Some(self.queued),
            sent_frames: Some(self.sent_frames),
            sent_bytes: Some(self.sent_bytes),
            sent_control_frames: Some(self.sent_control_frames),
            sent_local_frames: Some(self.sent_local_frames),
            sent_relay_frames: Some(self.sent_relay_frames),
            dropped: Some(self.dropped),
        })
    }
}

impl Wire<member_status::EgressStatus> for p::EgressStatus {
    fn wire(self) -> Result<member_status::EgressStatus> {
        Ok(member_status::EgressStatus {
            enabled: self.enabled.ok_or(BAD)?,
            configured_limit_bps: self.configured_limit_bps.ok_or(BAD)?,
            relay_limit_bps: self.relay_limit_bps.ok_or(BAD)?,
            safe_rate_bps: self.safe_rate_bps.ok_or(BAD)?,
            available_for_new_plan_bps: self.available_for_new_plan_bps.ok_or(BAD)?,
            local_rate_bps: self.local_rate_bps.ok_or(BAD)?,
            relay_rate_bps: self.relay_rate_bps.ok_or(BAD)?,
            queued_frames: usize::try_from(self.queued_frames.ok_or(BAD)?).map_err(|_| BAD)?,
            queued_bytes: usize::try_from(self.queued_bytes.ok_or(BAD)?).map_err(|_| BAD)?,
            queue_peak_bytes: usize::try_from(self.queue_peak_bytes.ok_or(BAD)?).map_err(|_| BAD)?,
            queue_full: self.queue_full.ok_or(BAD)?,
            queue_expired: self.queue_expired.ok_or(BAD)?,
            queue_invalidated: self.queue_invalidated.ok_or(BAD)?,
            would_block: self.would_block.ok_or(BAD)?,
            queued: self.queued.ok_or(BAD)?,
            sent_frames: self.sent_frames.ok_or(BAD)?,
            sent_bytes: self.sent_bytes.ok_or(BAD)?,
            sent_control_frames: self.sent_control_frames.ok_or(BAD)?,
            sent_local_frames: self.sent_local_frames.ok_or(BAD)?,
            sent_relay_frames: self.sent_relay_frames.ok_or(BAD)?,
            dropped: self.dropped.ok_or(BAD)?,
        })
    }
}

impl Wire<p::MulticastStatus> for member_status::MulticastStatus {
    fn wire(self) -> Result<p::MulticastStatus> {
        Ok(p::MulticastStatus {
            enabled: Some(self.enabled),
            peers: self
                .peers
                .into_iter()
                .map(|v| -> Result<_> { wire(v) })
                .collect::<Result<Vec<_>>>()?,
            sources: self
                .sources
                .into_iter()
                .map(|v| -> Result<_> { wire(v) })
                .collect::<Result<Vec<_>>>()?,
            plans: self
                .plans
                .into_iter()
                .map(|v| -> Result<_> { wire(v) })
                .collect::<Result<Vec<_>>>()?,
            reserved_bps: Some(self.reserved_bps),
            reserved_relay_bps: Some(self.reserved_relay_bps),
            published_bytes: Some(self.published_bytes),
            received: Some(self.received),
            forwarded: Some(self.forwarded),
            delivered: Some(self.delivered),
            wire_bytes: Some(self.wire_bytes),
            retired: Some(self.retired),
            oversize: Some(self.oversize),
            denied: Some(self.denied),
            control_failures: Some(self.control_failures),
            sequence_gaps: Some(self.sequence_gaps),
            queue_drops: Some(self.queue_drops),
            rate_drops: Some(self.rate_drops),
            send_failed: Some(self.send_failed),
            last_error: self.last_error,
            egress: Some(wire(self.egress)?),
        })
    }
}

impl Wire<member_status::MulticastStatus> for p::MulticastStatus {
    fn wire(self) -> Result<member_status::MulticastStatus> {
        Ok(member_status::MulticastStatus {
            enabled: self.enabled.ok_or(BAD)?,
            peers: self
                .peers
                .into_iter()
                .map(|v| -> Result<_> { wire(v) })
                .collect::<Result<Vec<_>>>()?,
            sources: self
                .sources
                .into_iter()
                .map(|v| -> Result<_> { wire(v) })
                .collect::<Result<Vec<_>>>()?,
            plans: self
                .plans
                .into_iter()
                .map(|v| -> Result<_> { wire(v) })
                .collect::<Result<Vec<_>>>()?,
            reserved_bps: self.reserved_bps.ok_or(BAD)?,
            reserved_relay_bps: self.reserved_relay_bps.ok_or(BAD)?,
            published_bytes: self.published_bytes.ok_or(BAD)?,
            received: self.received.ok_or(BAD)?,
            forwarded: self.forwarded.ok_or(BAD)?,
            delivered: self.delivered.ok_or(BAD)?,
            wire_bytes: self.wire_bytes.ok_or(BAD)?,
            retired: self.retired.ok_or(BAD)?,
            oversize: self.oversize.ok_or(BAD)?,
            denied: self.denied.ok_or(BAD)?,
            control_failures: self.control_failures.ok_or(BAD)?,
            sequence_gaps: self.sequence_gaps.ok_or(BAD)?,
            queue_drops: self.queue_drops.ok_or(BAD)?,
            rate_drops: self.rate_drops.ok_or(BAD)?,
            send_failed: self.send_failed.ok_or(BAD)?,
            last_error: self.last_error,
            egress: wire(self.egress.ok_or(BAD)?)?,
        })
    }
}

impl Wire<p::MulticastPeerStatus> for member_status::MulticastPeerStatus {
    fn wire(self) -> Result<p::MulticastPeerStatus> {
        Ok(p::MulticastPeerStatus {
            peer: Some(wire(self.peer)?),
            ready: Some(self.ready),
            e2e: Some(self.e2e),
            wire_bytes: Some(self.wire_bytes),
        })
    }
}

impl Wire<member_status::MulticastPeerStatus> for p::MulticastPeerStatus {
    fn wire(self) -> Result<member_status::MulticastPeerStatus> {
        Ok(member_status::MulticastPeerStatus {
            peer: wire(self.peer.ok_or(BAD)?)?,
            ready: self.ready.ok_or(BAD)?,
            e2e: self.e2e.ok_or(BAD)?,
            wire_bytes: self.wire_bytes.ok_or(BAD)?,
        })
    }
}

impl Wire<p::MulticastSourceStatus> for member_status::MulticastSourceStatus {
    fn wire(self) -> Result<p::MulticastSourceStatus> {
        Ok(p::MulticastSourceStatus {
            source: Some(wire(self.source)?),
            group: Some(wire(self.group)?),
            subscriptions: Some(u64::try_from(self.subscriptions).map_err(|_| BAD)?),
            capacity_reports: Some(u64::try_from(self.capacity_reports).map_err(|_| BAD)?),
            mutual_links: Some(u64::try_from(self.mutual_links).map_err(|_| BAD)?),
            relays: Some(u64::try_from(self.relays).map_err(|_| BAD)?),
            active: self.active,
            pending: self.pending,
            receivers: Some(u64::try_from(self.receivers).map_err(|_| BAD)?),
            trees: self
                .trees
                .into_iter()
                .map(|v| -> Result<_> { wire(v) })
                .collect::<Result<Vec<_>>>()?,
        })
    }
}

impl Wire<member_status::MulticastSourceStatus> for p::MulticastSourceStatus {
    fn wire(self) -> Result<member_status::MulticastSourceStatus> {
        Ok(member_status::MulticastSourceStatus {
            source: wire(self.source.ok_or(BAD)?)?,
            group: wire(self.group.ok_or(BAD)?)?,
            subscriptions: usize::try_from(self.subscriptions.ok_or(BAD)?).map_err(|_| BAD)?,
            capacity_reports: usize::try_from(self.capacity_reports.ok_or(BAD)?).map_err(|_| BAD)?,
            mutual_links: usize::try_from(self.mutual_links.ok_or(BAD)?).map_err(|_| BAD)?,
            relays: usize::try_from(self.relays.ok_or(BAD)?).map_err(|_| BAD)?,
            active: self.active,
            pending: self.pending,
            receivers: usize::try_from(self.receivers.ok_or(BAD)?).map_err(|_| BAD)?,
            trees: self
                .trees
                .into_iter()
                .map(|v| -> Result<_> { wire(v) })
                .collect::<Result<Vec<_>>>()?,
        })
    }
}

impl Wire<p::MulticastSourceTreeStatus> for member_status::MulticastSourceTreeStatus {
    fn wire(self) -> Result<p::MulticastSourceTreeStatus> {
        Ok(p::MulticastSourceTreeStatus {
            tree: Some(u64::try_from(self.tree).map_err(|_| BAD)?),
            safe_bps: Some(self.safe_bps),
            children: self
                .children
                .into_iter()
                .map(|v| -> Result<_> { wire(v) })
                .collect::<Result<Vec<_>>>()?,
            budget: Some(u32::from(self.budget)),
        })
    }
}

impl Wire<member_status::MulticastSourceTreeStatus> for p::MulticastSourceTreeStatus {
    fn wire(self) -> Result<member_status::MulticastSourceTreeStatus> {
        Ok(member_status::MulticastSourceTreeStatus {
            tree: usize::try_from(self.tree.ok_or(BAD)?).map_err(|_| BAD)?,
            safe_bps: self.safe_bps.ok_or(BAD)?,
            children: self
                .children
                .into_iter()
                .map(|v| -> Result<_> { wire(v) })
                .collect::<Result<Vec<_>>>()?,
            budget: u16::try_from(self.budget.ok_or(BAD)?).map_err(|_| BAD)?,
        })
    }
}

impl Wire<p::MulticastParticipantStatus> for member_status::MulticastParticipantStatus {
    fn wire(self) -> Result<p::MulticastParticipantStatus> {
        Ok(p::MulticastParticipantStatus {
            publisher: Some(wire(self.publisher)?),
            source: Some(wire(self.source)?),
            group: Some(wire(self.group)?),
            subscribed: Some(self.subscribed),
            active: self.active,
            pending: self.pending,
            lease_ms: self.lease_ms,
            trees: self
                .trees
                .into_iter()
                .map(|v| -> Result<_> { wire(v) })
                .collect::<Result<Vec<_>>>()?,
        })
    }
}

impl Wire<member_status::MulticastParticipantStatus> for p::MulticastParticipantStatus {
    fn wire(self) -> Result<member_status::MulticastParticipantStatus> {
        Ok(member_status::MulticastParticipantStatus {
            publisher: wire(self.publisher.ok_or(BAD)?)?,
            source: wire(self.source.ok_or(BAD)?)?,
            group: wire(self.group.ok_or(BAD)?)?,
            subscribed: self.subscribed.ok_or(BAD)?,
            active: self.active,
            pending: self.pending,
            lease_ms: self.lease_ms,
            trees: self
                .trees
                .into_iter()
                .map(|v| -> Result<_> { wire(v) })
                .collect::<Result<Vec<_>>>()?,
        })
    }
}

impl Wire<p::MulticastParticipantTreeStatus> for member_status::MulticastParticipantTreeStatus {
    fn wire(self) -> Result<p::MulticastParticipantTreeStatus> {
        Ok(p::MulticastParticipantTreeStatus {
            tree: Some(u32::from(self.tree)),
            parent: Some(wire(self.parent)?),
            children: self
                .children
                .into_iter()
                .map(|v| -> Result<_> { wire(v) })
                .collect::<Result<Vec<_>>>()?,
            frame_budget: Some(u32::from(self.frame_budget)),
            local_delivery: Some(self.local_delivery),
        })
    }
}

impl Wire<member_status::MulticastParticipantTreeStatus> for p::MulticastParticipantTreeStatus {
    fn wire(self) -> Result<member_status::MulticastParticipantTreeStatus> {
        Ok(member_status::MulticastParticipantTreeStatus {
            tree: u8::try_from(self.tree.ok_or(BAD)?).map_err(|_| BAD)?,
            parent: wire(self.parent.ok_or(BAD)?)?,
            children: self
                .children
                .into_iter()
                .map(|v| -> Result<_> { wire(v) })
                .collect::<Result<Vec<_>>>()?,
            frame_budget: u16::try_from(self.frame_budget.ok_or(BAD)?).map_err(|_| BAD)?,
            local_delivery: self.local_delivery.ok_or(BAD)?,
        })
    }
}

impl Wire<p::EnabledTopologyStatus> for member_status::EnabledTopologyStatus {
    fn wire(self) -> Result<p::EnabledTopologyStatus> {
        Ok(p::EnabledTopologyStatus {
            autonomy: self.autonomy.map(|v| -> Result<_> { wire(v) }).transpose()?,
            recent_node_gossip: self
                .recent_node_gossip
                .into_iter()
                .map(|v| -> Result<_> { wire(v) })
                .collect::<Result<Vec<_>>>()?,
            local_node_gossip: Some(wire(self.local_node_gossip)?),
            nodes: self
                .nodes
                .into_iter()
                .map(|v| -> Result<_> { wire(v) })
                .collect::<Result<Vec<_>>>()?,
            links: self
                .links
                .into_iter()
                .map(|v| -> Result<_> { wire(v) })
                .collect::<Result<Vec<_>>>()?,
            routes: self
                .routes
                .into_iter()
                .map(|v| -> Result<_> { wire(v) })
                .collect::<Result<Vec<_>>>()?,
            routing: self.routing.map(|v| -> Result<_> { wire(v) }).transpose()?,
        })
    }
}

impl Wire<member_status::EnabledTopologyStatus> for p::EnabledTopologyStatus {
    fn wire(self) -> Result<member_status::EnabledTopologyStatus> {
        Ok(member_status::EnabledTopologyStatus {
            autonomy: self.autonomy.map(|v| -> Result<_> { wire(v) }).transpose()?,
            recent_node_gossip: self
                .recent_node_gossip
                .into_iter()
                .map(|v| -> Result<_> { wire(v) })
                .collect::<Result<Vec<_>>>()?,
            local_node_gossip: wire(self.local_node_gossip.ok_or(BAD)?)?,
            nodes: self
                .nodes
                .into_iter()
                .map(|v| -> Result<_> { wire(v) })
                .collect::<Result<Vec<_>>>()?,
            links: self
                .links
                .into_iter()
                .map(|v| -> Result<_> { wire(v) })
                .collect::<Result<Vec<_>>>()?,
            routes: self
                .routes
                .into_iter()
                .map(|v| -> Result<_> { wire(v) })
                .collect::<Result<Vec<_>>>()?,
            routing: self.routing.map(|v| -> Result<_> { wire(v) }).transpose()?,
        })
    }
}

impl Wire<p::AutonomyResourcesStatus> for member_status::AutonomyResourcesStatus {
    fn wire(self) -> Result<p::AutonomyResourcesStatus> {
        Ok(p::AutonomyResourcesStatus {
            dials: Some(self.dials),
            hints: Some(u64::try_from(self.hints).map_err(|_| BAD)?),
            candidate_peers: Some(u64::try_from(self.candidate_peers).map_err(|_| BAD)?),
            node_slots: Some(u64::try_from(self.node_slots).map_err(|_| BAD)?),
            link_slots: Some(u64::try_from(self.link_slots).map_err(|_| BAD)?),
            bootstrap_seeds: Some(u64::try_from(self.bootstrap_seeds).map_err(|_| BAD)?),
            accepted: Some(self.accepted),
            sent: Some(self.sent),
        })
    }
}

impl Wire<member_status::AutonomyResourcesStatus> for p::AutonomyResourcesStatus {
    fn wire(self) -> Result<member_status::AutonomyResourcesStatus> {
        Ok(member_status::AutonomyResourcesStatus {
            dials: self.dials.ok_or(BAD)?,
            hints: usize::try_from(self.hints.ok_or(BAD)?).map_err(|_| BAD)?,
            candidate_peers: usize::try_from(self.candidate_peers.ok_or(BAD)?).map_err(|_| BAD)?,
            node_slots: usize::try_from(self.node_slots.ok_or(BAD)?).map_err(|_| BAD)?,
            link_slots: usize::try_from(self.link_slots.ok_or(BAD)?).map_err(|_| BAD)?,
            bootstrap_seeds: usize::try_from(self.bootstrap_seeds.ok_or(BAD)?).map_err(|_| BAD)?,
            accepted: self.accepted.ok_or(BAD)?,
            sent: self.sent.ok_or(BAD)?,
        })
    }
}

impl Wire<p::NodeGossipEventStatus> for member_status::NodeGossipEventStatus {
    fn wire(self) -> Result<p::NodeGossipEventStatus> {
        Ok(p::NodeGossipEventStatus {
            message_id: self.message_id.map(|v| -> Result<_> { wire(v) }).transpose()?,
            origin: Some(wire(self.origin)?),
            neighbor: Some(wire(self.neighbor)?),
            sequence: Some(self.sequence),
            at_ms: Some(self.at_ms),
            stage: Some(self.stage),
            error: self.error,
        })
    }
}

impl Wire<member_status::NodeGossipEventStatus> for p::NodeGossipEventStatus {
    fn wire(self) -> Result<member_status::NodeGossipEventStatus> {
        Ok(member_status::NodeGossipEventStatus {
            message_id: self.message_id.map(|v| -> Result<_> { wire(v) }).transpose()?,
            origin: wire(self.origin.ok_or(BAD)?)?,
            neighbor: wire(self.neighbor.ok_or(BAD)?)?,
            sequence: self.sequence.ok_or(BAD)?,
            at_ms: self.at_ms.ok_or(BAD)?,
            stage: self.stage.ok_or(BAD)?,
            error: self.error,
        })
    }
}

impl Wire<p::LocalNodeGossipStatus> for member_status::LocalNodeGossipStatus {
    fn wire(self) -> Result<p::LocalNodeGossipStatus> {
        Ok(p::LocalNodeGossipStatus {
            sequence: self.sequence,
            pending: self
                .pending
                .into_iter()
                .map(|v| -> Result<_> { wire(v) })
                .collect::<Result<Vec<_>>>()?,
            peers: self
                .peers
                .into_iter()
                .map(|v| -> Result<_> { wire(v) })
                .collect::<Result<Vec<_>>>()?,
        })
    }
}

impl Wire<member_status::LocalNodeGossipStatus> for p::LocalNodeGossipStatus {
    fn wire(self) -> Result<member_status::LocalNodeGossipStatus> {
        Ok(member_status::LocalNodeGossipStatus {
            sequence: self.sequence,
            pending: self
                .pending
                .into_iter()
                .map(|v| -> Result<_> { wire(v) })
                .collect::<Result<Vec<_>>>()?,
            peers: self
                .peers
                .into_iter()
                .map(|v| -> Result<_> { wire(v) })
                .collect::<Result<Vec<_>>>()?,
        })
    }
}

impl Wire<p::TopologyNodeStatus> for member_status::TopologyNodeStatus {
    fn wire(self) -> Result<p::TopologyNodeStatus> {
        Ok(p::TopologyNodeStatus {
            node: Some(wire(self.node)?),
            relay: Some(self.relay),
        })
    }
}

impl Wire<member_status::TopologyNodeStatus> for p::TopologyNodeStatus {
    fn wire(self) -> Result<member_status::TopologyNodeStatus> {
        Ok(member_status::TopologyNodeStatus {
            node: wire(self.node.ok_or(BAD)?)?,
            relay: self.relay.ok_or(BAD)?,
        })
    }
}

impl Wire<p::TopologyLinkStatus> for member_status::TopologyLinkStatus {
    fn wire(self) -> Result<p::TopologyLinkStatus> {
        Ok(p::TopologyLinkStatus {
            a: Some(wire(self.a)?),
            b: Some(wire(self.b)?),
            transport: Some(self.transport),
        })
    }
}

impl Wire<member_status::TopologyLinkStatus> for p::TopologyLinkStatus {
    fn wire(self) -> Result<member_status::TopologyLinkStatus> {
        Ok(member_status::TopologyLinkStatus {
            a: wire(self.a.ok_or(BAD)?)?,
            b: wire(self.b.ok_or(BAD)?)?,
            transport: self.transport.ok_or(BAD)?,
        })
    }
}

impl Wire<p::TopologyRouteStatus> for member_status::TopologyRouteStatus {
    fn wire(self) -> Result<p::TopologyRouteStatus> {
        Ok(p::TopologyRouteStatus {
            peer: Some(wire(self.peer)?),
            next: Some(wire(self.next)?),
        })
    }
}

impl Wire<member_status::TopologyRouteStatus> for p::TopologyRouteStatus {
    fn wire(self) -> Result<member_status::TopologyRouteStatus> {
        Ok(member_status::TopologyRouteStatus {
            peer: wire(self.peer.ok_or(BAD)?)?,
            next: wire(self.next.ok_or(BAD)?)?,
        })
    }
}

impl Wire<p::MemberStatistics> for member_status::MemberStatistics {
    fn wire(self) -> Result<p::MemberStatistics> {
        Ok(p::MemberStatistics {
            mode: Some(self.mode),
            snapshot: Some(wire(self.snapshot)?),
            counter_names: self.counter_names,
            gauge_names: self.gauge_names,
            drop_reasons: self.drop_reasons,
            mapping_failure_reasons: self.mapping_failure_reasons,
            lookup_size_buckets: self.lookup_size_buckets,
            claim_states: self.claim_states,
            histogram_names: self.histogram_names,
            histogram_bounds_us: self.histogram_bounds_us,
            transport_order: self.transport_order,
            relay_punch_events: self
                .relay_punch_events
                .into_iter()
                .map(|v| -> Result<_> { wire(v) })
                .collect::<Result<Vec<_>>>()?,
        })
    }
}

impl Wire<member_status::MemberStatistics> for p::MemberStatistics {
    fn wire(self) -> Result<member_status::MemberStatistics> {
        Ok(member_status::MemberStatistics {
            mode: self.mode.ok_or(BAD)?,
            snapshot: wire(self.snapshot.ok_or(BAD)?)?,
            counter_names: self.counter_names,
            gauge_names: self.gauge_names,
            drop_reasons: self.drop_reasons,
            mapping_failure_reasons: self.mapping_failure_reasons,
            lookup_size_buckets: self.lookup_size_buckets,
            claim_states: self.claim_states,
            histogram_names: self.histogram_names,
            histogram_bounds_us: self.histogram_bounds_us,
            transport_order: self.transport_order,
            relay_punch_events: self
                .relay_punch_events
                .into_iter()
                .map(|v| -> Result<_> { wire(v) })
                .collect::<Result<Vec<_>>>()?,
        })
    }
}

impl Wire<p::RelayPunchEventStatus> for member_status::RelayPunchEventStatus {
    fn wire(self) -> Result<p::RelayPunchEventStatus> {
        Ok(p::RelayPunchEventStatus {
            message_id: Some(wire(self.message_id)?),
            at_ms: Some(self.at_ms),
            outcome: Some(self.outcome),
        })
    }
}

impl Wire<member_status::RelayPunchEventStatus> for p::RelayPunchEventStatus {
    fn wire(self) -> Result<member_status::RelayPunchEventStatus> {
        Ok(member_status::RelayPunchEventStatus {
            message_id: wire(self.message_id.ok_or(BAD)?)?,
            at_ms: self.at_ms.ok_or(BAD)?,
            outcome: self.outcome.ok_or(BAD)?,
        })
    }
}

impl Wire<p::ObservabilityStatistics> for management_rpc::ObservabilityStatistics {
    fn wire(self) -> Result<p::ObservabilityStatistics> {
        Ok(p::ObservabilityStatistics {
            mode: Some(wire(self.mode)?),
            snapshot: Some(wire(self.snapshot)?),
            counter_names: self.counter_names,
            gauge_names: self.gauge_names,
            histogram_bounds_us: self.histogram_bounds_us,
            transport_order: self
                .transport_order
                .into_iter()
                .map(|v| -> Result<_> { wire(v) })
                .collect::<Result<Vec<_>>>()?,
        })
    }
}

impl Wire<management_rpc::ObservabilityStatistics> for p::ObservabilityStatistics {
    fn wire(self) -> Result<management_rpc::ObservabilityStatistics> {
        Ok(management_rpc::ObservabilityStatistics {
            mode: wire(self.mode.ok_or(BAD)?)?,
            snapshot: wire(self.snapshot.ok_or(BAD)?)?,
            counter_names: self.counter_names,
            gauge_names: self.gauge_names,
            histogram_bounds_us: self.histogram_bounds_us,
            transport_order: self
                .transport_order
                .into_iter()
                .map(|v| -> Result<_> { wire(v) })
                .collect::<Result<Vec<_>>>()?,
        })
    }
}

impl Wire<p::ObservabilityNodeRecord> for management_rpc::ObservabilityNodeRecord {
    fn wire(self) -> Result<p::ObservabilityNodeRecord> {
        Ok(p::ObservabilityNodeRecord {
            node_id: Some(wire(self.node_id)?),
            network: Some(wire(self.network)?),
            epoch: self.epoch,
            head_seq: self.head_seq,
            head_id: self.head_id.map(|v| -> Result<_> { wire(v) }).transpose()?,
            digest: self.digest.map(|v| -> Result<_> { wire(v) }).transpose()?,
            ready: self.ready,
            address_forwarding_ready: self.address_forwarding_ready,
            kernel_route_version: self.kernel_route_version,
            business_materialized: self.business_materialized,
            source: Some(wire(self.source)?),
            member: self.member.map(|v| -> Result<_> { wire(v) }).transpose()?,
        })
    }
}

impl Wire<management_rpc::ObservabilityNodeRecord> for p::ObservabilityNodeRecord {
    fn wire(self) -> Result<management_rpc::ObservabilityNodeRecord> {
        Ok(management_rpc::ObservabilityNodeRecord {
            node_id: wire(self.node_id.ok_or(BAD)?)?,
            network: wire(self.network.ok_or(BAD)?)?,
            epoch: self.epoch,
            head_seq: self.head_seq,
            head_id: self.head_id.map(|v| -> Result<_> { wire(v) }).transpose()?,
            digest: self.digest.map(|v| -> Result<_> { wire(v) }).transpose()?,
            ready: self.ready,
            address_forwarding_ready: self.address_forwarding_ready,
            kernel_route_version: self.kernel_route_version,
            business_materialized: self.business_materialized,
            source: wire(self.source.ok_or(BAD)?)?,
            member: self.member.map(|v| -> Result<_> { wire(v) }).transpose()?,
        })
    }
}

impl Wire<p::ObservabilityPathRecord> for management_rpc::ObservabilityPathRecord {
    fn wire(self) -> Result<p::ObservabilityPathRecord> {
        Ok(p::ObservabilityPathRecord {
            path: Some(wire(self.path)?),
            peer: Some(wire(self.peer)?),
            next_hop: Some(wire(self.next_hop)?),
            kind: Some(wire(self.kind)?),
            transport: Some(wire(self.transport)?),
            scheduler_mode: self.scheduler_mode,
            local: Some(wire(self.local)?),
            remote: Some(wire(self.remote)?),
            rule_origin: self.rule_origin.map(|v| -> Result<_> { wire(v) }).transpose()?,
            route_constraint: self.route_constraint.map(|v| -> Result<_> { wire(v) }).transpose()?,
            family_constraint: Some(wire(self.family_constraint)?),
            outer_family: Some(wire(self.outer_family)?),
            fallback_reason: self.fallback_reason,
            generation: Some(self.generation),
            expires_at_ms: Some(self.expires_at_ms),
            rtt_us: self.rtt_us,
        })
    }
}

impl Wire<management_rpc::ObservabilityPathRecord> for p::ObservabilityPathRecord {
    fn wire(self) -> Result<management_rpc::ObservabilityPathRecord> {
        Ok(management_rpc::ObservabilityPathRecord {
            path: wire(self.path.ok_or(BAD)?)?,
            peer: wire(self.peer.ok_or(BAD)?)?,
            next_hop: wire(self.next_hop.ok_or(BAD)?)?,
            kind: wire(self.kind.ok_or(BAD)?)?,
            transport: wire(self.transport.ok_or(BAD)?)?,
            scheduler_mode: self.scheduler_mode,
            local: wire(self.local.ok_or(BAD)?)?,
            remote: wire(self.remote.ok_or(BAD)?)?,
            rule_origin: self.rule_origin.map(|v| -> Result<_> { wire(v) }).transpose()?,
            route_constraint: self.route_constraint.map(|v| -> Result<_> { wire(v) }).transpose()?,
            family_constraint: wire(self.family_constraint.ok_or(BAD)?)?,
            outer_family: wire(self.outer_family.ok_or(BAD)?)?,
            fallback_reason: self.fallback_reason,
            generation: self.generation.ok_or(BAD)?,
            expires_at_ms: self.expires_at_ms.ok_or(BAD)?,
            rtt_us: self.rtt_us,
        })
    }
}

impl Wire<p::ObservabilityNeighborRecord> for management_rpc::ObservabilityNeighborRecord {
    fn wire(self) -> Result<p::ObservabilityNeighborRecord> {
        Ok(p::ObservabilityNeighborRecord {
            node: Some(wire(self.node)?),
            alias: self.alias,
            node_ipv4: self.node_ipv4.map(|v| -> Result<_> { Ok(v.to_string()) }).transpose()?,
            node_ipv6: self.node_ipv6.map(|v| -> Result<_> { Ok(v.to_string()) }).transpose()?,
            endpoints: self
                .endpoints
                .into_iter()
                .map(|v| -> Result<_> { wire(v) })
                .collect::<Result<Vec<_>>>()?,
            neighbor: Some(self.neighbor),
            active_paths: self
                .active_paths
                .into_iter()
                .map(|v| -> Result<_> { wire(v) })
                .collect::<Result<Vec<_>>>()?,
        })
    }
}

impl Wire<management_rpc::ObservabilityNeighborRecord> for p::ObservabilityNeighborRecord {
    fn wire(self) -> Result<management_rpc::ObservabilityNeighborRecord> {
        Ok(management_rpc::ObservabilityNeighborRecord {
            node: wire(self.node.ok_or(BAD)?)?,
            alias: self.alias,
            node_ipv4: self
                .node_ipv4
                .map(|v| -> Result<_> { v.parse().map_err(|_| BAD) })
                .transpose()?,
            node_ipv6: self
                .node_ipv6
                .map(|v| -> Result<_> { v.parse().map_err(|_| BAD) })
                .transpose()?,
            endpoints: self
                .endpoints
                .into_iter()
                .map(|v| -> Result<_> { wire(v) })
                .collect::<Result<Vec<_>>>()?,
            neighbor: self.neighbor.ok_or(BAD)?,
            active_paths: self
                .active_paths
                .into_iter()
                .map(|v| -> Result<_> { wire(v) })
                .collect::<Result<Vec<_>>>()?,
        })
    }
}

impl Wire<p::RoutingAdvertisementRecord> for management_rpc::RoutingAdvertisementRecord {
    fn wire(self) -> Result<p::RoutingAdvertisementRecord> {
        Ok(p::RoutingAdvertisementRecord {
            prefix: Some(self.prefix),
            group: Some(self.group),
            advertiser: Some(wire(self.advertiser)?),
            mode: Some(wire(self.mode)?),
            metric: Some(u32::from(self.metric)),
            masquerade: Some(self.masquerade),
            sequence: Some(self.sequence),
        })
    }
}

impl Wire<management_rpc::RoutingAdvertisementRecord> for p::RoutingAdvertisementRecord {
    fn wire(self) -> Result<management_rpc::RoutingAdvertisementRecord> {
        Ok(management_rpc::RoutingAdvertisementRecord {
            prefix: self.prefix.ok_or(BAD)?,
            group: self.group.ok_or(BAD)?,
            advertiser: wire(self.advertiser.ok_or(BAD)?)?,
            mode: wire(self.mode.ok_or(BAD)?)?,
            metric: u16::try_from(self.metric.ok_or(BAD)?).map_err(|_| BAD)?,
            masquerade: self.masquerade.ok_or(BAD)?,
            sequence: self.sequence.ok_or(BAD)?,
        })
    }
}

impl Wire<p::RoutingConflictRecord> for management_rpc::RoutingConflictRecord {
    fn wire(self) -> Result<p::RoutingConflictRecord> {
        Ok(p::RoutingConflictRecord {
            prefix: Some(self.prefix),
            groups: self.groups,
        })
    }
}

impl Wire<management_rpc::RoutingConflictRecord> for p::RoutingConflictRecord {
    fn wire(self) -> Result<management_rpc::RoutingConflictRecord> {
        Ok(management_rpc::RoutingConflictRecord {
            prefix: self.prefix.ok_or(BAD)?,
            groups: self.groups,
        })
    }
}

impl Wire<p::RoutingExpiryRecord> for management_rpc::RoutingExpiryRecord {
    fn wire(self) -> Result<p::RoutingExpiryRecord> {
        Ok(p::RoutingExpiryRecord {
            prefix: Some(self.prefix),
            group: Some(self.group),
            advertiser: Some(wire(self.advertiser)?),
            expires: Some(self.expires),
        })
    }
}

impl Wire<management_rpc::RoutingExpiryRecord> for p::RoutingExpiryRecord {
    fn wire(self) -> Result<management_rpc::RoutingExpiryRecord> {
        Ok(management_rpc::RoutingExpiryRecord {
            prefix: self.prefix.ok_or(BAD)?,
            group: self.group.ok_or(BAD)?,
            advertiser: wire(self.advertiser.ok_or(BAD)?)?,
            expires: self.expires.ok_or(BAD)?,
        })
    }
}

impl Wire<p::RoutingRefused> for management_rpc::RoutingRefused {
    fn wire(self) -> Result<p::RoutingRefused> {
        Ok(p::RoutingRefused {
            signature: Some(self.signature),
            unauthorized: Some(self.unauthorized),
            stale: Some(self.stale),
            versioned: Some(self.versioned),
            expired: Some(self.expired),
            capacity: Some(self.capacity),
        })
    }
}

impl Wire<management_rpc::RoutingRefused> for p::RoutingRefused {
    fn wire(self) -> Result<management_rpc::RoutingRefused> {
        Ok(management_rpc::RoutingRefused {
            signature: self.signature.ok_or(BAD)?,
            unauthorized: self.unauthorized.ok_or(BAD)?,
            stale: self.stale.ok_or(BAD)?,
            versioned: self.versioned.ok_or(BAD)?,
            expired: self.expired.ok_or(BAD)?,
            capacity: self.capacity.ok_or(BAD)?,
        })
    }
}

impl Wire<p::RoutingObservation> for management_rpc::RoutingObservation {
    fn wire(self) -> Result<p::RoutingObservation> {
        Ok(p::RoutingObservation {
            version: Some(self.version),
            materialized: Some(self.materialized),
            now_ms: Some(self.now_ms),
            exit_node: self.exit_node.map(|v| -> Result<_> { wire(v) }).transpose()?,
            exit_allow_lan: Some(self.exit_allow_lan),
            blocked_prefixes: self.blocked_prefixes,
            candidates: self
                .candidates
                .into_iter()
                .map(|v| -> Result<_> { wire(v) })
                .collect::<Result<Vec<_>>>()?,
            routes: self
                .routes
                .into_iter()
                .map(|v| -> Result<_> { wire(v) })
                .collect::<Result<Vec<_>>>()?,
            conflicts: self
                .conflicts
                .into_iter()
                .map(|v| -> Result<_> { wire(v) })
                .collect::<Result<Vec<_>>>()?,
            expiries: self
                .expiries
                .into_iter()
                .map(|v| -> Result<_> { wire(v) })
                .collect::<Result<Vec<_>>>()?,
            withdrawn: Some(u64::try_from(self.withdrawn).map_err(|_| BAD)?),
            refused: Some(wire(self.refused)?),
        })
    }
}

impl Wire<management_rpc::RoutingObservation> for p::RoutingObservation {
    fn wire(self) -> Result<management_rpc::RoutingObservation> {
        Ok(management_rpc::RoutingObservation {
            version: self.version.ok_or(BAD)?,
            materialized: self.materialized.ok_or(BAD)?,
            now_ms: self.now_ms.ok_or(BAD)?,
            exit_node: self.exit_node.map(|v| -> Result<_> { wire(v) }).transpose()?,
            exit_allow_lan: self.exit_allow_lan.ok_or(BAD)?,
            blocked_prefixes: self.blocked_prefixes,
            candidates: self
                .candidates
                .into_iter()
                .map(|v| -> Result<_> { wire(v) })
                .collect::<Result<Vec<_>>>()?,
            routes: self
                .routes
                .into_iter()
                .map(|v| -> Result<_> { wire(v) })
                .collect::<Result<Vec<_>>>()?,
            conflicts: self
                .conflicts
                .into_iter()
                .map(|v| -> Result<_> { wire(v) })
                .collect::<Result<Vec<_>>>()?,
            expiries: self
                .expiries
                .into_iter()
                .map(|v| -> Result<_> { wire(v) })
                .collect::<Result<Vec<_>>>()?,
            withdrawn: usize::try_from(self.withdrawn.ok_or(BAD)?).map_err(|_| BAD)?,
            refused: wire(self.refused.ok_or(BAD)?)?,
        })
    }
}

impl Wire<p::ObservabilityRoutingRecord> for management_rpc::ObservabilityRoutingRecord {
    fn wire(self) -> Result<p::ObservabilityRoutingRecord> {
        Ok(p::ObservabilityRoutingRecord {
            routing: self.routing.map(|v| -> Result<_> { wire(v) }).transpose()?,
        })
    }
}

impl Wire<management_rpc::ObservabilityRoutingRecord> for p::ObservabilityRoutingRecord {
    fn wire(self) -> Result<management_rpc::ObservabilityRoutingRecord> {
        Ok(management_rpc::ObservabilityRoutingRecord {
            routing: self.routing.map(|v| -> Result<_> { wire(v) }).transpose()?,
        })
    }
}

impl Wire<p::HistogramSnapshot> for telemetry::HistogramSnapshot {
    fn wire(self) -> Result<p::HistogramSnapshot> {
        Ok(p::HistogramSnapshot {
            buckets: self
                .buckets
                .into_iter()
                .map(|v| -> Result<_> { Ok(v) })
                .collect::<Result<Vec<_>>>()?,
            count: Some(self.count),
            sum_us: Some(self.sum_us),
        })
    }
}

impl Wire<telemetry::HistogramSnapshot> for p::HistogramSnapshot {
    fn wire(self) -> Result<telemetry::HistogramSnapshot> {
        Ok(telemetry::HistogramSnapshot {
            buckets: self
                .buckets
                .into_iter()
                .map(|v| -> Result<_> { Ok(v) })
                .collect::<Result<Vec<_>>>()?
                .try_into()
                .map_err(|_| BAD)?,
            count: self.count.ok_or(BAD)?,
            sum_us: self.sum_us.ok_or(BAD)?,
        })
    }
}

impl Wire<p::TransportSnapshot> for telemetry::TransportSnapshot {
    fn wire(self) -> Result<p::TransportSnapshot> {
        Ok(p::TransportSnapshot {
            tx_packets: Some(self.tx_packets),
            tx_bytes: Some(self.tx_bytes),
            rx_packets: Some(self.rx_packets),
            rx_bytes: Some(self.rx_bytes),
        })
    }
}

impl Wire<telemetry::TransportSnapshot> for p::TransportSnapshot {
    fn wire(self) -> Result<telemetry::TransportSnapshot> {
        Ok(telemetry::TransportSnapshot {
            tx_packets: self.tx_packets.ok_or(BAD)?,
            tx_bytes: self.tx_bytes.ok_or(BAD)?,
            rx_packets: self.rx_packets.ok_or(BAD)?,
            rx_bytes: self.rx_bytes.ok_or(BAD)?,
        })
    }
}

impl Wire<p::Snapshot> for telemetry::Snapshot {
    fn wire(self) -> Result<p::Snapshot> {
        Ok(p::Snapshot {
            enabled: Some(self.enabled),
            event_time: Some(self.event_time),
            monotonic_ms: Some(self.monotonic_ms),
            counters: self
                .counters
                .into_iter()
                .map(|v| -> Result<_> { Ok(v) })
                .collect::<Result<Vec<_>>>()?,
            gauges: self
                .gauges
                .into_iter()
                .map(|v| -> Result<_> { Ok(v) })
                .collect::<Result<Vec<_>>>()?,
            drops: self
                .drops
                .into_iter()
                .map(|v| -> Result<_> { Ok(v) })
                .collect::<Result<Vec<_>>>()?,
            mapping_failures: self
                .mapping_failures
                .into_iter()
                .map(|v| -> Result<_> { Ok(v) })
                .collect::<Result<Vec<_>>>()?,
            lookup_results: self
                .lookup_results
                .into_iter()
                .map(|v| -> Result<_> { Ok(v) })
                .collect::<Result<Vec<_>>>()?,
            claims: self
                .claims
                .into_iter()
                .map(|v| -> Result<_> { Ok(v) })
                .collect::<Result<Vec<_>>>()?,
            histograms: self
                .histograms
                .into_iter()
                .map(|v| -> Result<_> { wire(v) })
                .collect::<Result<Vec<_>>>()?,
            transports: self
                .transports
                .into_iter()
                .map(|v| -> Result<_> { wire(v) })
                .collect::<Result<Vec<_>>>()?,
        })
    }
}

impl Wire<telemetry::Snapshot> for p::Snapshot {
    fn wire(self) -> Result<telemetry::Snapshot> {
        Ok(telemetry::Snapshot {
            enabled: self.enabled.ok_or(BAD)?,
            event_time: self.event_time.ok_or(BAD)?,
            monotonic_ms: self.monotonic_ms.ok_or(BAD)?,
            counters: self
                .counters
                .into_iter()
                .map(|v| -> Result<_> { Ok(v) })
                .collect::<Result<Vec<_>>>()?
                .try_into()
                .map_err(|_| BAD)?,
            gauges: self
                .gauges
                .into_iter()
                .map(|v| -> Result<_> { Ok(v) })
                .collect::<Result<Vec<_>>>()?
                .try_into()
                .map_err(|_| BAD)?,
            drops: self
                .drops
                .into_iter()
                .map(|v| -> Result<_> { Ok(v) })
                .collect::<Result<Vec<_>>>()?
                .try_into()
                .map_err(|_| BAD)?,
            mapping_failures: self
                .mapping_failures
                .into_iter()
                .map(|v| -> Result<_> { Ok(v) })
                .collect::<Result<Vec<_>>>()?
                .try_into()
                .map_err(|_| BAD)?,
            lookup_results: self
                .lookup_results
                .into_iter()
                .map(|v| -> Result<_> { Ok(v) })
                .collect::<Result<Vec<_>>>()?
                .try_into()
                .map_err(|_| BAD)?,
            claims: self
                .claims
                .into_iter()
                .map(|v| -> Result<_> { Ok(v) })
                .collect::<Result<Vec<_>>>()?
                .try_into()
                .map_err(|_| BAD)?,
            histograms: self
                .histograms
                .into_iter()
                .map(|v| -> Result<_> { wire(v) })
                .collect::<Result<Vec<_>>>()?
                .try_into()
                .map_err(|_| BAD)?,
            transports: self
                .transports
                .into_iter()
                .map(|v| -> Result<_> { wire(v) })
                .collect::<Result<Vec<_>>>()?
                .try_into()
                .map_err(|_| BAD)?,
        })
    }
}

impl Wire<p::TransportMetrics> for metrics::TransportMetrics {
    fn wire(self) -> Result<p::TransportMetrics> {
        Ok(p::TransportMetrics {
            tx_frames: Some(self.tx_frames),
            tx_bytes: Some(self.tx_bytes),
            rx_frames: Some(self.rx_frames),
            rx_bytes: Some(self.rx_bytes),
        })
    }
}

impl Wire<metrics::TransportMetrics> for p::TransportMetrics {
    fn wire(self) -> Result<metrics::TransportMetrics> {
        Ok(metrics::TransportMetrics {
            tx_frames: self.tx_frames.ok_or(BAD)?,
            tx_bytes: self.tx_bytes.ok_or(BAD)?,
            rx_frames: self.rx_frames.ok_or(BAD)?,
            rx_bytes: self.rx_bytes.ok_or(BAD)?,
        })
    }
}

impl Wire<p::ProbeMetrics> for metrics::ProbeMetrics {
    fn wire(self) -> Result<p::ProbeMetrics> {
        Ok(p::ProbeMetrics {
            probe_sent: Some(self.probe_sent),
            probe_received: Some(self.probe_received),
            rtt_us: self.rtt_us,
            loss_ppm: self.loss_ppm,
        })
    }
}

impl Wire<metrics::ProbeMetrics> for p::ProbeMetrics {
    fn wire(self) -> Result<metrics::ProbeMetrics> {
        Ok(metrics::ProbeMetrics {
            probe_sent: self.probe_sent.ok_or(BAD)?,
            probe_received: self.probe_received.ok_or(BAD)?,
            rtt_us: self.rtt_us,
            loss_ppm: self.loss_ppm,
        })
    }
}

impl Wire<p::PathMetrics> for metrics::PathMetrics {
    fn wire(self) -> Result<p::PathMetrics> {
        Ok(p::PathMetrics {
            generation: Some(self.generation),
            udp_sent_frames: Some(self.udp_sent_frames),
            udp_sent_bytes: Some(self.udp_sent_bytes),
            tcp_enqueued_frames: Some(self.tcp_enqueued_frames),
            tcp_enqueued_bytes: Some(self.tcp_enqueued_bytes),
            tcp_written_bytes: Some(self.tcp_written_bytes),
            tcp_sent_frames: Some(self.tcp_sent_frames),
            rx_verified_frames: Some(self.rx_verified_frames),
            rx_verified_bytes: Some(self.rx_verified_bytes),
            probe_sent: Some(self.probe_sent),
            probe_received: Some(self.probe_received),
            queued_frames: Some(u64::try_from(self.queued_frames).map_err(|_| BAD)?),
            queued_bytes: Some(u64::try_from(self.queued_bytes).map_err(|_| BAD)?),
            transports: self
                .transports
                .into_iter()
                .map(|v| -> Result<_> { wire(v) })
                .collect::<Result<Vec<_>>>()?,
            rtt_us: self.rtt_us,
            loss_ppm: self.loss_ppm,
            via_relay: Some(self.via_relay),
            first_tx_ms: self.first_tx_ms,
            last_tx_ms: self.last_tx_ms,
            last_rx_ms: self.last_rx_ms,
        })
    }
}

impl Wire<metrics::PathMetrics> for p::PathMetrics {
    fn wire(self) -> Result<metrics::PathMetrics> {
        Ok(metrics::PathMetrics {
            generation: self.generation.ok_or(BAD)?,
            udp_sent_frames: self.udp_sent_frames.ok_or(BAD)?,
            udp_sent_bytes: self.udp_sent_bytes.ok_or(BAD)?,
            tcp_enqueued_frames: self.tcp_enqueued_frames.ok_or(BAD)?,
            tcp_enqueued_bytes: self.tcp_enqueued_bytes.ok_or(BAD)?,
            tcp_written_bytes: self.tcp_written_bytes.ok_or(BAD)?,
            tcp_sent_frames: self.tcp_sent_frames.ok_or(BAD)?,
            rx_verified_frames: self.rx_verified_frames.ok_or(BAD)?,
            rx_verified_bytes: self.rx_verified_bytes.ok_or(BAD)?,
            probe_sent: self.probe_sent.ok_or(BAD)?,
            probe_received: self.probe_received.ok_or(BAD)?,
            queued_frames: usize::try_from(self.queued_frames.ok_or(BAD)?).map_err(|_| BAD)?,
            queued_bytes: usize::try_from(self.queued_bytes.ok_or(BAD)?).map_err(|_| BAD)?,
            transports: self
                .transports
                .into_iter()
                .map(|v| -> Result<_> { wire(v) })
                .collect::<Result<Vec<_>>>()?
                .try_into()
                .map_err(|_| BAD)?,
            rtt_us: self.rtt_us,
            loss_ppm: self.loss_ppm,
            via_relay: self.via_relay.ok_or(BAD)?,
            first_tx_ms: self.first_tx_ms,
            last_tx_ms: self.last_tx_ms,
            last_rx_ms: self.last_rx_ms,
        })
    }
}

impl Wire<p::PunchStatus> for autonomy::PunchStatus {
    fn wire(self) -> Result<p::PunchStatus> {
        Ok(p::PunchStatus {
            peer: Some(wire(self.peer)?),
            generation: Some(self.generation),
            transaction: Some(wire(self.transaction)?),
            announcement: self.announcement,
            candidates: self
                .candidates
                .into_iter()
                .map(|v| -> Result<_> { wire(v) })
                .collect::<Result<Vec<_>>>()?,
            state: Some(self.state),
            reason: Some(self.reason),
            sent: Some(self.sent),
            received: Some(self.received),
            deadline_ms: Some(self.deadline_ms),
        })
    }
}

impl Wire<autonomy::PunchStatus> for p::PunchStatus {
    fn wire(self) -> Result<autonomy::PunchStatus> {
        Ok(autonomy::PunchStatus {
            peer: wire(self.peer.ok_or(BAD)?)?,
            generation: self.generation.ok_or(BAD)?,
            transaction: wire(self.transaction.ok_or(BAD)?)?,
            announcement: self.announcement,
            candidates: self
                .candidates
                .into_iter()
                .map(|v| -> Result<_> { wire(v) })
                .collect::<Result<Vec<_>>>()?,
            state: self.state.ok_or(BAD)?,
            reason: self.reason.ok_or(BAD)?,
            sent: self.sent.ok_or(BAD)?,
            received: self.received.ok_or(BAD)?,
            deadline_ms: self.deadline_ms.ok_or(BAD)?,
        })
    }
}

impl Wire<p::PunchCandidateStatus> for autonomy::PunchCandidateStatus {
    fn wire(self) -> Result<p::PunchCandidateStatus> {
        Ok(p::PunchCandidateStatus {
            address: Some(wire(self.address)?),
            socket: Some(u64::try_from(self.socket).map_err(|_| BAD)?),
            generation: Some(self.generation),
            proved: Some(self.proved),
        })
    }
}

impl Wire<autonomy::PunchCandidateStatus> for p::PunchCandidateStatus {
    fn wire(self) -> Result<autonomy::PunchCandidateStatus> {
        Ok(autonomy::PunchCandidateStatus {
            address: wire(self.address.ok_or(BAD)?)?,
            socket: usize::try_from(self.socket.ok_or(BAD)?).map_err(|_| BAD)?,
            generation: self.generation.ok_or(BAD)?,
            proved: self.proved.ok_or(BAD)?,
        })
    }
}
impl Wire<p::PeeringPmtuStatus> for status::PeeringPmtuStatus {
    fn wire(self) -> Result<p::PeeringPmtuStatus> {
        Ok(p::PeeringPmtuStatus {
            direction: Some(self.base.direction),
            family: Some(self.base.family),
            socket: Some(u64::try_from(self.base.socket).map_err(|_| BAD)?),
            state: Some(self.base.state),
            confirmed_frame_bytes: self
                .base
                .confirmed_frame_bytes
                .map(|v| -> Result<_> { Ok(u32::from(v)) })
                .transpose()?,
            observed_cap_bytes: self
                .base
                .observed_cap_bytes
                .map(|v| -> Result<_> { u64::try_from(v).map_err(|_| BAD) })
                .transpose()?,
            probe_size_bytes: self
                .base
                .probe_size_bytes
                .map(|v| -> Result<_> { Ok(u32::from(v)) })
                .transpose()?,
            probe_count: Some(u32::from(self.base.probe_count)),
            last_event: Some(self.base.last_event),
            valid_for_ms: self.base.valid_for_ms,
            peer_max_bytes: Some(u32::from(self.peer_max_bytes)),
            local_max_bytes: Some(u64::try_from(self.local_max_bytes).map_err(|_| BAD)?),
            frame_budget: self
                .frame_budget
                .map(|v| -> Result<_> { u64::try_from(v).map_err(|_| BAD) })
                .transpose()?,
        })
    }
}

impl Wire<status::PeeringPmtuStatus> for p::PeeringPmtuStatus {
    fn wire(self) -> Result<status::PeeringPmtuStatus> {
        Ok(status::PeeringPmtuStatus {
            base: status::MtuStatus {
                direction: self.direction.ok_or(BAD)?,
                family: self.family.ok_or(BAD)?,
                socket: usize::try_from(self.socket.ok_or(BAD)?).map_err(|_| BAD)?,
                state: self.state.ok_or(BAD)?,
                confirmed_frame_bytes: self
                    .confirmed_frame_bytes
                    .map(|v| -> Result<_> { u16::try_from(v).map_err(|_| BAD) })
                    .transpose()?,
                observed_cap_bytes: self
                    .observed_cap_bytes
                    .map(|v| -> Result<_> { usize::try_from(v).map_err(|_| BAD) })
                    .transpose()?,
                probe_size_bytes: self
                    .probe_size_bytes
                    .map(|v| -> Result<_> { u16::try_from(v).map_err(|_| BAD) })
                    .transpose()?,
                probe_count: u8::try_from(self.probe_count.ok_or(BAD)?).map_err(|_| BAD)?,
                last_event: self.last_event.ok_or(BAD)?,
                valid_for_ms: self.valid_for_ms,
            },
            peer_max_bytes: u16::try_from(self.peer_max_bytes.ok_or(BAD)?).map_err(|_| BAD)?,
            local_max_bytes: usize::try_from(self.local_max_bytes.ok_or(BAD)?).map_err(|_| BAD)?,
            frame_budget: self
                .frame_budget
                .map(|v| -> Result<_> { usize::try_from(v).map_err(|_| BAD) })
                .transpose()?,
        })
    }
}

impl Wire<p::NeighborPmtuStatus> for member_status::NeighborPmtuStatus {
    fn wire(self) -> Result<p::NeighborPmtuStatus> {
        Ok(p::NeighborPmtuStatus {
            direction: Some(self.base.direction),
            family: Some(self.base.family),
            socket: Some(u64::try_from(self.base.socket).map_err(|_| BAD)?),
            state: Some(self.base.state),
            confirmed_frame_bytes: self
                .base
                .confirmed_frame_bytes
                .map(|v| -> Result<_> { Ok(u32::from(v)) })
                .transpose()?,
            observed_cap_bytes: self
                .base
                .observed_cap_bytes
                .map(|v| -> Result<_> { u64::try_from(v).map_err(|_| BAD) })
                .transpose()?,
            probe_size_bytes: self
                .base
                .probe_size_bytes
                .map(|v| -> Result<_> { Ok(u32::from(v)) })
                .transpose()?,
            probe_count: Some(u32::from(self.base.probe_count)),
            last_event: Some(self.base.last_event),
            valid_for_ms: self.base.valid_for_ms,
            address: Some(wire(self.address)?),
        })
    }
}

impl Wire<member_status::NeighborPmtuStatus> for p::NeighborPmtuStatus {
    fn wire(self) -> Result<member_status::NeighborPmtuStatus> {
        Ok(member_status::NeighborPmtuStatus {
            base: status::MtuStatus {
                direction: self.direction.ok_or(BAD)?,
                family: self.family.ok_or(BAD)?,
                socket: usize::try_from(self.socket.ok_or(BAD)?).map_err(|_| BAD)?,
                state: self.state.ok_or(BAD)?,
                confirmed_frame_bytes: self
                    .confirmed_frame_bytes
                    .map(|v| -> Result<_> { u16::try_from(v).map_err(|_| BAD) })
                    .transpose()?,
                observed_cap_bytes: self
                    .observed_cap_bytes
                    .map(|v| -> Result<_> { usize::try_from(v).map_err(|_| BAD) })
                    .transpose()?,
                probe_size_bytes: self
                    .probe_size_bytes
                    .map(|v| -> Result<_> { u16::try_from(v).map_err(|_| BAD) })
                    .transpose()?,
                probe_count: u8::try_from(self.probe_count.ok_or(BAD)?).map_err(|_| BAD)?,
                last_event: self.last_event.ok_or(BAD)?,
                valid_for_ms: self.valid_for_ms,
            },
            address: wire(self.address.ok_or(BAD)?)?,
        })
    }
}

impl Wire<p::RoutingRouteRecord> for management_rpc::RoutingRouteRecord {
    fn wire(self) -> Result<p::RoutingRouteRecord> {
        Ok(p::RoutingRouteRecord {
            prefix: Some(self.advertisement.prefix),
            group: Some(self.advertisement.group),
            advertiser: Some(wire(self.advertisement.advertiser)?),
            mode: Some(wire(self.advertisement.mode)?),
            metric: Some(u32::from(self.advertisement.metric)),
            masquerade: Some(self.advertisement.masquerade),
            sequence: Some(self.advertisement.sequence),
            status: Some(wire(self.status)?),
            standbys: self
                .standbys
                .into_iter()
                .map(|v| -> Result<_> { wire(v) })
                .collect::<Result<Vec<_>>>()?,
        })
    }
}

impl Wire<management_rpc::RoutingRouteRecord> for p::RoutingRouteRecord {
    fn wire(self) -> Result<management_rpc::RoutingRouteRecord> {
        Ok(management_rpc::RoutingRouteRecord {
            advertisement: management_rpc::RoutingAdvertisementRecord {
                prefix: self.prefix.ok_or(BAD)?,
                group: self.group.ok_or(BAD)?,
                advertiser: wire(self.advertiser.ok_or(BAD)?)?,
                mode: wire(self.mode.ok_or(BAD)?)?,
                metric: u16::try_from(self.metric.ok_or(BAD)?).map_err(|_| BAD)?,
                masquerade: self.masquerade.ok_or(BAD)?,
                sequence: self.sequence.ok_or(BAD)?,
            },
            status: wire(self.status.ok_or(BAD)?)?,
            standbys: self
                .standbys
                .into_iter()
                .map(|v| -> Result<_> { wire(v) })
                .collect::<Result<Vec<_>>>()?,
        })
    }
}

impl Wire<p::PeeringMapping> for status::PeeringMapping {
    fn wire(self) -> Result<p::PeeringMapping> {
        Ok(p::PeeringMapping {
            context: Some(wire(self.context)?),
            local_gateway: Some(wire(self.local_gateway)?),
            role: Some(wire(self.role)?),
            handshake: Some(wire(self.handshake)?),
            last_rejection: self.last_rejection,
            traffic: self.traffic.map(|v| -> Result<_> { wire(v) }).transpose()?,
            target_route: self.target_route.map(|v| -> Result<_> { wire(v) }).transpose()?,
            dns: self.dns.map(|v| -> Result<_> { wire(v) }).transpose()?,
            control: self.control.map(|v| -> Result<_> { wire(v) }).transpose()?,
            pmtu: self.pmtu.map(|v| -> Result<_> { wire(v) }).transpose()?,
            selected_gateway: self
                .selected_gateway
                .map(|v| -> Result<_> {
                    Ok(p::OptionalNodeId {
                        value: v.map(wire).transpose()?,
                    })
                })
                .transpose()?,
            selected_context: self
                .selected_context
                .map(|v| -> Result<_> {
                    Ok(p::OptionalNodeId {
                        value: v.map(wire).transpose()?,
                    })
                })
                .transpose()?,
            recovering_gateway: self
                .recovering_gateway
                .map(|v| -> Result<_> {
                    Ok(p::OptionalNodeId {
                        value: v.map(wire).transpose()?,
                    })
                })
                .transpose()?,
            gateway_candidates: self
                .gateway_candidates
                .map(|v| -> Result<_> { Ok(p::PeerGatewayCandidateList { items: wire(v)? }) })
                .transpose()?,
            declaration: self.declaration.map(|v| -> Result<_> { wire(v) }).transpose()?,
            keepalive: self.keepalive.map(|v| -> Result<_> { wire(v) }).transpose()?,
            transit: self.transit.map(|v| -> Result<_> { wire(v) }).transpose()?,
        })
    }
}

impl Wire<status::PeeringMapping> for p::PeeringMapping {
    fn wire(self) -> Result<status::PeeringMapping> {
        Ok(status::PeeringMapping {
            context: wire(self.context.ok_or(BAD)?)?,
            local_gateway: wire(self.local_gateway.ok_or(BAD)?)?,
            role: wire(self.role.ok_or(BAD)?)?,
            handshake: wire(self.handshake.ok_or(BAD)?)?,
            last_rejection: self.last_rejection,
            traffic: self.traffic.map(|v| -> Result<_> { wire(v) }).transpose()?,
            target_route: self.target_route.map(|v| -> Result<_> { wire(v) }).transpose()?,
            dns: self.dns.map(|v| -> Result<_> { wire(v) }).transpose()?,
            control: self.control.map(|v| -> Result<_> { wire(v) }).transpose()?,
            pmtu: self.pmtu.map(|v| -> Result<_> { wire(v) }).transpose()?,
            selected_gateway: self
                .selected_gateway
                .map(|v| -> Result<_> { v.value.map(wire).transpose() })
                .transpose()?,
            selected_context: self
                .selected_context
                .map(|v| -> Result<_> { v.value.map(wire).transpose() })
                .transpose()?,
            recovering_gateway: self
                .recovering_gateway
                .map(|v| -> Result<_> { v.value.map(wire).transpose() })
                .transpose()?,
            gateway_candidates: self.gateway_candidates.map(|v| wire(v.items)).transpose()?,
            declaration: self.declaration.map(|v| -> Result<_> { wire(v) }).transpose()?,
            keepalive: self.keepalive.map(|v| -> Result<_> { wire(v) }).transpose()?,
            transit: self.transit.map(|v| -> Result<_> { wire(v) }).transpose()?,
        })
    }
}

impl Wire<p::MeshStatus> for member_status::MeshStatus {
    fn wire(self) -> Result<p::MeshStatus> {
        Ok(p::MeshStatus {
            sent_data: Some(self.sent_data),
            delivered: Some(self.delivered),
            wire_sent_data: Some(self.wire_sent_data),
            dropped: Some(self.dropped),
            drop_reasons: map_encode(self.drop_reasons),
            reassembly_expired: Some(self.reassembly_expired),
            reassembly_evicted: Some(self.reassembly_evicted),
            udp_sent_frames: Some(self.udp_sent_frames),
            tcp_sent_frames: Some(self.tcp_sent_frames),
            tcp_sent_frames_semantics: Some(self.tcp_sent_frames_semantics),
            tcp_received_frames: Some(self.tcp_received_frames),
            control_errors: Some(self.control_errors),
            stun_requests: Some(self.stun_requests),
            stun_replies: Some(self.stun_replies),
            stun_rejected: Some(self.stun_rejected),
            udp_sockets: self
                .udp_sockets
                .into_iter()
                .map(|v| -> Result<_> { wire(v) })
                .collect::<Result<Vec<_>>>()?,
        })
    }
}

impl Wire<member_status::MeshStatus> for p::MeshStatus {
    fn wire(self) -> Result<member_status::MeshStatus> {
        Ok(member_status::MeshStatus {
            sent_data: self.sent_data.ok_or(BAD)?,
            delivered: self.delivered.ok_or(BAD)?,
            wire_sent_data: self.wire_sent_data.ok_or(BAD)?,
            dropped: self.dropped.ok_or(BAD)?,
            drop_reasons: map_decode(self.drop_reasons)?,
            reassembly_expired: self.reassembly_expired.ok_or(BAD)?,
            reassembly_evicted: self.reassembly_evicted.ok_or(BAD)?,
            udp_sent_frames: self.udp_sent_frames.ok_or(BAD)?,
            tcp_sent_frames: self.tcp_sent_frames.ok_or(BAD)?,
            tcp_sent_frames_semantics: self.tcp_sent_frames_semantics.ok_or(BAD)?,
            tcp_received_frames: self.tcp_received_frames.ok_or(BAD)?,
            control_errors: self.control_errors.ok_or(BAD)?,
            stun_requests: self.stun_requests.ok_or(BAD)?,
            stun_replies: self.stun_replies.ok_or(BAD)?,
            stun_rejected: self.stun_rejected.ok_or(BAD)?,
            udp_sockets: self
                .udp_sockets
                .into_iter()
                .map(|v| -> Result<_> { wire(v) })
                .collect::<Result<Vec<_>>>()?,
        })
    }
}

impl Wire<p::MemberStatus> for member_status::MemberStatus {
    fn wire(self) -> Result<p::MemberStatus> {
        Ok(p::MemberStatus {
            governance_dns: self.governance_dns.map(|v| -> Result<_> { wire(v) }).transpose()?,
            alias: Some(self.alias),
            policy: Some(self.policy),
            transport: self.transport.map(|v| -> Result<_> { wire(v) }).transpose()?,
            kernel_relay: self.kernel_relay.map(|v| -> Result<_> { wire(v) }).transpose()?,
            kernel_endpoint: self.kernel_endpoint.map(|v| -> Result<_> { wire(v) }).transpose()?,
            kernel_dataplane: self.kernel_dataplane.map(|v| -> Result<_> { wire(v) }).transpose()?,
            members: Some(u64::try_from(self.members).map_err(|_| BAD)?),
            peers: self
                .peers
                .into_iter()
                .map(|v| -> Result<_> { wire(v) })
                .collect::<Result<Vec<_>>>()?,
            bridge: self.bridge.map(|v| -> Result<_> { wire(v) }).transpose()?,
            egress: self.egress.map(|v| -> Result<_> { wire(v) }).transpose()?,
            multicast: self.multicast.map(|v| -> Result<_> { wire(v) }).transpose()?,
            mesh: Some(wire(self.mesh)?),
            capability: Some(wire(self.capability)?),
            scheduler: Some(wire(self.scheduler)?),
            peering: self.peering.map(|v| -> Result<_> { wire(v) }).transpose()?,
            path_metrics: self
                .path_metrics
                .into_iter()
                .map(|v| -> Result<_> { wire(v) })
                .collect::<Result<Vec<_>>>()?,
            path_metrics_total: Some(u64::try_from(self.path_metrics_total).map_err(|_| BAD)?),
            path_metrics_report_limit: Some(u64::try_from(self.path_metrics_report_limit).map_err(|_| BAD)?),
            path_metrics_transport_order: self.path_metrics_transport_order,
            path_quality_source: Some(self.path_quality_source),
            diagnostics: Some(wire(self.diagnostics)?),
            connectivity: self.connectivity.map(|v| -> Result<_> { wire(v) }).transpose()?,
            topology: self.topology.map(|v| -> Result<_> { wire(v) }).transpose()?,
            node_id: self.node_id.map(|v| -> Result<_> { wire(v) }).transpose()?,
            network_id: self.network_id.map(|v| -> Result<_> { wire(v) }).transpose()?,
            management_ready: self.management_ready,
            address_forwarding_ready: self.address_forwarding_ready,
            node_ipv4: self.ipv4.map(|v| -> Result<_> { Ok(v.to_string()) }).transpose()?,
            node_ipv6: self.ipv6.map(|v| -> Result<_> { Ok(v.to_string()) }).transpose()?,
            resources: self.resources.map(|v| -> Result<_> { wire(v) }).transpose()?,
            mode: self.mode,
            tun: self.tun.map(|v| -> Result<_> { wire(v) }).transpose()?,
            bind: self
                .bind
                .map(|v| -> Result<_> { Ok(p::StringList { items: wire(v)? }) })
                .transpose()?,
            management: self.management.map(|v| -> Result<_> { wire(v) }).transpose()?,
            connectivity_summary: self
                .connectivity_summary
                .map(|v| -> Result<_> { wire(v) })
                .transpose()?,
            head: self.head.map(|v| -> Result<_> { wire(v) }).transpose()?,
            neighbors: self
                .neighbors
                .map(|v| -> Result<_> { u64::try_from(v).map_err(|_| BAD) })
                .transpose()?,
        })
    }
}

impl Wire<member_status::MemberStatus> for p::MemberStatus {
    fn wire(self) -> Result<member_status::MemberStatus> {
        Ok(member_status::MemberStatus {
            governance_dns: self.governance_dns.map(|v| -> Result<_> { wire(v) }).transpose()?,
            alias: self.alias.ok_or(BAD)?,
            policy: self.policy.ok_or(BAD)?,
            transport: self.transport.map(|v| -> Result<_> { wire(v) }).transpose()?,
            kernel_relay: self.kernel_relay.map(|v| -> Result<_> { wire(v) }).transpose()?,
            kernel_endpoint: self.kernel_endpoint.map(|v| -> Result<_> { wire(v) }).transpose()?,
            kernel_dataplane: self.kernel_dataplane.map(|v| -> Result<_> { wire(v) }).transpose()?,
            members: usize::try_from(self.members.ok_or(BAD)?).map_err(|_| BAD)?,
            peers: self
                .peers
                .into_iter()
                .map(|v| -> Result<_> { wire(v) })
                .collect::<Result<Vec<_>>>()?,
            bridge: self.bridge.map(|v| -> Result<_> { wire(v) }).transpose()?,
            egress: self.egress.map(|v| -> Result<_> { wire(v) }).transpose()?,
            multicast: self.multicast.map(|v| -> Result<_> { wire(v) }).transpose()?,
            mesh: wire(self.mesh.ok_or(BAD)?)?,
            capability: wire(self.capability.ok_or(BAD)?)?,
            scheduler: wire(self.scheduler.ok_or(BAD)?)?,
            peering: self.peering.map(|v| -> Result<_> { wire(v) }).transpose()?,
            path_metrics: self
                .path_metrics
                .into_iter()
                .map(|v| -> Result<_> { wire(v) })
                .collect::<Result<Vec<_>>>()?,
            path_metrics_total: usize::try_from(self.path_metrics_total.ok_or(BAD)?).map_err(|_| BAD)?,
            path_metrics_report_limit: usize::try_from(self.path_metrics_report_limit.ok_or(BAD)?).map_err(|_| BAD)?,
            path_metrics_transport_order: self.path_metrics_transport_order,
            path_quality_source: self.path_quality_source.ok_or(BAD)?,
            diagnostics: wire(self.diagnostics.ok_or(BAD)?)?,
            connectivity: self.connectivity.map(|v| -> Result<_> { wire(v) }).transpose()?,
            topology: self.topology.map(|v| -> Result<_> { wire(v) }).transpose()?,
            node_id: self.node_id.map(|v| -> Result<_> { wire(v) }).transpose()?,
            network_id: self.network_id.map(|v| -> Result<_> { wire(v) }).transpose()?,
            management_ready: self.management_ready,
            address_forwarding_ready: self.address_forwarding_ready,
            ipv4: self
                .node_ipv4
                .map(|v| -> Result<_> { v.parse().map_err(|_| BAD) })
                .transpose()?,
            ipv6: self
                .node_ipv6
                .map(|v| -> Result<_> { v.parse().map_err(|_| BAD) })
                .transpose()?,
            resources: self.resources.map(|v| -> Result<_> { wire(v) }).transpose()?,
            mode: self.mode,
            tun: self.tun.map(|v| -> Result<_> { wire(v) }).transpose()?,
            bind: self.bind.map(|v| wire(v.items)).transpose()?,
            management: self.management.map(|v| -> Result<_> { wire(v) }).transpose()?,
            connectivity_summary: self
                .connectivity_summary
                .map(|v| -> Result<_> { wire(v) })
                .transpose()?,
            head: self.head.map(|v| -> Result<_> { wire(v) }).transpose()?,
            neighbors: self
                .neighbors
                .map(|v| -> Result<_> { usize::try_from(v).map_err(|_| BAD) })
                .transpose()?,
        })
    }
}

fn map_encode(v: std::collections::BTreeMap<String, u64>) -> Vec<p::StringU64Entry> {
    v.into_iter()
        .map(|(key, value)| p::StringU64Entry {
            key: Some(key),
            value: Some(value),
        })
        .collect()
}
fn map_decode(v: Vec<p::StringU64Entry>) -> Result<std::collections::BTreeMap<String, u64>> {
    let mut out = std::collections::BTreeMap::new();
    for e in v {
        if out.insert(e.key.ok_or(BAD)?, e.value.ok_or(BAD)?).is_some() {
            return Err(BAD);
        }
    }
    Ok(out)
}
impl Wire<p::GatewayDnsStatus> for status::GatewayDnsStatus {
    fn wire(self) -> Result<p::GatewayDnsStatus> {
        use p::gateway_dns_status::State;
        Ok(p::GatewayDnsStatus {
            state: Some(match self {
                Self::Pending => State::Pending(p::Empty {}),
                Self::Unavailable => State::Unavailable(p::Empty {}),
                Self::Filtered => State::Filtered(p::Empty {}),
                Self::Ready { candidates } => State::Ready(p::GatewayDnsReady {
                    candidates: Some(u64::try_from(candidates).map_err(|_| BAD)?),
                }),
            }),
        })
    }
}
impl Wire<status::GatewayDnsStatus> for p::GatewayDnsStatus {
    fn wire(self) -> Result<status::GatewayDnsStatus> {
        use p::gateway_dns_status::State;
        Ok(match self.state.ok_or(BAD)? {
            State::Pending(_) => status::GatewayDnsStatus::Pending,
            State::Unavailable(_) => status::GatewayDnsStatus::Unavailable,
            State::Filtered(_) => status::GatewayDnsStatus::Filtered,
            State::Ready(v) => status::GatewayDnsStatus::Ready {
                candidates: usize::try_from(v.candidates.ok_or(BAD)?).map_err(|_| BAD)?,
            },
        })
    }
}
impl Wire<p::DhtStatus> for status::DhtStatus {
    fn wire(self) -> Result<p::DhtStatus> {
        Ok(p::DhtStatus {
            kind: Some(match self {
                Self::Unsupported(v) => p::dht_status::Kind::Unsupported(wire(v)?),
                Self::Available(v) => p::dht_status::Kind::Available(wire(v)?),
            }),
        })
    }
}
impl Wire<status::DhtStatus> for p::DhtStatus {
    fn wire(self) -> Result<status::DhtStatus> {
        Ok(match self.kind.ok_or(BAD)? {
            p::dht_status::Kind::Unsupported(v) => status::DhtStatus::Unsupported(wire(v)?),
            p::dht_status::Kind::Available(v) => status::DhtStatus::Available(wire(v)?),
        })
    }
}
impl Wire<p::TopologyStatus> for member_status::TopologyStatus {
    fn wire(self) -> Result<p::TopologyStatus> {
        Ok(p::TopologyStatus {
            state: Some(match self {
                Self::Disabled { enabled } => {
                    p::topology_status::State::Disabled(p::TopologyDisabled { enabled: Some(enabled) })
                }
                Self::Enabled(v) => p::topology_status::State::Enabled(wire(*v)?),
            }),
        })
    }
}
impl Wire<member_status::TopologyStatus> for p::TopologyStatus {
    fn wire(self) -> Result<member_status::TopologyStatus> {
        Ok(match self.state.ok_or(BAD)? {
            p::topology_status::State::Disabled(v) => member_status::TopologyStatus::Disabled {
                enabled: v.enabled.ok_or(BAD)?,
            },
            p::topology_status::State::Enabled(v) => member_status::TopologyStatus::Enabled(Box::new(wire(v)?)),
        })
    }
}
impl Wire<p::KernelDataplaneStatus> for status::KernelDataplaneStatus {
    fn wire(self) -> Result<p::KernelDataplaneStatus> {
        Ok(p::KernelDataplaneStatus {
            state: Some(match self {
                Self::Available {
                    mode,
                    active,
                    active_endpoints,
                    counters,
                } => p::kernel_dataplane_status::State::Available(p::KernelDataplaneAvailable {
                    mode: Some(wire(mode)?),
                    active: Some(active),
                    active_endpoints: Some(active_endpoints),
                    counters: map_encode(counters),
                }),
                Self::Unavailable { error } => {
                    p::kernel_dataplane_status::State::Unavailable(p::KernelDataplaneUnavailable { error: Some(error) })
                }
            }),
        })
    }
}
impl Wire<status::KernelDataplaneStatus> for p::KernelDataplaneStatus {
    fn wire(self) -> Result<status::KernelDataplaneStatus> {
        Ok(match self.state.ok_or(BAD)? {
            p::kernel_dataplane_status::State::Available(v) => status::KernelDataplaneStatus::Available {
                mode: wire(v.mode.ok_or(BAD)?)?,
                active: v.active.ok_or(BAD)?,
                active_endpoints: v.active_endpoints.ok_or(BAD)?,
                counters: map_decode(v.counters)?,
            },
            p::kernel_dataplane_status::State::Unavailable(v) => status::KernelDataplaneStatus::Unavailable {
                error: v.error.ok_or(BAD)?,
            },
        })
    }
}
impl Wire<p::ObservabilityTopologyRecord> for management_rpc::ObservabilityTopologyRecord {
    fn wire(self) -> Result<p::ObservabilityTopologyRecord> {
        Ok(p::ObservabilityTopologyRecord {
            kind: Some(match self {
                Self::Node { node, relay } => p::observability_topology_record::Kind::Node(p::TopologyNodeKind {
                    node: Some(wire(node)?),
                    relay: Some(relay),
                }),
                Self::Link { a, b, transport } => p::observability_topology_record::Kind::Link(p::TopologyLinkKind {
                    a: Some(wire(a)?),
                    b: Some(wire(b)?),
                    transport: Some(wire(transport)?),
                }),
                Self::Route { peer, next } => p::observability_topology_record::Kind::Route(p::TopologyRouteKind {
                    peer: Some(wire(peer)?),
                    next: Some(wire(next)?),
                }),
            }),
        })
    }
}
impl Wire<management_rpc::ObservabilityTopologyRecord> for p::ObservabilityTopologyRecord {
    fn wire(self) -> Result<management_rpc::ObservabilityTopologyRecord> {
        Ok(match self.kind.ok_or(BAD)? {
            p::observability_topology_record::Kind::Node(v) => management_rpc::ObservabilityTopologyRecord::Node {
                node: wire(v.node.ok_or(BAD)?)?,
                relay: v.relay.ok_or(BAD)?,
            },
            p::observability_topology_record::Kind::Link(v) => management_rpc::ObservabilityTopologyRecord::Link {
                a: wire(v.a.ok_or(BAD)?)?,
                b: wire(v.b.ok_or(BAD)?)?,
                transport: wire(v.transport.ok_or(BAD)?)?,
            },
            p::observability_topology_record::Kind::Route(v) => management_rpc::ObservabilityTopologyRecord::Route {
                peer: wire(v.peer.ok_or(BAD)?)?,
                next: wire(v.next.ok_or(BAD)?)?,
            },
        })
    }
}

impl Wire<p::NodeStatusResult> for status::NodeStatusResponse {
    fn wire(self) -> Result<p::NodeStatusResult> {
        Ok(p::NodeStatusResult {
            node_id: Some(wire(self.node.node_id)?),
            network_id: Some(wire(self.node.network_id)?),
            management_ready: Some(self.node.management_ready),
            address_forwarding_ready: Some(self.node.address_forwarding_ready),
            node_ipv4: self.node.ipv4.map(|v| -> Result<_> { Ok(v.to_string()) }).transpose()?,
            node_ipv6: self.node.ipv6.map(|v| -> Result<_> { Ok(v.to_string()) }).transpose()?,
            resources: Some(wire(self.node.resources)?),
            kernel_endpoint: self
                .platform
                .kernel_endpoint
                .map(|v| -> Result<_> { wire(v) })
                .transpose()?,
            kernel_relay: self
                .platform
                .kernel_relay
                .map(|v| -> Result<_> { wire(v) })
                .transpose()?,
            kernel_dataplane: self
                .platform
                .kernel_dataplane
                .map(|v| -> Result<_> { wire(v) })
                .transpose()?,
            kernel_route_version: self.platform.kernel_route_version,
            business_materialized: self.platform.business_materialized,
            alias: self.alias,
            ready: self.ready,
            peers: self
                .peers
                .map(|v| -> Result<_> { Ok(p::PeerStatusList { items: wire(v)? }) })
                .transpose()?,
            management: self.management.map(|v| -> Result<_> { wire(v) }).transpose()?,
            peering: self.peering.map(|v| -> Result<_> { wire(v) }).transpose()?,
            head: self
                .head
                .map(|v| -> Result<_> {
                    Ok(p::OptionalHead {
                        value: v.map(wire).transpose()?,
                    })
                })
                .transpose()?,
            bind: self
                .bind
                .map(|v| -> Result<_> { Ok(p::StringList { items: wire(v)? }) })
                .transpose()?,
            transport: self.transport.map(|v| -> Result<_> { wire(v) }).transpose()?,
            connectivity_summary: self
                .connectivity_summary
                .map(|v| -> Result<_> { wire(v) })
                .transpose()?,
            mode: self.mode,
            tun: self.tun.map(|v| -> Result<_> { wire(v) }).transpose()?,
            members: self
                .members
                .map(|v| -> Result<_> { u64::try_from(v).map_err(|_| BAD) })
                .transpose()?,
            neighbors: self
                .neighbors
                .map(|v| -> Result<_> { u64::try_from(v).map_err(|_| BAD) })
                .transpose()?,
        })
    }
}
impl Wire<status::NodeStatusResponse> for p::NodeStatusResult {
    fn wire(self) -> Result<status::NodeStatusResponse> {
        Ok(status::NodeStatusResponse {
            node: status::NodeStatus {
                node_id: wire(self.node_id.ok_or(BAD)?)?,
                network_id: wire(self.network_id.ok_or(BAD)?)?,
                management_ready: self.management_ready.ok_or(BAD)?,
                address_forwarding_ready: self.address_forwarding_ready.ok_or(BAD)?,
                ipv4: self
                    .node_ipv4
                    .map(|v| -> Result<_> { v.parse().map_err(|_| BAD) })
                    .transpose()?,
                ipv6: self
                    .node_ipv6
                    .map(|v| -> Result<_> { v.parse().map_err(|_| BAD) })
                    .transpose()?,
                resources: wire(self.resources.ok_or(BAD)?)?,
            },
            platform: status::PlatformStatus {
                kernel_endpoint: self.kernel_endpoint.map(|v| -> Result<_> { wire(v) }).transpose()?,
                kernel_relay: self.kernel_relay.map(|v| -> Result<_> { wire(v) }).transpose()?,
                kernel_dataplane: self.kernel_dataplane.map(|v| -> Result<_> { wire(v) }).transpose()?,
                kernel_route_version: self.kernel_route_version,
                business_materialized: self.business_materialized,
            },
            alias: self.alias,
            ready: self.ready,
            peers: self.peers.map(|v| wire(v.items)).transpose()?,
            management: self.management.map(|v| -> Result<_> { wire(v) }).transpose()?,
            peering: self.peering.map(|v| -> Result<_> { wire(v) }).transpose()?,
            head: self
                .head
                .map(|v| -> Result<_> { v.value.map(wire).transpose() })
                .transpose()?,
            bind: self.bind.map(|v| wire(v.items)).transpose()?,
            transport: self.transport.map(|v| -> Result<_> { wire(v) }).transpose()?,
            connectivity_summary: self
                .connectivity_summary
                .map(|v| -> Result<_> { wire(v) })
                .transpose()?,
            mode: self.mode,
            tun: self.tun.map(|v| -> Result<_> { wire(v) }).transpose()?,
            members: self
                .members
                .map(|v| -> Result<_> { usize::try_from(v).map_err(|_| BAD) })
                .transpose()?,
            neighbors: self
                .neighbors
                .map(|v| -> Result<_> { usize::try_from(v).map_err(|_| BAD) })
                .transpose()?,
        })
    }
}
