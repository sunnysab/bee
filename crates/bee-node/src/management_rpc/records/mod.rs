//! 管理 RPC 的强类型记录。服务端编码与公共客户端解码共用同一份定义。
use super::*;
use bee_core::firewall::FirewallRule;
use bee_core::{peering::transit::TRANSIT_GRANT_BYTES, transport::TransportKind};
use std::net::{Ipv4Addr, Ipv6Addr};

/// Committed governance head reference.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HeadRef {
    #[serde(with = "head_ref_seq")]
    pub seq: u64,
    #[serde(with = "head_ref_commit")]
    pub commit_id: CommitId,
}

mod head_ref_seq {
    use super::*;

    pub fn serialize<S: serde::Serializer>(
        value: &u64,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        serializer.collect_str(value)
    }

    pub fn deserialize<'de, D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<u64, D::Error> {
        String::deserialize(deserializer)?
            .parse()
            .map_err(serde::de::Error::custom)
    }
}

mod head_ref_commit {
    use super::*;

    pub fn serialize<S: serde::Serializer>(
        value: &CommitId,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        serializer.collect_str(value)
    }

    pub fn deserialize<'de, D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<CommitId, D::Error> {
        String::deserialize(deserializer)?
            .parse()
            .map_err(serde::de::Error::custom)
    }
}

mod hex_bytes {
    use super::*;

    pub fn serialize<S: serde::Serializer, const N: usize>(
        value: &[u8; N],
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        Hex(*value).serialize(serializer)
    }

    pub fn deserialize<'de, D: serde::Deserializer<'de>, const N: usize>(
        deserializer: D,
    ) -> std::result::Result<[u8; N], D::Error> {
        Ok(Hex::<N>::deserialize(deserializer)?.0)
    }
}

mod optional_hex_bytes {
    use super::*;

    pub fn serialize<S: serde::Serializer, const N: usize>(
        value: &Option<[u8; N]>,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        value.map(Hex).serialize(serializer)
    }

    pub fn deserialize<'de, D: serde::Deserializer<'de>, const N: usize>(
        deserializer: D,
    ) -> std::result::Result<Option<[u8; N]>, D::Error> {
        Ok(Option::<Hex<N>>::deserialize(deserializer)?.map(|value| value.0))
    }
}

mod decimal_text {
    use super::*;

    pub fn serialize<S: serde::Serializer>(
        value: &u64,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        serializer.collect_str(value)
    }

    pub fn deserialize<'de, D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<u64, D::Error> {
        Ok(Decimal::deserialize(deserializer)?.0)
    }
}

mod optional_decimal_text {
    use super::*;

    pub fn serialize<S: serde::Serializer>(
        value: &Option<u64>,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        value.map(Decimal).serialize(serializer)
    }

    pub fn deserialize<'de, D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Option<u64>, D::Error> {
        Ok(Option::<Decimal>::deserialize(deserializer)?.map(|value| value.0))
    }
}

mod identifier_text {
    use super::*;

    pub fn serialize<T: std::fmt::Display, S: serde::Serializer>(
        value: &T,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        serializer.collect_str(value)
    }

    pub fn deserialize<'de, T, D>(deserializer: D) -> std::result::Result<T, D::Error>
    where
        T: std::str::FromStr<Err = Error>,
        D: serde::Deserializer<'de>,
    {
        String::deserialize(deserializer)?
            .parse()
            .map_err(de::Error::custom)
    }
}

mod optional_identifier_text {
    use super::*;

    pub fn serialize<T: std::fmt::Display, S: serde::Serializer>(
        value: &Option<T>,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        match value {
            Some(value) => serializer.collect_str(value),
            None => serializer.serialize_none(),
        }
    }

    pub fn deserialize<'de, T, D>(deserializer: D) -> std::result::Result<Option<T>, D::Error>
    where
        T: std::str::FromStr<Err = Error>,
        D: serde::Deserializer<'de>,
    {
        Option::<String>::deserialize(deserializer)?
            .map(|value| value.parse().map_err(de::Error::custom))
            .transpose()
    }
}

mod scope_text {
    use super::*;

    pub fn serialize<S: serde::Serializer>(
        value: &Scope,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        ScopeDto::from(*value).serialize(serializer)
    }

    pub fn deserialize<'de, D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Scope, D::Error> {
        Ok(ScopeDto::deserialize(deserializer)?.into())
    }
}

mod effect_text {
    use super::*;

    pub fn serialize<S: serde::Serializer>(
        value: &Effect,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        EffectName::from(*value).serialize(serializer)
    }

    pub fn deserialize<'de, D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Effect, D::Error> {
        Ok(EffectName::deserialize(deserializer)?.into())
    }
}

mod principal_text {
    use super::*;

    pub fn serialize<S: serde::Serializer>(
        value: &PrincipalId,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        Hex(value.0).serialize(serializer)
    }

    pub fn deserialize<'de, D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<PrincipalId, D::Error> {
        Ok(PrincipalId(Hex::deserialize(deserializer)?.0))
    }
}

mod pool_kind_text {
    use super::*;

    pub fn serialize<S: serde::Serializer>(
        value: &PoolKind,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        PoolKindName::from(*value).serialize(serializer)
    }

    pub fn deserialize<'de, D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<PoolKind, D::Error> {
        Ok(PoolKindName::deserialize(deserializer)?.into())
    }
}

mod claim_kind_text {
    use super::*;

    pub fn serialize<S: serde::Serializer>(
        value: &AddressClaimKind,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        AddressClaimKindName::from(*value).serialize(serializer)
    }

    pub fn deserialize<'de, D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<AddressClaimKind, D::Error> {
        Ok(AddressClaimKindName::deserialize(deserializer)?.into())
    }
}

mod dht_mode_text {
    use super::*;

    pub fn serialize<S: serde::Serializer>(
        value: &DhtMode,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        DhtModeName::from(*value).serialize(serializer)
    }

    pub fn deserialize<'de, D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<DhtMode, D::Error> {
        Ok(DhtModeName::deserialize(deserializer)?.into())
    }
}

mod hex_bytes_vec {
    use super::*;

    fn decode(text: &str) -> std::result::Result<Vec<u8>, String> {
        if !text.len().is_multiple_of(2)
            || !text
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        {
            return Err("invalid lowercase hexadecimal".to_owned());
        }
        (0..text.len())
            .step_by(2)
            .map(|index| {
                u8::from_str_radix(&text[index..index + 2], 16).map_err(|error| error.to_string())
            })
            .collect()
    }

    pub fn serialize<S: serde::Serializer>(
        value: &[u8],
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        serializer.serialize_str(&hex(value))
    }

    pub fn deserialize<'de, D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Vec<u8>, D::Error> {
        decode(&String::deserialize(deserializer)?).map_err(de::Error::custom)
    }

    pub fn decode_text(text: &str) -> std::result::Result<Vec<u8>, String> {
        decode(text)
    }
}

mod hex_bytes_sequence {
    use super::*;

    pub fn serialize<S: serde::Serializer>(
        value: &[Vec<u8>],
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        serializer.collect_seq(value.iter().map(|bytes| hex(bytes)))
    }

    pub fn deserialize<'de, D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Vec<Vec<u8>>, D::Error> {
        Vec::<String>::deserialize(deserializer)?
            .into_iter()
            .map(|text| hex_bytes_vec::decode_text(&text).map_err(de::Error::custom))
            .collect()
    }
}

mod node_id_vec {
    use super::*;

    pub fn serialize<S: serde::Serializer>(
        value: &[NodeId],
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        serializer.collect_seq(value.iter().map(|node| Hex(*node)))
    }

    pub fn deserialize<'de, D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Vec<NodeId>, D::Error> {
        Ok(Vec::<Hex<32>>::deserialize(deserializer)?
            .into_iter()
            .map(|node| node.0)
            .collect())
    }
}

mod transport_name {
    use super::*;

    pub fn serialize<S: serde::Serializer>(
        value: &TransportKind,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        serializer.serialize_str(value.name())
    }

    pub fn deserialize<'de, D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<TransportKind, D::Error> {
        let name = String::deserialize(deserializer)?;
        TransportKind::from_name(&name).ok_or_else(|| de::Error::custom("unknown transport"))
    }
}

mod transport_name_vec {
    use super::*;

    pub fn serialize<S: serde::Serializer>(
        value: &[TransportKind],
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        serializer.collect_seq(value.iter().map(|kind| kind.name()))
    }

    pub fn deserialize<'de, D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Vec<TransportKind>, D::Error> {
        Vec::<String>::deserialize(deserializer)?
            .into_iter()
            .map(|name| {
                TransportKind::from_name(&name)
                    .ok_or_else(|| de::Error::custom("unknown transport"))
            })
            .collect()
    }
}

mod acl;
mod audit;
mod bench;
mod config;
mod connectivity;
mod governance;
mod guest;
mod ipam;
mod member;
mod node;
mod observability;
mod rejoin;
mod request;
mod service;
mod ticket;

pub use acl::{
    AclEvaluation, AclRuleRecord, AclVerdict, FirewallRuleRecord, NodeAclRuleRecord,
    PacketAclRuleRecord,
};
pub use audit::{
    AUDIT_WINDOW_LIMIT, AuditMethod, AuditOutcome, AuditReason, AuditRecord, AuditWindow,
};
pub use bench::{
    BenchMeasurement, BenchMeasurementStatus, BenchReceive, BenchReply, BenchRoute, BenchRtt,
    BenchRunState, BenchSent, BenchStartState, BenchStarted, BenchStatus,
};
pub use config::{
    ConfigChange, ConfigChangeClassification, ConfigEffective, ConfigEffectiveState,
    ConfigReloadState, ConfigReloadStatus, ConfigSnapshot, ConfigSourceFormat, ConfigValidation,
};
pub use connectivity::{
    CapabilityRecord, ConnectivityPolicyRecord, NetworkExportChunk, StunStartState, StunStarted,
};
pub use governance::{
    CapabilityGrant, CommitRecord, GovernanceHead, GovernanceView, ManagementSelf, ObjectCommit,
    OperationCommit, OperationState, OperationStatus, PreparedOperation, QueuedSubmission,
    SecretRotation, Submission,
};
pub use guest::{
    GuestAddressPreparation, GuestBindingStatus, GuestBundle, GuestBundleAddresses,
    GuestBundlePolicy, GuestBundleResult, GuestGrantStatusRecord, GuestResourceStatus,
    GuestRevocationTarget, GuestStatus, PreparationState,
};
pub use ipam::{AddressClaimRecord, AddressPhase, AddressRecord, PoolRecord};
pub use member::{MemberDetail, MemberRecord};
pub use node::{NodeDisconnectResponse, NodeDisconnectState, NodeStopState, NodeStopped};
pub use observability::{
    ObservabilityNeighborRecord, ObservabilityNodeRecord, ObservabilityNodeSource,
    ObservabilityPathRecord, ObservabilityRoutingRecord, ObservabilityStatistics,
    ObservabilityTopologyRecord, OuterFamily, PathKind, PathPolicyFamily, PathPolicyOrigin,
    PathPolicyRoute, RoutingAdvertiseMode, RoutingAdvertisementRecord, RoutingConflictRecord,
    RoutingExpiryRecord, RoutingObservation, RoutingRefused, RoutingRouteRecord,
    RoutingRouteStatus, StatisticsMode,
};
pub use rejoin::{
    RejoinImported, RejoinInputFormat, RejoinPrepareState, RejoinPrepared, RejoinPublishState,
    RejoinRequirements, TransitGrantIssued,
};
pub use request::{RequestError, RequestResult};
pub use service::{
    ExposureStateChange, ExposureStatus, ProxyBackendStatus, ProxyStateChange, ProxyStatus,
    ServiceCandidateRecord, ServiceDefinitionRecord, ServiceDefinitionTemplate,
    ServiceDelegateRecord, ServiceLifecycle,
};
pub use ticket::{
    TicketAdmission, TicketAdmissionState, TicketInspection, TicketIssuance, TicketIssueState,
};
