//! 本地管理 RPC 的逐操作授权与请求分派。
mod declarations;

use super::{
    admin_artifacts::{self, Authority, Rejoin},
    audit, connectivity,
    control::{AdminAccess, MAX_WAITERS},
    reload::{self, Reload},
    request_journal::{self, Journal},
    runtime,
};
pub(super) use crate::status::management_status;
use crate::{
    Node,
    management_rpc::*,
    status::{HeadRef, NodeStatusResponse},
};
use bee_core::{
    Error, NodeId, Result, RpcFailure,
    management::*,
    membership::{TICKET_LEN, Ticket},
    service::{
        exposure::Lease,
        grant::{Grant, Revocation},
        policy, registry,
    },
};
use hmac::{Hmac, KeyInit, Mac};
use serde::{Deserialize, de};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};
use tokio::{sync::oneshot::Sender, task::JoinHandle};

type HmacSha256 = Hmac<Sha256>;
pub(super) const BAD: Error = Error::Rpc(RpcFailure::InvalidArgument);
const INTERNAL: Error = Error::Rpc(RpcFailure::Internal);
pub(super) const UNAVAILABLE: Error = Error::Governance(GovernanceError::Unavailable);
pub(super) const DENIED: Error = Error::Rpc(RpcFailure::PermissionDenied);
const TOKEN_MS: u64 = 60_000;
const PAGE_BYTES: usize = 224 * 1024;
/// 订阅整体期限与连接层一致；到期清理等待中的 oneshot。
const STREAM_MS: u64 = 60_000;
/// 落后超过这个 seq 数就无法连续发放，订阅方从新 head 重连。
const STREAM_LAG: u64 = 8;
/// owner 同时只保留这么多等待下一条提交的 oneshot，与连接配额一致。
use super::control::MAX_STREAMS;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Request {
    v: u8,
    id: String,
    method: String,
    params: Unique,
    idempotency_key: Option<String>,
}

/// Reject ambiguous nested parameters before hashing or decoding any DTO.
pub(super) struct Unique(pub(super) Value);
impl<'de> Deserialize<'de> for Unique {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        struct Visitor;
        impl<'de> de::Visitor<'de> for Visitor {
            type Value = Unique;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("unambiguous JSON")
            }
            fn visit_unit<E: de::Error>(self) -> std::result::Result<Unique, E> {
                Ok(Unique(Value::Null))
            }
            fn visit_bool<E: de::Error>(self, value: bool) -> std::result::Result<Unique, E> {
                Ok(Unique(json!(value)))
            }
            fn visit_i64<E: de::Error>(self, value: i64) -> std::result::Result<Unique, E> {
                Ok(Unique(json!(value)))
            }
            fn visit_u64<E: de::Error>(self, value: u64) -> std::result::Result<Unique, E> {
                Ok(Unique(json!(value)))
            }
            fn visit_str<E: de::Error>(self, value: &str) -> std::result::Result<Unique, E> {
                Ok(Unique(json!(value)))
            }
            fn visit_seq<A: de::SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> std::result::Result<Unique, A::Error> {
                let mut items = Vec::new();
                while let Some(Unique(value)) = seq.next_element()? {
                    items.push(value);
                }
                Ok(Unique(Value::Array(items)))
            }
            fn visit_map<A: de::MapAccess<'de>>(
                self,
                mut entries: A,
            ) -> std::result::Result<Unique, A::Error> {
                let mut object = serde_json::Map::new();
                while let Some((key, Unique(value))) = entries.next_entry()? {
                    if object.insert(key, value).is_some() {
                        return Err(de::Error::custom("duplicate key"));
                    }
                }
                Ok(Unique(Value::Object(object)))
            }
        }
        deserializer.deserialize_any(Visitor)
    }
}

pub(super) fn parse(bytes: &[u8], typed_only: bool) -> Option<std::result::Result<Request, Value>> {
    let envelope: Value = match serde_json::from_slice(bytes) {
        Ok(value) => value,
        Err(_) if typed_only => {
            return Some(Err(error(
                Value::Null,
                "INVALID_ARGUMENT",
                "Invalid request",
            )));
        }
        Err(_) => return None,
    };
    if !typed_only && envelope.get("v").is_none() {
        return None;
    }
    let mut deserializer = serde_json::Deserializer::from_slice(bytes);
    Some(
        serde_path_to_error::deserialize::<_, Request>(&mut deserializer)
            .map_err(|err| log_parse_error("$", &err))
            .ok()
            .filter(|request| {
                request.v == 1
                    && (1..=128).contains(&request.id.len())
                    && (1..=64).contains(&request.method.len())
                    && request.params.0.is_object()
                    && request
                        .idempotency_key
                        .as_deref()
                        .is_none_or(valid_request_key)
            })
            .ok_or_else(|| {
                error(
                    envelope
                        .get("id")
                        .filter(|id| id.as_str().is_some_and(|id| id.len() <= 128))
                        .cloned()
                        .unwrap_or(Value::Null),
                    "INVALID_ARGUMENT",
                    "Invalid request",
                )
            })
            .and_then(|request| {
                let method = Method::parse(&request.method);
                // An explicit null must not bypass the no-key contract on admin reads.
                if typed_only
                    && method.is_some_and(|method| audit::Method::from_rpc(method).is_none())
                    && envelope.get("idempotency_key").is_some_and(Value::is_null)
                {
                    return Err(error(
                        json!(request.id),
                        "INVALID_ARGUMENT",
                        "Invalid request",
                    ));
                }
                if !typed_only && !method.is_some_and(Method::is_public_read) {
                    Err(error(
                        json!(request.id),
                        "UNSUPPORTED",
                        "Method or feature unavailable",
                    ))
                } else {
                    Ok(request)
                }
            }),
    )
}

fn valid_request_key(key: &str) -> bool {
    (16..=128).contains(&key.len()) && key.bytes().all(|byte| (0x20..=0x7e).contains(&byte))
}

pub(super) use super::control::{error, error_with_reason};
fn result(id: Value, value: Value) -> Value {
    json!({"v":1,"id":id,"result":value})
}

fn governance_code(reason: GovernanceError) -> RpcFailure {
    use GovernanceError::*;
    match reason {
        NotEnabled | Unavailable | ViewUnavailable => RpcFailure::ManagementUnavailable,
        MissingDependency => RpcFailure::MissingDependency,
        DnsInvalidDomain | DnsInvalidName | DnsNameReserved | DnsInvalidService => {
            RpcFailure::InvalidArgument
        }
        DnsServiceLimit | DnsAliasLimit => RpcFailure::ResourceExhausted,
        DnsRootRequired => RpcFailure::PermissionDenied,
        DnsNameConflict | DnsAliasCycle => RpcFailure::Conflict,
        DnsNameAbsent => RpcFailure::NotFound,
        UnknownMember | UnknownRule => RpcFailure::NotFound,
        AlreadySubmitted
        | LegacyGroupForbidden
        | LegacyGroupsRequireMigration
        | NodeDefaultCannotRevert
        | StaleRule
        | MissingRuleParent
        | RuleRemoved
        | MemberRemoved
        | ClaimReleased
        | AlreadyRevoked
        | NotAncestor
        | PreviousMismatch
        | SnapshotConflict
        | StaleSnapshot
        | AuthorEquivocation
        | RootEquivocation
        | PathVersionConflict
        | FirewallVersionConflict
        | PeeringVersionConflict => RpcFailure::Conflict,
        InvalidProof | MemberDataDenied | AclDenied | ProofRequired | ProofSubjectMismatch
        | ProofDepthExceeded | ExpiredCapability | RevokedCapability | ScopeForbidden
        | ScopeEscalation | MaskEscalation | TermEscalation | Denied | AuthorIsolated
        | MissingPermission => RpcFailure::PermissionDenied,
    }
}

fn domain_category(failure: &Error) -> RpcFailure {
    match failure {
        Error::Label(reason) => match reason {
            bee_core::LabelError::StaleOrExpired => RpcFailure::Conflict,
            bee_core::LabelError::BadState => RpcFailure::Conflict,
            bee_core::LabelError::HopAuthNotInstalled => RpcFailure::Conflict,
            bee_core::LabelError::HopKeyMismatch => RpcFailure::Conflict,
            bee_core::LabelError::TrustedIngressForbidden => RpcFailure::PermissionDenied,
            bee_core::LabelError::IngressForbidden => RpcFailure::PermissionDenied,
            bee_core::LabelError::PeeringLabelInactive => RpcFailure::Conflict,
            bee_core::LabelError::LabelNotActive => RpcFailure::Conflict,
            bee_core::LabelError::LeaseExpired => RpcFailure::Conflict,
            bee_core::LabelError::NextHopDown => RpcFailure::Conflict,
            bee_core::LabelError::TtlExpired => RpcFailure::Conflict,
        },
        Error::Sequence(reason) => match reason {
            bee_core::SequenceError::StaleSequence => RpcFailure::Conflict,
            bee_core::SequenceError::SequenceConflict => RpcFailure::Conflict,
        },
        Error::Topology(reason) => match reason {
            bee_core::TopologyError::NetworkMismatch => RpcFailure::PermissionDenied,
            bee_core::TopologyError::IssuedInFuture => RpcFailure::Conflict,
            bee_core::TopologyError::TicketMismatch => RpcFailure::Conflict,
            bee_core::TopologyError::IdentityMismatch => RpcFailure::PermissionDenied,
            bee_core::TopologyError::RelayNotAuthorized => RpcFailure::PermissionDenied,
            bee_core::TopologyError::NodeQuota => RpcFailure::ResourceExhausted,
            bee_core::TopologyError::LinkQuota => RpcFailure::ResourceExhausted,
            bee_core::TopologyError::LinkOriginQuota => RpcFailure::ResourceExhausted,
            bee_core::TopologyError::CrossLinkQuota => RpcFailure::ResourceExhausted,
            bee_core::TopologyError::PeeringExpired => RpcFailure::Conflict,
            bee_core::TopologyError::CrossPeeringMismatch => RpcFailure::PermissionDenied,
        },
        Error::Rebind(reason) => match reason {
            bee_core::RebindError::Expired => RpcFailure::Conflict,
            bee_core::RebindError::ChallengeExpired => RpcFailure::Conflict,
            bee_core::RebindError::IdCollision => RpcFailure::Conflict,
            bee_core::RebindError::ContextConflict => RpcFailure::Conflict,
            bee_core::RebindError::ContextMismatch => RpcFailure::Conflict,
            bee_core::RebindError::ContextStale => RpcFailure::Conflict,
            bee_core::RebindError::AlreadyActive => RpcFailure::Conflict,
            bee_core::RebindError::Cooldown => RpcFailure::Conflict,
            bee_core::RebindError::PeerStillLive => RpcFailure::Conflict,
            bee_core::RebindError::NoChallenge => RpcFailure::Conflict,
            bee_core::RebindError::StaleGeneration => RpcFailure::StaleVersion,
            bee_core::RebindError::Capacity => RpcFailure::ResourceExhausted,
            bee_core::RebindError::PeerCapacity => RpcFailure::ResourceExhausted,
            bee_core::RebindError::ProbeLimit => RpcFailure::ResourceExhausted,
            bee_core::RebindError::ProbeCredit => RpcFailure::ResourceExhausted,
            bee_core::RebindError::PeerSeatCapacity => RpcFailure::ResourceExhausted,
            bee_core::RebindError::SeatCapacity => RpcFailure::ResourceExhausted,
            bee_core::RebindError::NativeContext => RpcFailure::PermissionDenied,
            bee_core::RebindError::NativeInterface => RpcFailure::PermissionDenied,
            bee_core::RebindError::UnknownCandidate => RpcFailure::NotFound,
        },
        Error::Session(reason) => match reason {
            bee_core::SessionError::ImmutableCapability => RpcFailure::Conflict,
            bee_core::SessionError::RekeyRequired => RpcFailure::Conflict,
            bee_core::SessionError::FragmentationNotNegotiated => RpcFailure::Unsupported,
            bee_core::SessionError::BenchNotNegotiated => RpcFailure::Unsupported,
            bee_core::SessionError::ReplayOrTooOld => RpcFailure::Conflict,
        },
        Error::ControlState(reason) => match reason {
            bee_core::ControlStateError::Ttl => RpcFailure::Conflict,
            bee_core::ControlStateError::ExpiredOrBadSequence => RpcFailure::Conflict,
            bee_core::ControlStateError::MessageIdCollision => RpcFailure::Conflict,
            bee_core::ControlStateError::TooLarge => RpcFailure::RequestTooLarge,
            bee_core::ControlStateError::BenchReadyMismatch => RpcFailure::Internal,
        },
        Error::Hint(reason) => match reason {
            bee_core::HintError::Expired => RpcFailure::Conflict,
            bee_core::HintError::TtlTooLong => RpcFailure::Conflict,
            bee_core::HintError::TooMany => RpcFailure::Conflict,
            bee_core::HintError::DirectoryFull => RpcFailure::ResourceExhausted,
            bee_core::HintError::NetworkMismatch => RpcFailure::Conflict,
        },
        Error::Ipam(reason) => match reason {
            bee_core::IpamError::ClaimConflict => RpcFailure::Conflict,
            bee_core::IpamError::StaticPinned => RpcFailure::Conflict,
            bee_core::IpamError::StaleGeneration => RpcFailure::StaleVersion,
            bee_core::IpamError::GenerationEquivocation => RpcFailure::Conflict,
            bee_core::IpamError::GuestLeaseMissing => RpcFailure::NotFound,
            bee_core::IpamError::GuestAllocator => RpcFailure::PermissionDenied,
            bee_core::IpamError::GuestIsMember => RpcFailure::Conflict,
            bee_core::IpamError::GuestPolicyDenied => RpcFailure::PermissionDenied,
            bee_core::IpamError::ClaimTerm => RpcFailure::PermissionDenied,
            bee_core::IpamError::GuestLeaseExceeded => RpcFailure::PermissionDenied,
            bee_core::IpamError::ClaimExpired => RpcFailure::Conflict,
            bee_core::IpamError::PreferredIpConflict => RpcFailure::Conflict,
            bee_core::IpamError::Attempts => RpcFailure::ResourceExhausted,
        },
        Error::Membership(reason) => match reason {
            bee_core::MembershipError::Full => RpcFailure::ResourceExhausted,
            bee_core::MembershipError::DuplicateFloor => RpcFailure::Conflict,
        },
        Error::ManagementState(reason) => match reason {
            bee_core::ManagementStateError::AuthorSequenceExhausted => {
                RpcFailure::ResourceExhausted
            }
            bee_core::ManagementStateError::HistoryOrder => RpcFailure::Conflict,
            bee_core::ManagementStateError::NotRootWriter => RpcFailure::PermissionDenied,
            bee_core::ManagementStateError::UnknownCapability => RpcFailure::NotFound,
            bee_core::ManagementStateError::TimeRegression => RpcFailure::Conflict,
            bee_core::ManagementStateError::UnknownPool => RpcFailure::NotFound,
            bee_core::ManagementStateError::RealmMismatch => RpcFailure::Conflict,
            bee_core::ManagementStateError::NotAMember => RpcFailure::PermissionDenied,
            bee_core::ManagementStateError::UnknownClaim => RpcFailure::NotFound,
            bee_core::ManagementStateError::NetworkMismatch => RpcFailure::PermissionDenied,
            bee_core::ManagementStateError::EpochMismatch => RpcFailure::Conflict,
            bee_core::ManagementStateError::IssuedInFuture => RpcFailure::Conflict,
            bee_core::ManagementStateError::Expired => RpcFailure::Conflict,
        },
        Error::Host(reason) => match reason {
            bee_core::HostError::CheckDeadline => RpcFailure::WaitTimeout,
            bee_core::HostError::NatDeadline => RpcFailure::WaitTimeout,
            bee_core::HostError::IpDeadline => RpcFailure::WaitTimeout,
            bee_core::HostError::OwnedIpTimeout => RpcFailure::WaitTimeout,
            bee_core::HostError::NamespaceChanged => RpcFailure::Conflict,
            bee_core::HostError::TunLost => RpcFailure::Conflict,
            bee_core::HostError::TunIndex => RpcFailure::Conflict,
            bee_core::HostError::TunName => RpcFailure::Conflict,
            bee_core::HostError::NatForeign => RpcFailure::Conflict,
            bee_core::HostError::CoexistRuleConflict => RpcFailure::Conflict,
            bee_core::HostError::PolicyRoutingUnconfigured => RpcFailure::Conflict,
            bee_core::HostError::PolicyTableConflict => RpcFailure::Conflict,
            bee_core::HostError::PolicyRuleConflict => RpcFailure::Conflict,
            bee_core::HostError::PolicyRuleLimit => RpcFailure::ResourceExhausted,
            bee_core::HostError::LinkRemoved => RpcFailure::Conflict,
            bee_core::HostError::LocalConflict => RpcFailure::Conflict,
            bee_core::HostError::RouteConflict => RpcFailure::Conflict,
            bee_core::HostError::OwnedRoutesVersionConflict => RpcFailure::Conflict,
            bee_core::HostError::ViewNotValidated => RpcFailure::Conflict,
            bee_core::HostError::ChildNetAdminRequired => RpcFailure::PermissionDenied,
            bee_core::HostError::CommandRefused => RpcFailure::PermissionDenied,
            bee_core::HostError::AddressUnplanned => RpcFailure::PermissionDenied,
            bee_core::HostError::RouteUnplanned => RpcFailure::PermissionDenied,
            bee_core::HostError::CheckBusy => RpcFailure::ResourceExhausted,
            bee_core::HostError::LinkOverrun => RpcFailure::ResourceExhausted,
            bee_core::HostError::CheckStopped => RpcFailure::Internal,
            bee_core::HostError::SnapshotMalformed => RpcFailure::Internal,
            bee_core::HostError::ForwardWrite => RpcFailure::Internal,
            bee_core::HostError::ForwardRestoreFailed => RpcFailure::Internal,
            bee_core::HostError::NatSnapshotMalformed => RpcFailure::Internal,
            bee_core::HostError::NatSpawn => RpcFailure::Internal,
            bee_core::HostError::NatStdin => RpcFailure::Internal,
            bee_core::HostError::NatList => RpcFailure::Internal,
            bee_core::HostError::NatWrite => RpcFailure::Internal,
            bee_core::HostError::NatDelete => RpcFailure::Internal,
            bee_core::HostError::LinkWatch => RpcFailure::Internal,
            bee_core::HostError::LinkTruncated => RpcFailure::Internal,
            bee_core::HostError::LinkMalformed => RpcFailure::Internal,
            bee_core::HostError::LinkError => RpcFailure::Internal,
            bee_core::HostError::NamespaceUnavailable => RpcFailure::Internal,
            bee_core::HostError::IpSpawn => RpcFailure::Internal,
            bee_core::HostError::IpWait => RpcFailure::Internal,
            bee_core::HostError::IpOutput => RpcFailure::Internal,
            bee_core::HostError::IpReap => RpcFailure::Internal,
            bee_core::HostError::IpRuleShow => RpcFailure::Internal,
            bee_core::HostError::IpRuleAdd => RpcFailure::Internal,
            bee_core::HostError::IpRuleDel => RpcFailure::Internal,
            bee_core::HostError::OwnedIpLinkUp => RpcFailure::Internal,
            bee_core::HostError::OwnedIpAddressAdd => RpcFailure::Internal,
            bee_core::HostError::OwnedIpAddressDel => RpcFailure::Internal,
            bee_core::HostError::OwnedIpRouteAdd => RpcFailure::Internal,
            bee_core::HostError::OwnedIpRouteDel => RpcFailure::Internal,
            bee_core::HostError::OwnedRoutesTooLarge => RpcFailure::ResourceExhausted,
            bee_core::HostError::HostRoutesVersionExhausted => RpcFailure::ResourceExhausted,
            bee_core::HostError::HostRoutesStaleVersion => RpcFailure::StaleVersion,
            bee_core::HostError::HostRoutesContextRequired => RpcFailure::Conflict,
            bee_core::HostError::GatewayRequiresHostMode => RpcFailure::Unsupported,
            bee_core::HostError::PlatformRoutesNotMaterialized => RpcFailure::Conflict,
            bee_core::HostError::HostTunDescriptorMismatch => RpcFailure::Conflict,
            bee_core::HostError::HostTunVnetMismatch => RpcFailure::Conflict,
            bee_core::HostError::TunNotOwned => RpcFailure::Conflict,
            bee_core::HostError::TunNamespaceMismatch => RpcFailure::Conflict,
            bee_core::HostError::TunDeviceClosed => RpcFailure::Conflict,
            bee_core::HostError::TunNamespaceNotHarnessChild => RpcFailure::PermissionDenied,
            bee_core::HostError::TunUserNamespaceMismatch => RpcFailure::Conflict,
            bee_core::HostError::TunNamespaceInodeMismatch => RpcFailure::Conflict,
            bee_core::HostError::TunShortWrite => RpcFailure::Internal,
            bee_core::HostError::OwnedUserNamespaceRequired => RpcFailure::PermissionDenied,
            bee_core::HostError::OwnedNamespaceThreadFailed => RpcFailure::Internal,
            bee_core::HostError::UnderlayRouteConflict => RpcFailure::Conflict,
            bee_core::HostError::EndpointsTooLarge => RpcFailure::ResourceExhausted,
            bee_core::HostError::RoutesTooLarge => RpcFailure::ResourceExhausted,
            bee_core::HostError::EndpointConflict => RpcFailure::Conflict,
            bee_core::HostError::RouteLimit => RpcFailure::ResourceExhausted,
            bee_core::HostError::NatLimit => RpcFailure::ResourceExhausted,
            bee_core::HostError::ForwardLimit => RpcFailure::Conflict,
            bee_core::HostError::AddressLimit => RpcFailure::ResourceExhausted,
            bee_core::HostError::EndpointLimit => RpcFailure::ResourceExhausted,
            bee_core::HostError::GuestOwnedNetworkCommandFailed => RpcFailure::Internal,
            bee_core::HostError::GuestOwnedNetworkCommandTimeout => RpcFailure::WaitTimeout,
            bee_core::HostError::GuestTunLost => RpcFailure::Conflict,
            bee_core::HostError::HostConfigSymlink => RpcFailure::PermissionDenied,
            bee_core::HostError::HostConfigDirectory => RpcFailure::PermissionDenied,
            bee_core::HostError::HostConfigNotFile => RpcFailure::PermissionDenied,
            bee_core::HostError::HostConfigOwner => RpcFailure::PermissionDenied,
            bee_core::HostError::HostConfigMode => RpcFailure::PermissionDenied,
            bee_core::HostError::HostConfigOpen => RpcFailure::Internal,
            bee_core::HostError::HostExecutableSymlink => RpcFailure::PermissionDenied,
            bee_core::HostError::HostExecutableDirectory => RpcFailure::PermissionDenied,
            bee_core::HostError::HostExecutableNotFile => RpcFailure::PermissionDenied,
            bee_core::HostError::HostExecutableOwner => RpcFailure::PermissionDenied,
            bee_core::HostError::HostExecutableMode => RpcFailure::PermissionDenied,
            bee_core::HostError::HostExecutableOpen => RpcFailure::Internal,
        },
        Error::Store(reason) => match reason {
            bee_core::StoreError::ManagementBindingConflict => RpcFailure::Conflict,
            bee_core::StoreError::ManagementContext => RpcFailure::Conflict,
            bee_core::StoreError::ManagementExists => RpcFailure::Conflict,
            bee_core::StoreError::ManagementLocked => RpcFailure::Conflict,
            bee_core::StoreError::GuestBudgetContext => RpcFailure::Conflict,
            bee_core::StoreError::GuestBudgetExists => RpcFailure::Conflict,
            bee_core::StoreError::GuestBudgetLocked => RpcFailure::Conflict,
            bee_core::StoreError::GuestBudgetLimitMismatch => RpcFailure::Conflict,
            bee_core::StoreError::IpamContext => RpcFailure::Conflict,
            bee_core::StoreError::IpamExists => RpcFailure::Conflict,
            bee_core::StoreError::IpamLocked => RpcFailure::Conflict,
            bee_core::StoreError::ManagementRecoveryRequired => RpcFailure::ManagementUnavailable,
            bee_core::StoreError::ManagementCorrupt => RpcFailure::ManagementUnavailable,
            bee_core::StoreError::ManagementBindingInvalid => RpcFailure::ManagementUnavailable,
            bee_core::StoreError::GuestBudgetCorrupt => RpcFailure::ManagementUnavailable,
            bee_core::StoreError::GuestBudgetRecoveryRequired => RpcFailure::ManagementUnavailable,
            bee_core::StoreError::IpamRecoveryRequired => RpcFailure::ManagementUnavailable,
            bee_core::StoreError::IpamPoisoned => RpcFailure::ManagementUnavailable,
            bee_core::StoreError::IpamCorrupt => RpcFailure::ManagementUnavailable,
            bee_core::StoreError::ManagementFormatIncompatible => RpcFailure::Unsupported,
            bee_core::StoreError::GuestBudgetFormatIncompatible => RpcFailure::Unsupported,
            bee_core::StoreError::IpamFormatIncompatible => RpcFailure::Unsupported,
            bee_core::StoreError::ManagementRequired => RpcFailure::MissingDependency,
            bee_core::StoreError::GuestBudgetRequired => RpcFailure::MissingDependency,
            bee_core::StoreError::IpamStateRequired => RpcFailure::MissingDependency,
            bee_core::StoreError::ManagementGenerationExhausted => RpcFailure::ResourceExhausted,
            bee_core::StoreError::GuestBudgetGenerationExhausted => RpcFailure::ResourceExhausted,
            bee_core::StoreError::GuestBudgetTombstonesFull => RpcFailure::ResourceExhausted,
            bee_core::StoreError::GuestBudgetOverflow => RpcFailure::ResourceExhausted,
            bee_core::StoreError::IpamGenerationExhausted => RpcFailure::ResourceExhausted,
            bee_core::StoreError::ManagementImageTooLarge => RpcFailure::RequestTooLarge,
            bee_core::StoreError::IpamImageTooLarge => RpcFailure::RequestTooLarge,
            bee_core::StoreError::UnsafeManagement => RpcFailure::PermissionDenied,
            bee_core::StoreError::UnsafeGuestBudget => RpcFailure::PermissionDenied,
            bee_core::StoreError::UnsafeIpam => RpcFailure::PermissionDenied,
            bee_core::StoreError::GuestBudgetRetired => RpcFailure::PermissionDenied,
            bee_core::StoreError::BadStore => RpcFailure::ManagementUnavailable,
            bee_core::StoreError::BadStoreMagic => RpcFailure::ManagementUnavailable,
            bee_core::StoreError::BadStoreSchema => RpcFailure::ManagementUnavailable,
            bee_core::StoreError::ManagementStoreContext => RpcFailure::Conflict,
            bee_core::StoreError::FloorRegression => RpcFailure::Conflict,
            bee_core::StoreError::RouteFloorStoreCorrupt => RpcFailure::ManagementUnavailable,
            bee_core::StoreError::ServiceStateCorrupt => RpcFailure::ManagementUnavailable,
            bee_core::StoreError::ServiceStateFull => RpcFailure::ResourceExhausted,
            bee_core::StoreError::ServiceStateExists => RpcFailure::Conflict,
            bee_core::StoreError::ServiceStateRequired => RpcFailure::MissingDependency,
            bee_core::StoreError::ServiceStateLocked => RpcFailure::Conflict,
            bee_core::StoreError::UnsafeServiceState => RpcFailure::PermissionDenied,
            bee_core::StoreError::ServiceStateFormatIncompatible => RpcFailure::Unsupported,
            bee_core::StoreError::ServiceStateContext => RpcFailure::Conflict,
            bee_core::StoreError::ServiceStateFactDropped => RpcFailure::Conflict,
            bee_core::StoreError::ServiceStateExpiredCleared => RpcFailure::Conflict,
            bee_core::StoreError::ServiceStateHistoricalCleared => RpcFailure::Conflict,
            bee_core::StoreError::ServiceStateUnavailableSticky => {
                RpcFailure::ManagementUnavailable
            }
            bee_core::StoreError::ServiceStateGenerationExhausted => RpcFailure::ResourceExhausted,
            bee_core::StoreError::SequenceJournalCorrupt => RpcFailure::ManagementUnavailable,
            bee_core::StoreError::SequenceJournalRequired => RpcFailure::MissingDependency,
            bee_core::StoreError::SequenceJournalLocked => RpcFailure::Conflict,
            bee_core::StoreError::UnsafeSequenceJournal => RpcFailure::PermissionDenied,
            bee_core::StoreError::SequenceJournalFormatIncompatible => RpcFailure::Unsupported,
            bee_core::StoreError::MemberStateFormatIncompatible => RpcFailure::Unsupported,
            bee_core::StoreError::SequenceJournalContext => RpcFailure::Conflict,
            bee_core::StoreError::SequenceJournalPoisoned => RpcFailure::ManagementUnavailable,
            bee_core::StoreError::SequenceExhausted => RpcFailure::ResourceExhausted,
            bee_core::StoreError::AuthorizationStoreCorrupt => RpcFailure::ManagementUnavailable,
            bee_core::StoreError::AuthorizationStoreRequired => RpcFailure::MissingDependency,
            bee_core::StoreError::AuthorizationStoreLocked => RpcFailure::Conflict,
            bee_core::StoreError::UnsafeAuthorizationStore => RpcFailure::PermissionDenied,
            bee_core::StoreError::AuthorizationStoreFormatIncompatible => RpcFailure::Unsupported,
            bee_core::StoreError::AuthorizationStoreContext => RpcFailure::Conflict,
            bee_core::StoreError::AuthorizationGenerationExhausted => RpcFailure::ResourceExhausted,
            bee_core::StoreError::DiscoverySecretUnpublished => RpcFailure::ManagementUnavailable,
            bee_core::StoreError::CorruptDiscoverySeeds => RpcFailure::ManagementUnavailable,
            bee_core::StoreError::DiscoverySeedsContext => RpcFailure::Conflict,
            bee_core::StoreError::DiscoverySecretLocked => RpcFailure::Conflict,
            bee_core::StoreError::UnsafeDiscoverySecretFile => RpcFailure::PermissionDenied,
            bee_core::StoreError::UnsafeDiscoverySecretDir => RpcFailure::PermissionDenied,
            bee_core::StoreError::BadDiscoverySecretLength => RpcFailure::ManagementUnavailable,
            bee_core::StoreError::BadDiscoverySecretMagic => RpcFailure::ManagementUnavailable,
            bee_core::StoreError::CorruptDiscoverySecret => RpcFailure::ManagementUnavailable,
            bee_core::StoreError::DiscoverySecretNetwork => RpcFailure::Conflict,
            bee_core::StoreError::IdentityFileLocked => RpcFailure::Conflict,
            bee_core::StoreError::BadIdentityLength => RpcFailure::ManagementUnavailable,
        },
        Error::Transport(reason) => match reason {
            bee_core::TransportError::PartialDatagram => RpcFailure::Internal,
            bee_core::TransportError::PeeringMtuUnsupported => RpcFailure::Unsupported,
            bee_core::TransportError::PeeringMtuExceeded => RpcFailure::Conflict,
            bee_core::TransportError::PathMtuExceeded => RpcFailure::Conflict,
            bee_core::TransportError::MtuTooSmall => RpcFailure::Conflict,
            bee_core::TransportError::AggregateMtuUnsupported => RpcFailure::Unsupported,
            bee_core::TransportError::NativeConnectionLimited => RpcFailure::ResourceExhausted,
            bee_core::TransportError::NativeRateLimited => RpcFailure::RateLimited,
            bee_core::TransportError::PolicyRateLimited => RpcFailure::RateLimited,
            bee_core::TransportError::PolicyDatagramDenied => RpcFailure::PermissionDenied,
            bee_core::TransportError::PolicyClosed => RpcFailure::Conflict,
            bee_core::TransportError::PolicyPoisoned => RpcFailure::Internal,
            bee_core::TransportError::PolicyWriteOverflow => RpcFailure::Internal,
            bee_core::TransportError::AmplificationLimited => RpcFailure::ResourceExhausted,
            bee_core::TransportError::InboxLimited => RpcFailure::ResourceExhausted,
            bee_core::TransportError::OutputLimited => RpcFailure::RateLimited,
            bee_core::TransportError::TcpLimited => RpcFailure::ResourceExhausted,
            bee_core::TransportError::NeighborLimited => RpcFailure::ResourceExhausted,
            bee_core::TransportError::EndpointLimited => RpcFailure::ResourceExhausted,
            bee_core::TransportError::MtuStateLimited => RpcFailure::ResourceExhausted,
            bee_core::TransportError::StunLimited => RpcFailure::ResourceExhausted,
            bee_core::TransportError::PathLimited => RpcFailure::ResourceExhausted,
            bee_core::TransportError::PendingLimited => RpcFailure::ResourceExhausted,
            bee_core::TransportError::RebindEndpointCapacity => RpcFailure::ResourceExhausted,
            bee_core::TransportError::PmtuNotNegotiated => RpcFailure::Conflict,
            bee_core::TransportError::PmtuPlatformDisabled => RpcFailure::Unsupported,
            bee_core::TransportError::PmtuContext => RpcFailure::Conflict,
            bee_core::TransportError::PmtuUnsolicitedAck => RpcFailure::Conflict,
            bee_core::TransportError::PmtuReadyRequiresNeighbor => RpcFailure::Conflict,
            bee_core::TransportError::PathMtuCapacity => RpcFailure::Conflict,
            bee_core::TransportError::EmptyPacketization => RpcFailure::Internal,
            bee_core::TransportError::BadEgressLimit => RpcFailure::InvalidArgument,
            bee_core::TransportError::BadEgressRelayLimit => RpcFailure::InvalidArgument,
            bee_core::TransportError::EgressDisabled => RpcFailure::Unsupported,
            bee_core::TransportError::BadEgressReservation => RpcFailure::InvalidArgument,
            bee_core::TransportError::EgressRelayDisabled => RpcFailure::Unsupported,
            bee_core::TransportError::EgressReservationConflict => RpcFailure::Conflict,
            bee_core::TransportError::EgressBudgetExceeded => RpcFailure::ResourceExhausted,
            bee_core::TransportError::EgressReservationLimited => RpcFailure::ResourceExhausted,
            bee_core::TransportError::EgressQueueFull => RpcFailure::ResourceExhausted,
            bee_core::TransportError::EgressOwnerQueueFull => RpcFailure::ResourceExhausted,
            bee_core::TransportError::EgressQueueOwnerLimited => RpcFailure::ResourceExhausted,
            bee_core::TransportError::EgressUnsupportedBackend => RpcFailure::Unsupported,
            bee_core::TransportError::EgressUnsupportedDirectData => RpcFailure::Unsupported,
            bee_core::TransportError::EgressUdpOnly => RpcFailure::Unsupported,
            bee_core::TransportError::EgressBatchUnsupported => RpcFailure::Unsupported,
            bee_core::TransportError::EgressPolicyChanged => RpcFailure::Conflict,
            bee_core::TransportError::EgressPathChanged => RpcFailure::Conflict,
            bee_core::TransportError::EgressContextMismatch => RpcFailure::InvalidArgument,
        },
        Error::Access(reason) => match reason {
            bee_core::AccessError::RelayDenied => RpcFailure::PermissionDenied,
            bee_core::AccessError::ManagementRelayDenied => RpcFailure::PermissionDenied,
            bee_core::AccessError::DcoRelayDenied => RpcFailure::PermissionDenied,
        },
        Error::Dht(reason) => match reason {
            bee_core::DhtError::AnnounceGuardRequired => RpcFailure::Conflict,
            bee_core::DhtError::AnnounceNotPermitted => RpcFailure::PermissionDenied,
            bee_core::DhtError::BootstrapUnresolved => RpcFailure::NotFound,
            bee_core::DhtError::BuildFailed { .. } => RpcFailure::Internal,
            bee_core::DhtError::Busy => RpcFailure::Conflict,
            bee_core::DhtError::Cancelled => RpcFailure::Conflict,
            bee_core::DhtError::Closed => RpcFailure::Conflict,
            bee_core::DhtError::CloseTimeout => RpcFailure::WaitTimeout,
            bee_core::DhtError::LocalAddressNotPermitted => RpcFailure::PermissionDenied,
            bee_core::DhtError::MeshAddressNotPermitted => RpcFailure::PermissionDenied,
            bee_core::DhtError::MeshPortRefused => RpcFailure::Conflict,
            bee_core::DhtError::NativeIoFailed => RpcFailure::Internal,
            bee_core::DhtError::NativeIoRetry => RpcFailure::Conflict,
            bee_core::DhtError::PutBusy => RpcFailure::Conflict,
            bee_core::DhtError::PutCancelled => RpcFailure::Conflict,
            bee_core::DhtError::PutConcurrency => RpcFailure::ResourceExhausted,
            bee_core::DhtError::PutErrorResponse => RpcFailure::Internal,
            bee_core::DhtError::PutNoClosest => RpcFailure::NotFound,
            bee_core::DhtError::PutTimeout => RpcFailure::WaitTimeout,
            bee_core::DhtError::WanMismatch => RpcFailure::Conflict,
            bee_core::DhtError::WanUnknown => RpcFailure::Conflict,
        },
        Error::Discovery(reason) => match reason {
            bee_core::DiscoveryError::AlreadyActive => RpcFailure::Conflict,
            bee_core::DiscoveryError::CrossPeer => RpcFailure::Conflict,
            bee_core::DiscoveryError::NeighborUnsupported => RpcFailure::Unsupported,
            bee_core::DiscoveryError::Unsupported => RpcFailure::Unsupported,
            bee_core::DiscoveryError::CleanupPending => RpcFailure::Conflict,
            bee_core::DiscoveryError::CloseFailed => RpcFailure::Internal,
            bee_core::DiscoveryError::CloseTimeout => RpcFailure::WaitTimeout,
            bee_core::DiscoveryError::Disabled => RpcFailure::Conflict,
            bee_core::DiscoveryError::QueueFull => RpcFailure::ResourceExhausted,
            bee_core::DiscoveryError::TestCyclePending => RpcFailure::Conflict,
            bee_core::DiscoveryError::TestIdExhausted => RpcFailure::ResourceExhausted,
            bee_core::DiscoveryError::WaitNoTimer => RpcFailure::Internal,
            bee_core::DiscoveryError::WorkerGone => RpcFailure::Conflict,
            bee_core::DiscoveryError::WorkerJoinFailed => RpcFailure::Internal,
        },
        Error::PortMapping(reason) => match reason {
            bee_core::PortMappingError::AlreadyActive => RpcFailure::Conflict,
            bee_core::PortMappingError::AmbiguousInterface => RpcFailure::Conflict,
            bee_core::PortMappingError::BindingMismatch => RpcFailure::Conflict,
            bee_core::PortMappingError::CleanupPending => RpcFailure::Conflict,
            bee_core::PortMappingError::ClientFailed { .. } => RpcFailure::Internal,
            bee_core::PortMappingError::GenerationExhausted => RpcFailure::ResourceExhausted,
            bee_core::PortMappingError::NoGateway => RpcFailure::NotFound,
            bee_core::PortMappingError::NoInterface => RpcFailure::NotFound,
            bee_core::PortMappingError::NoRuntime => RpcFailure::Conflict,
            bee_core::PortMappingError::ObservationFailed => RpcFailure::Internal,
            bee_core::PortMappingError::PolicyPending => RpcFailure::Conflict,
            bee_core::PortMappingError::PolicyUnavailable => RpcFailure::Conflict,
            bee_core::PortMappingError::PolicyUnknown => RpcFailure::Conflict,
            bee_core::PortMappingError::RequiresHopAuth => RpcFailure::Unsupported,
            bee_core::PortMappingError::ShutdownFailed => RpcFailure::Internal,
            bee_core::PortMappingError::SocketAmbiguous => RpcFailure::Conflict,
            bee_core::PortMappingError::TcpOnlyUnsupported => RpcFailure::Unsupported,
        },
        Error::Punch(reason) => match reason {
            bee_core::PunchError::NoPair => RpcFailure::Conflict,
            bee_core::PunchError::Cancelled => RpcFailure::Conflict,
            bee_core::PunchError::Conflict => RpcFailure::Conflict,
            bee_core::PunchError::DriftChallengeMismatch => RpcFailure::Conflict,
            bee_core::PunchError::DriftChallengeUnexpected => RpcFailure::Conflict,
            bee_core::PunchError::DriftChallengeUnverifiable => RpcFailure::Conflict,
            bee_core::PunchError::Expired => RpcFailure::Conflict,
            bee_core::PunchError::NoAnnouncement => RpcFailure::Conflict,
            bee_core::PunchError::NoPublication => RpcFailure::Conflict,
            bee_core::PunchError::RelayLimited => RpcFailure::ResourceExhausted,
            bee_core::PunchError::RequiresAuthenticatedIngress => RpcFailure::PermissionDenied,
            bee_core::PunchError::ResourceLimited => RpcFailure::ResourceExhausted,
            bee_core::PunchError::UdpOnly => RpcFailure::Unsupported,
            bee_core::PunchError::UnannouncedEndpoint => RpcFailure::Conflict,
            bee_core::PunchError::Unsolicited => RpcFailure::Conflict,
        },
        Error::Guest(reason) => match reason {
            bee_core::GuestError::ConsentBindingMismatch => RpcFailure::Conflict,
            bee_core::GuestError::ConsentHasMemberTicket => RpcFailure::Conflict,
            bee_core::GuestError::ConsentRevisionConflictOrStale => RpcFailure::Conflict,
            bee_core::GuestError::ConsentScopeMismatch => RpcFailure::Conflict,
            bee_core::GuestError::ConsentSequenceRegression => RpcFailure::Conflict,
            bee_core::GuestError::AddressContext => RpcFailure::Conflict,
            bee_core::GuestError::AdmissionPlacement => RpcFailure::Conflict,
            bee_core::GuestError::AdmissionRequired => RpcFailure::Conflict,
            bee_core::GuestError::CapClosed => RpcFailure::Conflict,
            bee_core::GuestError::ChannelBindingMismatch => RpcFailure::Conflict,
            bee_core::GuestError::CommandNotAllowed => RpcFailure::Conflict,
            bee_core::GuestError::ConnectWorkerFailed => RpcFailure::Internal,
            bee_core::GuestError::ConsentPlacement => RpcFailure::Conflict,
            bee_core::GuestError::ContextExpired => RpcFailure::Conflict,
            bee_core::GuestError::ContextManagementStale => RpcFailure::Conflict,
            bee_core::GuestError::ContextStale => RpcFailure::Conflict,
            bee_core::GuestError::ControlContext => RpcFailure::Conflict,
            bee_core::GuestError::ControlNotAllowed => RpcFailure::Conflict,
            bee_core::GuestError::ControlPeer => RpcFailure::Conflict,
            bee_core::GuestError::CredentialDeadline => RpcFailure::WaitTimeout,
            bee_core::GuestError::CredentialDone => RpcFailure::Conflict,
            bee_core::GuestError::CredentialExpired => RpcFailure::Conflict,
            bee_core::GuestError::CredentialNoAddresses => RpcFailure::Conflict,
            bee_core::GuestError::CredentialPinScope => RpcFailure::Conflict,
            bee_core::GuestError::CredentialPipelined => RpcFailure::Conflict,
            bee_core::GuestError::CredentialRollback => RpcFailure::Conflict,
            bee_core::GuestError::CredentialScope => RpcFailure::Conflict,
            bee_core::GuestError::CredentialUnavailable => RpcFailure::Internal,
            bee_core::GuestError::ExactNativeSourceRequired => RpcFailure::Conflict,
            bee_core::GuestError::ExplicitLocalMappingRequired => RpcFailure::Conflict,
            bee_core::GuestError::FrameNotAllowed => RpcFailure::Conflict,
            bee_core::GuestError::GrantBinding => RpcFailure::Conflict,
            bee_core::GuestError::GrantOrCapConflict => RpcFailure::Conflict,
            bee_core::GuestError::HandshakeDeadline => RpcFailure::WaitTimeout,
            bee_core::GuestError::HostClosed => RpcFailure::Conflict,
            bee_core::GuestError::HostRequiresHostMode => RpcFailure::Unsupported,
            bee_core::GuestError::HostUnavailable => RpcFailure::Internal,
            bee_core::GuestError::IdRevoked => RpcFailure::PermissionDenied,
            bee_core::GuestError::InitialContext => RpcFailure::Conflict,
            bee_core::GuestError::InitialDeadline => RpcFailure::WaitTimeout,
            bee_core::GuestError::InitialPipelined => RpcFailure::Conflict,
            bee_core::GuestError::IssuerNotCurrent => RpcFailure::Conflict,
            bee_core::GuestError::IssuerNotCurrentMember => RpcFailure::Conflict,
            bee_core::GuestError::LabelBinding => RpcFailure::Conflict,
            bee_core::GuestError::LeafAddress => RpcFailure::Conflict,
            bee_core::GuestError::LeafAddressCollision => RpcFailure::Conflict,
            bee_core::GuestError::LeafAddressPending => RpcFailure::Conflict,
            bee_core::GuestError::LeafBinding => RpcFailure::Conflict,
            bee_core::GuestError::LeafCap => RpcFailure::Conflict,
            bee_core::GuestError::LeafQuota => RpcFailure::ResourceExhausted,
            bee_core::GuestError::LinkAcceptRefused => RpcFailure::Conflict,
            bee_core::GuestError::LinkAdmissionBinding => RpcFailure::Conflict,
            bee_core::GuestError::LinkBindingLost => RpcFailure::Conflict,
            bee_core::GuestError::LinkChangedAdmission => RpcFailure::Conflict,
            bee_core::GuestError::LinkClockRollback => RpcFailure::Conflict,
            bee_core::GuestError::LinkClosed => RpcFailure::Conflict,
            bee_core::GuestError::LinkCommitBinding => RpcFailure::Conflict,
            bee_core::GuestError::LinkCommitPhase => RpcFailure::Conflict,
            bee_core::GuestError::LinkConsentBinding => RpcFailure::Conflict,
            bee_core::GuestError::LinkConsentRequired => RpcFailure::Conflict,
            bee_core::GuestError::LinkContextBinding => RpcFailure::Conflict,
            bee_core::GuestError::LinkControlNotAllowed => RpcFailure::Conflict,
            bee_core::GuestError::LinkControlPhase => RpcFailure::Conflict,
            bee_core::GuestError::LinkGrantBinding => RpcFailure::Conflict,
            bee_core::GuestError::LinkHandshakeIdReuse => RpcFailure::Conflict,
            bee_core::GuestError::LinkInitiatorPhase => RpcFailure::Conflict,
            bee_core::GuestError::LinkLeaseExpired => RpcFailure::Conflict,
            bee_core::GuestError::LinkLocalIdentity => RpcFailure::Conflict,
            bee_core::GuestError::LinkOfferBinding => RpcFailure::Conflict,
            bee_core::GuestError::LinkOfferPhase => RpcFailure::Conflict,
            bee_core::GuestError::LinkOutgoingLimit => RpcFailure::ResourceExhausted,
            bee_core::GuestError::LinkPathCollision => RpcFailure::Conflict,
            bee_core::GuestError::LinkPathExists => RpcFailure::Conflict,
            bee_core::GuestError::LinkPathReadyBinding => RpcFailure::Conflict,
            bee_core::GuestError::LinkPathReadyPhase => RpcFailure::Conflict,
            bee_core::GuestError::LinkReadyBinding => RpcFailure::Conflict,
            bee_core::GuestError::LinkReadyPhase => RpcFailure::Conflict,
            bee_core::GuestError::LinkRefreshBinding => RpcFailure::Conflict,
            bee_core::GuestError::LinkRefreshPhase => RpcFailure::Conflict,
            bee_core::GuestError::LinkReleaseBinding => RpcFailure::Conflict,
            bee_core::GuestError::LinkRequestBinding => RpcFailure::Conflict,
            bee_core::GuestError::LinkRetryPhase => RpcFailure::Conflict,
            bee_core::GuestError::LinkSignalAttachment => RpcFailure::Conflict,
            bee_core::GuestError::LinkSignalPhase => RpcFailure::Conflict,
            bee_core::GuestError::LocalConsentRequired => RpcFailure::Conflict,
            bee_core::GuestError::LocalIdentityMismatch => RpcFailure::PermissionDenied,
            bee_core::GuestError::LocalServiceRequired => RpcFailure::Conflict,
            bee_core::GuestError::ManagedAddressHint => RpcFailure::Conflict,
            bee_core::GuestError::ManagementRequired => RpcFailure::Conflict,
            bee_core::GuestError::MappingChanged => RpcFailure::Conflict,
            bee_core::GuestError::MappingCollision => RpcFailure::Conflict,
            bee_core::GuestError::MemberDeadlineMissing => RpcFailure::WaitTimeout,
            bee_core::GuestError::MemberProofRequired => RpcFailure::Conflict,
            bee_core::GuestError::NativeContextMismatch => RpcFailure::Conflict,
            bee_core::GuestError::PolicyDeadlineMissing => RpcFailure::WaitTimeout,
            bee_core::GuestError::PolicyNetworkMismatch => RpcFailure::Conflict,
            bee_core::GuestError::PolicyRecordMissing => RpcFailure::Conflict,
            bee_core::GuestError::RateShareChanged => RpcFailure::Conflict,
            bee_core::GuestError::SequenceInitializeMismatch => RpcFailure::Conflict,
            bee_core::GuestError::SequenceRequiredOrExists => RpcFailure::Conflict,
            bee_core::GuestError::UnrelatedMemberDisclosure => RpcFailure::PermissionDenied,
            bee_core::GuestError::UnrelatedPolicyDisclosure => RpcFailure::PermissionDenied,
            // 访客对象的结构校验：请求体本身不合法。
            bee_core::GuestError::Decode(_)
            | bee_core::GuestError::NotGuestObject
            | bee_core::GuestError::NotGuestRevocation
            | bee_core::GuestError::ConsentDirection
            | bee_core::GuestError::RestoreMalformed
            | bee_core::GuestError::MemberProofInvalid => RpcFailure::InvalidArgument,
        },
        Error::Service(reason) => match reason {
            bee_core::ServiceError::Decode(_) => RpcFailure::InvalidArgument,
            bee_core::ServiceError::ExposureAdminDenied => RpcFailure::PermissionDenied,
            bee_core::ServiceError::ExposureDisabled => RpcFailure::Conflict,
            bee_core::ServiceError::ExposureListenConflict => RpcFailure::Conflict,
            bee_core::ServiceError::ExposureNativeContextMismatch => RpcFailure::Conflict,
            bee_core::ServiceError::ExposureNoBackend => RpcFailure::Conflict,
            bee_core::ServiceError::ExposurePolicyNotCurrent => RpcFailure::Conflict,
            bee_core::ServiceError::ExposureRequiresHostMode => RpcFailure::Unsupported,
            bee_core::ServiceError::ExposureResourceOrDuplicate => RpcFailure::Conflict,
            bee_core::ServiceError::InstanceDefinitionUnknown => RpcFailure::NotFound,
            bee_core::ServiceError::InstanceTargetMismatch => RpcFailure::Conflict,
            bee_core::ServiceError::PolicyIdConflict => RpcFailure::Conflict,
            bee_core::ServiceError::PolicyIssuedOutsideMembership => RpcFailure::Conflict,
            bee_core::ServiceError::PolicyIssuerNotCurrentMember => RpcFailure::Conflict,
            bee_core::ServiceError::PolicyRestoreCapacity => RpcFailure::ResourceExhausted,
            bee_core::ServiceError::RegistryMemberProofRequired => RpcFailure::Conflict,
            bee_core::ServiceError::RegistryRestoreCapacity => RpcFailure::ResourceExhausted,
            bee_core::ServiceError::Revoked => RpcFailure::PermissionDenied,
            bee_core::ServiceError::ServiceCommandNotAllowed => RpcFailure::Conflict,
            bee_core::ServiceError::ServiceExposureRealNetworkPermitRequired => {
                RpcFailure::Conflict
            }
            bee_core::ServiceError::ServiceGuestRealNetworkPermitRequired => RpcFailure::Conflict,
            bee_core::ServiceError::ServiceMemberProofRequired => RpcFailure::Conflict,
            // 服务对象的结构校验：请求体本身不合法。
            bee_core::ServiceError::NotRegistryObject
            | bee_core::ServiceError::NotRegistryRevocation
            | bee_core::ServiceError::IssuedOutsideMembership
            | bee_core::ServiceError::StaleSequence
            | bee_core::ServiceError::InstanceDefinitionInvalid
            | bee_core::ServiceError::RestoreMalformed
            | bee_core::ServiceError::RestoreProof
            | bee_core::ServiceError::RestoreFloor => RpcFailure::InvalidArgument,
            bee_core::ServiceError::PolicyHistoricalMemberProof
            | bee_core::ServiceError::PolicyHistoricalParentNotRequested
            | bee_core::ServiceError::PolicyRestoreMalformed => RpcFailure::Conflict,
        },
        Error::ServiceRuntime(reason) => match reason {
            bee_core::ServiceRuntimeError::StartupTimeout => RpcFailure::WaitTimeout,
            bee_core::ServiceRuntimeError::ListenerStopped => RpcFailure::Conflict,
            bee_core::ServiceRuntimeError::MemberRestoreRequired => RpcFailure::Conflict,
            bee_core::ServiceRuntimeError::NativeCapabilityClosed => RpcFailure::Unsupported,
            bee_core::ServiceRuntimeError::OutputBackpressure => RpcFailure::Conflict,
            bee_core::ServiceRuntimeError::OutputClosed => RpcFailure::Conflict,
            bee_core::ServiceRuntimeError::OutputFlushTimeout => RpcFailure::WaitTimeout,
            bee_core::ServiceRuntimeError::ProxyCleanupFailed => RpcFailure::Internal,
            bee_core::ServiceRuntimeError::ProxyRequiresHostMode => RpcFailure::Unsupported,
            bee_core::ServiceRuntimeError::CommitWorkerPanic { .. } => RpcFailure::Internal,
        },
        Error::Path(reason) => match reason {
            bee_core::PathError::AggregateNotConfigured => RpcFailure::Conflict,
            bee_core::PathError::AggregatePacketSizeRequired => RpcFailure::InvalidArgument,
            bee_core::PathError::AggregateSessionExclusive => RpcFailure::Conflict,
            bee_core::PathError::DestinationReady => RpcFailure::Conflict,
            bee_core::PathError::Expired => RpcFailure::Conflict,
            bee_core::PathError::FlowResourceLimited => RpcFailure::ResourceExhausted,
            bee_core::PathError::ImmutablePath => RpcFailure::Conflict,
            bee_core::PathError::LeaseMismatch => RpcFailure::Conflict,
            bee_core::PathError::NativeNetworkDenied => RpcFailure::PermissionDenied,
            bee_core::PathError::NetworkDenied => RpcFailure::PermissionDenied,
            bee_core::PathError::NotOnPath => RpcFailure::Conflict,
            bee_core::PathError::NotSource => RpcFailure::Conflict,
            bee_core::PathError::NotSourceRequest => RpcFailure::Conflict,
            bee_core::PathError::NoEgressMode => RpcFailure::Conflict,
            bee_core::PathError::NoLabel => RpcFailure::Conflict,
            bee_core::PathError::NoNeighbor => RpcFailure::Conflict,
            bee_core::PathError::NoPath => RpcFailure::Conflict,
            bee_core::PathError::NoSessionEpoch => RpcFailure::Conflict,
            bee_core::PathError::NoValidatedPath => RpcFailure::Conflict,
            bee_core::PathError::OfferChanged => RpcFailure::Conflict,
            bee_core::PathError::OfferModeChanged => RpcFailure::Conflict,
            bee_core::PathError::PathClockRequired => RpcFailure::Conflict,
            bee_core::PathError::PathDead => RpcFailure::Conflict,
            bee_core::PathError::PathNotActive => RpcFailure::Conflict,
            bee_core::PathError::PolicyNoDirectPath => RpcFailure::Conflict,
            bee_core::PathError::PolicyNoRelayPath => RpcFailure::Conflict,
            bee_core::PathError::ResourceLimited => RpcFailure::ResourceExhausted,
            bee_core::PathError::SourcePathLimit => RpcFailure::ResourceExhausted,
            bee_core::PathError::SourceReflected => RpcFailure::Conflict,
            bee_core::PathError::StaleGeneration => RpcFailure::Conflict,
            bee_core::PathError::StaleHopEpoch => RpcFailure::Conflict,
            bee_core::PathError::StalePathRequest => RpcFailure::Conflict,
            bee_core::PathError::StaleReadyView => RpcFailure::Conflict,
            bee_core::PathError::UnsupportedPathMessage => RpcFailure::Unsupported,
            bee_core::PathError::PolicyConflict => RpcFailure::Conflict,
            bee_core::PathError::PolicyFamilyDenied => RpcFailure::PermissionDenied,
            bee_core::PathError::PolicyDirectOnly => RpcFailure::Conflict,
            bee_core::PathError::NoSession => RpcFailure::Conflict,
            bee_core::PathError::UnknownEndpoint => RpcFailure::Conflict,
            bee_core::PathError::SocketFamilyMismatch => RpcFailure::Conflict,
            bee_core::PathError::InvalidCapacity => RpcFailure::InvalidArgument,
        },
        Error::Multicast(reason) => match reason {
            bee_core::MulticastError::Authorization(_)
            | bee_core::MulticastError::Unauthorized
            | bee_core::MulticastError::Revoked => RpcFailure::PermissionDenied,
            bee_core::MulticastError::Decode(_) => RpcFailure::InvalidArgument,
            bee_core::MulticastError::Lease(_) | bee_core::MulticastError::Membership(_) => {
                RpcFailure::Conflict
            }
            bee_core::MulticastError::Reservation(
                bee_core::ReservationFailure::Stale | bee_core::ReservationFailure::UnknownPlan,
            )
            | bee_core::MulticastError::Stale
            | bee_core::MulticastError::PlanConflict
            | bee_core::MulticastError::Replay
            | bee_core::MulticastError::Expired
            | bee_core::MulticastError::Rejected => RpcFailure::Conflict,
            bee_core::MulticastError::Reservation(
                bee_core::ReservationFailure::Capacity | bee_core::ReservationFailure::Limit,
            )
            | bee_core::MulticastError::Capacity
            | bee_core::MulticastError::Exhausted => RpcFailure::ResourceExhausted,
            bee_core::MulticastError::UnsupportedBackend
            | bee_core::MulticastError::UdpRequired => RpcFailure::Unsupported,
            bee_core::MulticastError::ProtectionContext
            | bee_core::MulticastError::KeyContext
            | bee_core::MulticastError::PublisherMismatch
            | bee_core::MulticastError::InvalidEpoch
            | bee_core::MulticastError::InvalidSequence
            | bee_core::MulticastError::KeySetup
            | bee_core::MulticastError::Encryption
            | bee_core::MulticastError::Authentication
            | bee_core::MulticastError::HopAuthentication
            | bee_core::MulticastError::DeliveryFailed => RpcFailure::Internal,
            bee_core::MulticastError::Disabled
            | bee_core::MulticastError::EgressRequired
            | bee_core::MulticastError::CapabilityRequired
            | bee_core::MulticastError::NeighborUnavailable
            | bee_core::MulticastError::Unavailable => RpcFailure::Conflict,
        },
        _ => RpcFailure::Internal,
    }
}

fn failure(id: Value, failure: Error) -> Value {
    let category = match &failure {
        Error::Rpc(failure) => {
            let message = failure.to_string();
            return error_with_reason(id, failure.code(), failure.reason(), &message);
        }
        Error::Governance(reason) => governance_code(*reason),
        Error::Capacity(_) => RpcFailure::ResourceExhausted,
        Error::Identifier(_) | Error::Invalid(_) | Error::Decode(_) => RpcFailure::InvalidArgument,
        Error::Fragment(reason) => match reason {
            bee_core::FragmentError::Decode(_) => RpcFailure::InvalidArgument,
            bee_core::FragmentError::Overlap | bee_core::FragmentError::Conflict => {
                RpcFailure::Conflict
            }
            bee_core::FragmentError::TooManyFragments
            | bee_core::FragmentError::ReassemblyLimitExceeded { .. } => {
                RpcFailure::ResourceExhausted
            }
        },
        Error::OutcomeUnknown {
            operation: bee_core::UncertainOperation::RejoinPublish,
            ..
        } => RpcFailure::RejoinPublishUncertain,
        Error::OutcomeUnknown { .. } => RpcFailure::ResultUnknown,
        Error::Io(_) | Error::Wire(_) | Error::Control(_) | Error::Noise(_) => RpcFailure::Internal,
        _ => domain_category(&failure),
    };
    let message = failure.to_string();
    error_with_reason(id, category.code(), category.code(), &message)
}

pub(super) struct Context<'a> {
    pub node: &'a mut Node,
    pub connectivity: &'a mut connectivity::Config,
    pub wall: u64,
    pub now: u64,
    /// 当前 owner 运行表与本地入口事实：状态查询只读实际在跑的项，代理与 Exposure 启停从同一
    /// 处借出运行表、退役队列和业务命名空间身份；不建立连接，也不新建通道。
    pub running: runtime::Running<'a>,
    pub bridge: &'a super::bridge::Bridge,
}

type Outcome = std::result::Result<Value, Error>;

/// 一次 keyed 写的审计关联：attempt 与 journal intent 同批持久化，终态与 journal 结果
/// 在同一个阻塞 worker 中落盘。审计未启用时全部为空操作。
pub(super) struct Trail {
    audit: Option<audit::Audit>,
    attempt: Option<u64>,
    principal: [u8; 32],
    method: Method,
}

impl Trail {
    /// 持久一条成功终态；审计已启用但 attempt 未持久化时返回错误，调用方不得报成功。
    pub(super) fn succeeded(&mut self, wall: u64) -> Result<()> {
        match self.attempt {
            Some(attempt) => self.append(wall, audit::Terminal::Succeeded { attempt }),
            None => self.missing(),
        }
    }

    fn failed(&mut self, wall: u64, reason: audit::Reason) -> Result<()> {
        match self.attempt {
            Some(attempt) => self.append(wall, audit::Terminal::Failed { attempt, reason }),
            None => self.missing(),
        }
    }

    pub(super) fn unknown(&mut self, wall: u64) -> Result<()> {
        match self.attempt {
            Some(attempt) => self.append(
                wall,
                audit::Terminal::Unknown {
                    attempt,
                    reason: audit::Reason::ResultUnknown,
                },
            ),
            None => self.missing(),
        }
    }

    fn cancelled(&mut self, wall: u64) -> Result<()> {
        match self.attempt {
            Some(attempt) => self.append(
                wall,
                audit::Terminal::Cancelled {
                    attempt,
                    reason: audit::Reason::Cancelled,
                },
            ),
            None => self.missing(),
        }
    }

    pub(super) fn enabled(&self) -> bool {
        self.audit.is_some()
    }

    fn append(&mut self, wall: u64, terminal: audit::Terminal) -> Result<()> {
        let method =
            audit::Method::from_rpc(self.method).expect("keyed method is in the fixed audit set");
        let Some(audit) = self.audit.as_mut() else {
            return Ok(());
        };
        audit
            .append(audit::Event {
                principal: self.principal,
                method,
                wall,
                terminal: Some(terminal),
            })
            .map(|_| ())
    }

    fn missing(&self) -> Result<()> {
        if self.audit.is_some() {
            Err(Error::Invalid("MANAGEMENT_AUDIT_UNAVAILABLE"))
        } else {
            Ok(())
        }
    }
}

/// 终态原因码只用管理 API 已稳定的错误码。
fn audit_reason(code: &str) -> audit::Reason {
    use audit::Reason;
    match code {
        "INVALID_ARGUMENT" => Reason::InvalidArgument,
        "PERMISSION_DENIED" => Reason::PermissionDenied,
        "NOT_FOUND" => Reason::NotFound,
        "CONFLICT" => Reason::Conflict,
        "IDEMPOTENCY_CONFLICT" => Reason::IdempotencyConflict,
        "RATE_LIMITED" => Reason::RateLimited,
        "REQUEST_TOO_LARGE" => Reason::RequestTooLarge,
        "RESOURCE_EXHAUSTED" => Reason::ResourceExhausted,
        "RESTART_REQUIRED" => Reason::RestartRequired,
        "SIGNER_UNAVAILABLE" => Reason::SignerUnavailable,
        "MANAGEMENT_UNAVAILABLE" => Reason::ManagementUnavailable,
        "MISSING_DEPENDENCY" => Reason::MissingDependency,
        "STALE_VERSION" => Reason::StaleVersion,
        "RESULT_UNKNOWN" | "REJOIN_PUBLISH_UNCERTAIN" => Reason::ResultUnknown,
        "UNSUPPORTED" => Reason::Unsupported,
        _ => Reason::Internal,
    }
}

/// intent 持久化失败时关闭已经落盘的 attempt：请求确定没有交付 owner，属于可证未执行。
fn close_attempt(
    log: &mut Option<audit::Audit>,
    principal: [u8; 32],
    method: audit::Method,
    wall: u64,
    attempt: Option<u64>,
    error: &Error,
) {
    let (Some(log), Some(attempt)) = (log.as_mut(), attempt) else {
        return;
    };
    let reason = if matches!(error, Error::Rpc(RpcFailure::ResourceExhausted)) {
        audit::Reason::ResourceExhausted
    } else {
        audit::Reason::Internal
    };
    let _ = log.append(audit::Event {
        principal,
        method,
        wall,
        terminal: Some(audit::Terminal::Cancelled { attempt, reason }),
    });
}

/// 关停专用固定告警：只在停机收尾使用，不输出请求参数。
pub(super) fn warn_observation(observed: Result<bool>) {
    match observed {
        Ok(true) => eprintln!("MANAGEMENT_RESULT_UNKNOWN"),
        Err(_) => eprintln!("MANAGEMENT_AUDIT_TERMINAL_UNCONFIRMED"),
        Ok(false) => {}
    }
}

use super::control::Subscription;

/// `events.subscribe` 只接受固定事件名：未知字段与未知事件都在反序列化时拒绝。
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Subscribe {
    event: SubscribeEvent,
}
#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum SubscribeEvent {
    CommitPersisted,
}

/// 一条订阅：只有位置、至多一个等待下一条提交的 oneshot，以及连接生命周期守卫。
/// `alive` 是 owner 侧的发送端，连接持有对应的接收端到结束；连接离开即 `is_closed`，
/// 两侧都不发送消息。没有缓冲、队列或快照。
struct Stream {
    number: u64,
    admin: AdminAccess,
    id: Value,
    subscribed: bool,
    epoch: u64,
    seq: u64,
    deadline: u64,
    alive: tokio::sync::oneshot::Sender<()>,
    reply: Option<Sender<Value>>,
}

impl Stream {
    /// 连接已离开时接收端被丢弃；owner 侧的发送端 `is_closed` 即为真。
    fn alive(&self) -> bool {
        !self.alive.is_closed()
    }
}

/// 一次帧发放的前置条件结果。
enum Emit {
    /// 首帧：`epoch`、`seq` 与随帧返回的是同一个授权视图。
    Subscribed {
        epoch: u64,
        seq: u64,
        value: Value,
    },
    Frame {
        next: u64,
        value: Value,
    },
    Wait,
    Close(Error),
}

/// 首帧与后续帧都先在这条路径上对当前全网 `DELEGATE_ADMIN` 重新鉴权。
///
/// “提交进行中暂不发”只适用于已经登记过的后续帧：首帧的初始授权不可用立即失败。
fn stream_authorize(stream: &Stream, node: &Node, wall: u64) -> std::result::Result<(), Emit> {
    if let Err(err) = authorize(
        Method::EventsSubscribe,
        (&subscribe_value(), &mut Authorized::default()),
        Some(stream.admin),
        node,
        wall,
        false,
        None,
    ) {
        let pause = stream.subscribed && node.management_pending();
        return Err(match (pause, err) {
            (
                true,
                Error::Governance(
                    GovernanceError::Unavailable
                    | GovernanceError::ViewUnavailable
                    | GovernanceError::NotEnabled,
                )
                | Error::Rpc(RpcFailure::PolicyUnavailable),
            ) => Emit::Wait,
            (_, err) => Emit::Close(err),
        });
    }
    Ok(())
}

fn subscribed(stream: &Stream, state: &State) -> Emit {
    let (seq, head) = state.head();
    Emit::Subscribed {
        epoch: state.epoch(),
        seq,
        value: result(
            stream.id.clone(),
            json!({
                "event": "subscribed",
                "network": hex(&state.network()),
                "epoch": state.epoch().to_string(),
                "head_seq": seq.to_string(),
                "head_id": head.to_string(),
            }),
        ),
    }
}

/// 每次帧发放前重新鉴权，并按 `seq` 取真实持久记录。
///
/// `Wait` 只在没有下一条提交，或治理写 worker 在途、当前视图暂不能授权时返回；
/// 撤权、`epoch` 不同、缺记录或落后超过 `STREAM_LAG` 都以现有 `CURSOR_EXPIRED` 终止。
fn stream_emit(stream: &Stream, node: &Node, wall: u64) -> Emit {
    if let Err(emit) = stream_authorize(stream, node, wall) {
        return emit;
    }
    let state = match authorized(node) {
        Ok(state) => state,
        Err(err) => return Emit::Close(err),
    };
    if !stream.subscribed {
        return subscribed(stream, state);
    }
    if state.epoch() != stream.epoch {
        return Emit::Close(Error::Rpc(RpcFailure::CursorExpired));
    }
    let next = stream.seq.saturating_add(1);
    let (head, _) = state.head();
    if next > head {
        return Emit::Wait;
    }
    if head.saturating_sub(stream.seq) > STREAM_LAG {
        return Emit::Close(Error::Rpc(RpcFailure::CursorExpired));
    }
    // 只取 `State::commits_from` 与 `State::commit_id` 里已经发布的记录，不把当前
    // digest 或物化状态冒充历史条目。
    let commit = state
        .commits_from(next, 1)
        .into_iter()
        .next()
        .filter(|commit| commit.seq == next);
    let Some(commit) = commit else {
        return Emit::Close(Error::Rpc(RpcFailure::CursorExpired));
    };
    let commit_id = match (state.commit_id(next), commit.id()) {
        (Some(persisted), Ok(computed)) if persisted == computed => persisted,
        _ => return Emit::Close(Error::Rpc(RpcFailure::CursorExpired)),
    };
    Emit::Frame {
        next,
        value: json!({
            "v":1,
            "id":stream.id,
            "event":"commit_persisted",
            "network":hex(&state.network()),
            "epoch":state.epoch().to_string(),
            "seq":next.to_string(),
            "commit_id":commit_id.to_string(),
        }),
    }
}

/// `events.subscribe` 的唯一可接受参数；逐帧重鉴权也用同一形状。
fn subscribe_value() -> Value {
    json!({"event":"commit_persisted"})
}
struct Waiter {
    params: Wait,
    deadline: u64,
    id: Value,
    reply: Sender<Value>,
    admin: AdminAccess,
}

pub(super) struct Dispatcher {
    secret: [u8; 32],
    journal: Option<Journal>,
    audit: Option<audit::Audit>,
    /// 审计曾启用；worker 丢失后仍能识别停止的安全回退。
    audit_enabled: bool,
    records: Option<Arc<BTreeMap<String, request_journal::Record>>>,
    pending: Option<Pending>,
    waiters: Vec<Waiter>,
    streams: Vec<Stream>,
    reload: Option<Reload>,
    rejoin: Rejoin,
    authority: Option<Authority>,
    /// 本机静态 `exposure_enabled`：启动时读取，不是热更新项。
    exposure_enabled: bool,
    /// 启动配置的统计模式（`off`、`builtin` 或 `otel`）：legacy `statistics` 与本机只读统计
    /// 视图报告同一个值，不由此处启停采集或 exporter。
    statistics_mode: &'static str,
}

// A request keeps its authorization target across the durable-intent boundary.
// Other parameters remain untouched until the existing execution checks.
#[derive(Default)]
enum Authorized {
    #[default]
    Unparsed,
    Peer([u8; 32]),
    Resource([u8; 16]),
    AuthorPublic([u8; 32]),
}

impl Authorized {
    fn peer(&mut self, params: &Value) -> Result<[u8; 32]> {
        if matches!(self, Self::Unparsed) {
            *self = Self::Peer(key(params, "peer")?);
        }
        match self {
            Self::Peer(peer) => Ok(*peer),
            _ => unreachable!("authorization target does not match method"),
        }
    }

    fn resource(&mut self, params: &Value, field: &str) -> Result<[u8; 16]> {
        if matches!(self, Self::Unparsed) {
            *self = Self::Resource(key(params, field)?);
        }
        match self {
            Self::Resource(resource) => Ok(*resource),
            _ => unreachable!("authorization target does not match method"),
        }
    }

    fn author_public(&mut self, params: &Value) -> Result<[u8; 32]> {
        if matches!(self, Self::Unparsed) {
            *self = Self::AuthorPublic(key(params, "author_public")?);
        }
        match self {
            Self::AuthorPublic(public) => Ok(*public),
            _ => unreachable!("authorization target does not match method"),
        }
    }
}

struct PendingRequest {
    method: Method,
    params: Value,
    authorized: Authorized,
    id: Value,
    reply: Sender<Value>,
    admin: Option<AdminAccess>,
    key: String,
}

enum Pending {
    Intent {
        worker: JoinHandle<(Journal, Option<audit::Audit>, Result<Option<u64>>)>,
        request: PendingRequest,
    },
    Reload {
        worker: JoinHandle<Result<bool>>,
        prepared: Box<reload::PreparedReload>,
        reply: Sender<Value>,
        id: Value,
        key: String,
        principal: [u8; 32],
        attempt: Option<u64>,
    },
    Service {
        object_id: [u8; 32],
        method: Method,
        principal: [u8; 32],
        attempt: Option<u64>,
        reply: Sender<Value>,
        id: Value,
        key: String,
    },
    Artifact {
        worker: JoinHandle<(Option<Authority>, Outcome)>,
        method: Method,
        principal: [u8; 32],
        attempt: Option<u64>,
        reply: Sender<Value>,
        id: Value,
        key: String,
    },
    Outcome {
        worker: JoinHandle<(Journal, Trail, Result<()>)>,
        reply: Sender<Value>,
        id: Value,
        response: Value,
    },
}

type Stop = (Sender<Value>, Value, Option<(Journal, Trail)>, String);

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Wait {
    op_id: crate::management_rpc::Identifier<OpId>,
    timeout_ms: u32,
    #[serde(default)]
    require_materialized: bool,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Submit {
    op: OpDto,
    prepare_token: Option<String>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct MemberSubmit {
    signed_op: OpDto,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TransitIssue {
    holder: Hex<32>,
    audience: Hex<32>,
    declaration: Hex<32>,
    source: PrefixName,
    destination: PrefixName,
    revision: Decimal,
}

impl TransitIssue {
    fn issue(self, node: &Node, wall: u64, now: u64) -> Result<TransitGrantIssued> {
        let delegation = node.transit_delegation(self.audience.0, self.declaration.0)?;
        let scope = bee_core::peering::transit::TransitScope::for_declaration(
            &delegation.declaration,
            self.audience.0,
            self.source.into(),
            self.destination.into(),
        )?;
        if scope.approved_revision(authorized(node)?)? != self.revision.0 {
            return Err(Error::Rpc(RpcFailure::StaleVersion));
        }
        let grant = node.issue_transit_grant(self.holder.0, scope, wall, now)?;
        Ok(TransitGrantIssued {
            holder: self.holder.0,
            revision: grant.revision,
            ticket_revision: grant.ticket_revision,
            not_before: grant.not_before,
            expires: grant.expires,
            grant: Some(grant.encode()?.try_into().map_err(|_| INTERNAL)?),
        })
    }
}

fn parse_submit(method: Method, params: Value) -> Result<(Op, Option<String>)> {
    if method == Method::ManagementSubmitOp {
        let Submit { op, prepare_token } = typed(params)?;
        return Ok((op.into(), prepare_token));
    }
    let MemberSubmit { signed_op } = typed(params)?;
    let op: Op = signed_op.into();
    match (method, &op.action) {
        (Method::MembersAdd, Action::AddMember(_))
        | (Method::MembersRemove, Action::RemoveMember(_)) => Ok((op, None)),
        _ => Err(BAD),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RequestLookup {
    method: String,
    idempotency_key: String,
    params: Value,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct MappingSet {
    enabled: bool,
    base_generation: Option<Decimal>,
    local_addr: Option<std::net::IpAddr>,
    gateway_addr: Option<std::net::IpAddr>,
    interface: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DhtSet {
    mode: DhtModeName,
    bootstrap: Vec<String>,
    base_generation: Option<Decimal>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SeedsReplace {
    seeds: Vec<Hex<32>>,
    base_generation: Decimal,
}

fn connectivity_patch(method: Method, params: Value, reload: &Reload) -> Result<(u64, Value)> {
    let (field, value, base) = match method {
        Method::ConnectivityMappingSet => {
            let p: MappingSet = typed(params)?;
            let value = match (p.enabled, p.local_addr, p.gateway_addr, p.interface) {
                (false, None, None, None) => Value::Null,
                (true, Some(local), Some(gateway), Some(interface)) => {
                    let mut value =
                        json!({"local_addr":local,"gateway_addr":gateway,"interface":interface});
                    if let Some(socket) = reload.mapping_source_socket() {
                        value["source_socket"] = json!(socket);
                    }
                    value
                }
                _ => return Err(BAD),
            };
            if !cfg!(feature = "connectivity-mapping") {
                return Err(Error::Rpc(RpcFailure::Unsupported));
            }
            ("connectivity.mapping", value, p.base_generation)
        }
        Method::ConnectivityDhtSet => {
            let p: DhtSet = typed(params)?;
            if !cfg!(feature = "connectivity-dht") {
                return Err(Error::Rpc(RpcFailure::Unsupported));
            }
            (
                "connectivity.dht",
                json!({"mode":p.mode,"bootstrap":p.bootstrap}),
                p.base_generation,
            )
        }
        Method::ConnectivitySeedsReplace => {
            let p: SeedsReplace = typed(params)?;
            if !cfg!(feature = "connectivity-dht") {
                return Err(Error::Rpc(RpcFailure::Unsupported));
            }
            (
                "connectivity.seeds",
                json!({"seed_ids":p.seeds}),
                Some(p.base_generation),
            )
        }
        _ => unreachable!("connectivity reload shortcut"),
    };
    Ok((
        base.map_or_else(|| reload.generation(), |base| base.0),
        json!({field:value}),
    ))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BenchStart {
    target: String,
    channel: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BenchStatus {
    run_id: Hex<4>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GuestResource {
    guest: Hex<32>,
    local_service: Hex<16>,
}

fn guest_resource(params: &Value, network: [u8; 6]) -> Result<[u8; 16]> {
    let p: GuestResource = typed(params.clone())?;
    if p.guest.0 == [0; 32] || p.local_service.0 == [0; 16] {
        return Err(BAD);
    }
    Ok(bee_core::service::grant::guest_service_id(
        network,
        &p.guest.0,
        &p.local_service.0,
    ))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GuestBundle {
    grant: Hex<32>,
    index: u8,
}

fn guest_bundle(params: Value) -> Result<GuestBundle> {
    let p: GuestBundle = typed(params)?;
    if p.grant.0 == [0; 32] || p.index >= 4 {
        return Err(BAD);
    }
    Ok(p)
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PageParams {
    cursor: Option<String>,
    limit: Option<u8>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CandidateParams {
    service: Hex<16>,
    cursor: Option<String>,
    limit: Option<u8>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AuditParams {
    cursor: Option<String>,
    limit: Option<u8>,
    after_seq: Option<Decimal>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GrantStatusPage {
    cursor: Option<String>,
    limit: Option<u8>,
}

// Serde errors can include input values, unknown field names, and enum variants.
// Only fixed schema names are safe to print; all other path segments are redacted.
fn safe_field(field: &str) -> bool {
    matches!(
        field,
        "v" | "id"
            | "method"
            | "params"
            | "idempotency_key"
            | "peer"
            | "service"
            | "resource"
            | "subject"
            | "ipv6"
            | "cursor"
            | "limit"
            | "grant"
            | "index"
            | "claims"
            | "author_public"
            | "action"
            | "signature"
            | "op"
            | "signed_op"
            | "prepare_token"
            | "network"
            | "epoch"
            | "author_seq"
            | "issued"
            | "expires"
            | "capability_proof"
            | "parents"
            | "definition"
            | "instance"
            | "policy"
            | "lease"
            | "exposure"
            | "guest"
            | "local_service"
            | "kind"
            | "target"
            | "patch"
            | "base_generation"
            | "durable"
            | "timeout_ms"
            | "op_id"
            | "event"
            | "after_seq"
    )
}

fn parse_diagnostic(prefix: &str, error: &serde_path_to_error::Error<serde_json::Error>) -> String {
    use std::fmt::Write;
    let message = error.inner().to_string();
    let kind = if message.starts_with("missing field `") {
        "missing_field"
    } else if message.starts_with("unknown field `") {
        "unknown_field"
    } else if message.starts_with("invalid type:") {
        "invalid_type"
    } else if message.starts_with("invalid value:") {
        "invalid_value"
    } else if message.starts_with("duplicate field `") || message.starts_with("duplicate key") {
        "duplicate_field"
    } else {
        "invalid"
    };
    let mut path = prefix.to_owned();
    for segment in error.path() {
        match segment {
            serde_path_to_error::Segment::Map { key } if safe_field(key) => {
                let _ = write!(path, ".{key}");
            }
            serde_path_to_error::Segment::Seq { index } => {
                let _ = write!(path, "[{index}]");
            }
            _ => path.push_str(".*"),
        }
    }
    if kind == "missing_field"
        && let Some(field) = message
            .strip_prefix("missing field `")
            .and_then(|s| s.split('`').next())
        && safe_field(field)
    {
        let _ = write!(path, ".{field}");
    }
    format!("MANAGEMENT_INVALID_ARGUMENT path={path} error={kind}")
}

fn log_parse_error(prefix: &str, error: &serde_path_to_error::Error<serde_json::Error>) {
    eprintln!("{}", parse_diagnostic(prefix, error));
}

pub(super) fn typed<T: de::DeserializeOwned>(value: Value) -> Result<T> {
    serde_path_to_error::deserialize(value).map_err(|err| {
        log_parse_error("params", &err);
        BAD
    })
}
fn encode(value: impl serde::Serialize) -> Result<Value> {
    serde_json::to_value(value).map_err(|_| INTERNAL)
}
fn key<const N: usize>(value: &Value, name: &str) -> Result<[u8; N]> {
    decode(runtime::text(value, name)?)
}
fn fields(value: &Value, allowed: &[&str]) -> Result<()> {
    runtime::keys(value, allowed).map_err(|_| BAD)
}
fn integer(value: &Value, name: &str) -> Result<u64> {
    Ok(typed::<Decimal>(value.get(name).cloned().ok_or(BAD)?)?.0)
}

impl Dispatcher {
    pub fn new(
        reload: Option<Reload>,
        exposure_enabled: bool,
        statistics_mode: &'static str,
        directory: std::path::PathBuf,
    ) -> Result<Self> {
        Ok(Self {
            secret: bee_core::random()?,
            journal: None,
            audit: None,
            audit_enabled: false,
            records: None,
            pending: None,
            waiters: Vec::new(),
            streams: Vec::new(),
            reload,
            rejoin: Rejoin::new(directory),
            authority: None,
            exposure_enabled,
            statistics_mode,
        })
    }

    pub fn install_authority(&mut self, authority: Authority) {
        self.authority = Some(authority);
    }

    /// Exposure 写入入口是否可用：禁用时租约声明和监听启动在授权、写 intent 之前就得到
    /// UNSUPPORTED，包括历史结果回读。停止只移出运行表，不受这个开关限制。
    fn exposure_available(&self, method: Method) -> Result<()> {
        if method.is_exposure_write() && !self.exposure_enabled {
            return Err(Error::Rpc(RpcFailure::Unsupported));
        }
        Ok(())
    }

    pub fn install_journal(&mut self, journal: Journal) {
        self.records = Some(journal.view());
        self.journal = Some(journal);
    }

    pub fn install_audit(&mut self, audit: audit::Audit) {
        self.audit = Some(audit);
        self.audit_enabled = true;
    }

    fn trail(&mut self, method: Method, principal: [u8; 32], attempt: Option<u64>) -> Trail {
        Trail {
            audit: self.audit.take(),
            attempt,
            principal,
            method,
        }
    }

    /// 写一条观察终态：`Ok(false)` 表示审计未启用，`Ok(true)` 表示已持久。
    async fn observe(&mut self, mut trail: Trail, cancelled: bool) -> Result<bool> {
        if !trail.enabled() {
            return Ok(false);
        }
        let wall = runtime::wall().unwrap_or(0);
        let worker = tokio::task::spawn_blocking(move || {
            let result = if cancelled {
                trail.cancelled(wall)
            } else {
                trail.unknown(wall)
            };
            (trail, result)
        });
        match worker.await {
            Ok((mut trail, result)) => {
                self.audit = trail.audit.take();
                result.map(|()| true)
            }
            Err(_) => {
                // 审计句柄随 worker 丢失；journal 句柄一并丢弃，后续不再无审计写。
                self.journal = None;
                Err(Error::Invalid("MANAGEMENT_AUDIT_UNAVAILABLE"))
            }
        }
    }

    /// 在既有 Outcome 任务中只追加 Unknown 观察终态，不改动 journal intent。
    fn observe_unknown(
        &mut self,
        journal: Option<Journal>,
        trail: Trail,
        reply: Sender<Value>,
        id: Value,
        message: &'static str,
    ) {
        let Some(journal) = journal else {
            self.audit = trail.audit;
            let _ = reply.send(error(id, "RESULT_UNKNOWN", message));
            return;
        };
        let wall = runtime::wall().unwrap_or(0);
        let response = error(id.clone(), "RESULT_UNKNOWN", message);
        self.persist_unknown(journal, trail, reply, id, response, wall);
    }

    fn persist_unknown(
        &mut self,
        journal: Journal,
        mut trail: Trail,
        reply: Sender<Value>,
        id: Value,
        response: Value,
        wall: u64,
    ) {
        self.pending = Some(Pending::Outcome {
            worker: tokio::task::spawn_blocking(move || {
                // 未知由审计的 durable unknown 与 RPC 的 RESULT_UNKNOWN 表达，不写日志；
                // 写失败时 attempt 保持未终结，journal 仍原样归还。
                let result = trail.unknown(wall);
                (journal, trail, result)
            }),
            reply,
            id,
            response,
        });
    }

    fn recorded(&self, key: &str, wall: u64) -> Option<&request_journal::Record> {
        match self.journal.as_ref() {
            Some(journal) => journal.get(key, wall),
            None => self
                .records
                .as_deref()
                .and_then(|records| Journal::get_view(records, key, wall)),
        }
    }

    /// 停止请求的 intent 随日志一起交给 runtime，清理完成后持久化结果。
    /// `subscription` 只由订阅连接给出，是进程内关联该连接的内部动作，不写入响应。
    pub fn handle(
        &mut self,
        request: Request,
        reply: Sender<Value>,
        admin: Option<AdminAccess>,
        subscription: Option<Subscription>,
        context: &mut Context<'_>,
    ) -> Option<Stop> {
        if reply.is_closed() {
            return None;
        }
        let Request {
            method,
            id,
            params: Unique(params),
            idempotency_key,
            ..
        } = request;
        let id = json!(id);
        let Some(method) = Method::parse(&method) else {
            let _ = reply.send(failure(id, Error::Rpc(RpcFailure::Unsupported)));
            return None;
        };
        // 禁用发生在检查历史结果之前：已落盘的终态也不能越过本机开关。
        if let Err(err) = self.exposure_available(method) {
            let _ = reply.send(failure(id, err));
            return None;
        }
        let journal_wall = context.wall;
        if admin.is_some() {
            context.wall = management_wall(context.node, context.wall, context.now);
        }
        let identity = idempotency_key.as_ref().and_then(|key| {
            admin.map(|admin| {
                request_journal::identity(&admin.network, &admin.public, method.as_str(), key)
            })
        });
        let digest = identity.as_ref().map(|_| digest(&params));
        let recorded = (method.is_proposal() || method.is_object_write())
            && identity.as_ref().zip(digest).is_some_and(|(key, digest)| {
                self.recorded(key, journal_wall)
                    .is_some_and(|record| record.digest == digest)
            });
        let mut target = Authorized::default();
        if let Err(err) = authorize(
            method,
            (&params, &mut target),
            admin,
            context.node,
            context.wall,
            recorded,
            Some(&context.running),
        ) {
            let _ = reply.send(failure(id, err));
            return None;
        }
        let keyed = audit::Method::from_rpc(method).is_some();
        if keyed != idempotency_key.is_some() {
            let _ = reply.send(error(
                id,
                "INVALID_ARGUMENT",
                if keyed {
                    "Idempotency key required"
                } else {
                    "Unexpected idempotency key"
                },
            ));
            return None;
        }
        if method == Method::ManagementWaitCommit {
            self.wait(
                params,
                id,
                reply,
                admin.expect("授权后等待必须有管理员身份"),
                context.node,
                context.now,
            );
            return None;
        }
        if method == Method::EventsSubscribe {
            let Some(subscription) = subscription else {
                let _ = reply.send(failure(id, Error::Rpc(RpcFailure::InvalidArgument)));
                return None;
            };
            self.subscribe(
                params,
                id,
                reply,
                admin.expect("订阅需要管理员身份"),
                context,
                subscription,
            );
            return None;
        }
        let recorded_entry = identity
            .as_ref()
            .and_then(|key| self.recorded(key, journal_wall));
        if let Some(cached) = recorded_entry {
            let response = if Some(cached.digest) != digest {
                failure(id, Error::Rpc(RpcFailure::IdempotencyConflict))
            } else if let Some(mut response) = cached.outcome.clone() {
                response["id"] = id;
                if method == Method::RejoinPrepare
                    && let Some(admin) = admin
                    && let Some(rejoin_id) = response["result"]["rejoin_id"]
                        .as_str()
                        .and_then(|s| decode(s).ok())
                    && let Some(encoded) = self
                        .rejoin
                        .request(rejoin_id, principal_id(&admin.public).0)
                {
                    response["result"]["request"] = json!(encoded);
                }
                if matches!(method, Method::TicketsIssue | Method::TicketsRevoke)
                    && let Some(authority) = &self.authority
                    && let Some(digest) = response["result"]["ticket_sha256"].as_str()
                    && let Ok((reference, claims)) = admin_artifacts::issuance(
                        params,
                        method == Method::TicketsRevoke,
                        context.node.trust.network,
                    )
                    && let Some(ticket) =
                        authority.recover(reference, &claims, digest, context.wall)
                {
                    response["result"]["ticket"] = json!(ticket);
                }
                response
            } else {
                error(
                    id,
                    "RESULT_UNKNOWN",
                    "The previous request outcome is unknown",
                )
            };
            let _ = reply.send(response);
            return None;
        }
        if let Some((key, digest)) = identity.zip(digest) {
            if self.pending.is_some() {
                let _ = reply.send(failure(id, Error::Rpc(RpcFailure::ResourceExhausted)));
                return None;
            }
            let Some(mut journal) = self.journal.take() else {
                if self.audit_enabled && method == Method::NodeStop {
                    if fields(&params, &[]).is_err() {
                        let _ = reply.send(failure(id, BAD));
                        return None;
                    }
                    if let Err(err) = authorize(
                        method,
                        (&params, &mut target),
                        admin,
                        context.node,
                        context.wall,
                        false,
                        Some(&context.running),
                    ) {
                        let _ = reply.send(failure(id, err));
                        return None;
                    }
                    return Some((reply, id, None, key));
                }
                let _ = reply.send(error(id, "INTERNAL", "Request was not sent to the owner"));
                return None;
            };
            let worker_key = key.clone();
            let principal = principal_id(&admin.expect("keyed write requires an admin").public).0;
            let audit_method =
                audit::Method::from_rpc(method).expect("keyed method is in the fixed audit set");
            let mut audit = self.audit.take();
            let stopping = method == Method::NodeStop;
            let worker = tokio::task::spawn_blocking(move || {
                // attempt 必须先于 journal intent 和副作用持久化。
                let attempt = match audit.as_mut() {
                    Some(audit) => audit
                        .append(audit::Event {
                            principal,
                            method: audit_method,
                            wall: journal_wall,
                            terminal: None,
                        })
                        .map(Some),
                    None => Ok(None),
                };
                // 紧急安全停止不因审计不可用而无法执行；这次停止不以成功终结。
                let attempt = match (attempt, stopping) {
                    (Ok(attempt), _) => Ok(attempt),
                    (Err(_), true) => Ok(None),
                    (Err(error), false) => Err(error),
                };
                let result = match attempt {
                    Ok(attempt) => match journal
                        .run_write(|journal| journal.begin(worker_key, digest, journal_wall))
                    {
                        Ok(()) => Ok(attempt),
                        Err(error) => {
                            close_attempt(
                                &mut audit,
                                principal,
                                audit_method,
                                journal_wall,
                                attempt,
                                &error,
                            );
                            Err(error)
                        }
                    },
                    Err(error) => Err(error),
                };
                (journal, audit, result)
            });
            self.pending = Some(Pending::Intent {
                worker,
                request: PendingRequest {
                    method,
                    params,
                    authorized: target,
                    id,
                    reply,
                    admin,
                    key,
                },
            });
            return None;
        }
        let executed = if method == Method::RequestsGet {
            self.request_status(
                params,
                admin.expect("lookup requires admin"),
                journal_wall,
                context,
            )
        } else {
            self.execute(method, params, &mut target, admin, context)
        };
        let response = match executed {
            Ok(value) => result(id.clone(), value),
            Err(err) => failure(id, err),
        };
        let _ = reply.send(response);
        None
    }

    fn request_status(
        &self,
        params: Value,
        admin: AdminAccess,
        journal_wall: u64,
        context: &Context<'_>,
    ) -> Outcome {
        let RequestLookup {
            method,
            idempotency_key,
            params,
        } = typed(params)?;
        let Some(method) =
            Method::parse(&method).filter(|method| audit::Method::from_rpc(*method).is_some())
        else {
            return Err(BAD);
        };
        if !valid_request_key(&idempotency_key) || !params.is_object() {
            return Err(BAD);
        }
        self.exposure_available(method)?;
        let key = request_journal::identity(
            &admin.network,
            &admin.public,
            method.as_str(),
            &idempotency_key,
        );
        let digest = digest(&params);
        let entry = self.recorded(&key, journal_wall);
        authorize(
            method,
            (&params, &mut Authorized::default()),
            Some(admin),
            context.node,
            context.wall,
            entry.is_some_and(|entry| entry.digest == digest),
            Some(&context.running),
        )?;
        let Some(entry) = entry else {
            // A lost view cannot disprove persistence, nor can a snapshot preceding this intent.
            let readable = self.journal.as_ref().is_some_and(Journal::healthy)
                || (self.records.is_some()
                    && (matches!(&self.pending, Some(Pending::Intent { request, .. }) if request.key != key)
                        || matches!(&self.pending, Some(Pending::Outcome { .. }))));
            return Err(if readable {
                Error::Rpc(RpcFailure::NotFound)
            } else {
                UNAVAILABLE
            });
        };
        if entry.digest != digest {
            return Err(Error::Rpc(RpcFailure::IdempotencyConflict));
        }
        if let Some(response) = &entry.outcome {
            if let Some(result) = response.get("result") {
                return encode(RequestResult::Succeeded {
                    op_id: result.get("op_id").cloned(),
                    result: result.clone(),
                });
            }
            let error = serde_json::from_value::<RequestError>(response["error"].clone())
                .map_err(|_| INTERNAL)?;
            return encode(RequestResult::Failed { error });
        }
        encode(RequestResult::Unknown)
    }

    fn finish_intent(
        &mut self,
        request: PendingRequest,
        attempt: Option<u64>,
        context: &mut Context<'_>,
    ) -> Option<Stop> {
        let PendingRequest {
            method,
            params,
            authorized: mut target,
            id,
            reply,
            admin,
            key,
        } = request;
        let principal = principal_id(&admin.expect("keyed write requires an admin").public).0;
        context.wall = management_wall(context.node, context.wall, context.now);
        let authorization = authorize(
            method,
            (&params, &mut target),
            admin,
            context.node,
            context.wall,
            false,
            Some(&context.running),
        )
        .and_then(|()| self.exposure_available(method));
        if authorization.is_ok() && method == Method::NodeStop && fields(&params, &[]).is_ok() {
            let trail = self.trail(method, principal, attempt);
            return Some((
                reply,
                id,
                Some((self.journal.take().expect("已持久化停止 intent"), trail)),
                key,
            ));
        }
        if method.is_object_write() {
            if let Err(err) = authorization {
                let trail = self.trail(method, principal, attempt);
                self.finish_execution(trail, Err(err), reply, id, key, context.wall);
                return None;
            }
            // 此处尚未签发服务对象；预留只由既有 worker 处理。
            match context.node.reserve_service_sequence_if_needed() {
                Ok(false) => {}
                Ok(true) => {
                    let trail = self.trail(method, principal, attempt);
                    self.finish_execution(
                        trail,
                        Err(Error::Rpc(RpcFailure::ServiceCommitBusy)),
                        reply,
                        id,
                        key,
                        context.wall,
                    );
                    return None;
                }
                Err(err) => {
                    let trail = self.trail(method, principal, attempt);
                    self.finish_execution(trail, Err(err), reply, id, key, context.wall);
                    return None;
                }
            }
            let submitted = submit_object(method, params, context);
            match submitted {
                Ok(object_id) => {
                    self.pending = Some(Pending::Service {
                        object_id,
                        method,
                        principal,
                        attempt,
                        reply,
                        id,
                        key,
                    });
                }
                Err(err) if !context.node.service_pending() => {
                    let trail = self.trail(method, principal, attempt);
                    self.finish_execution(trail, Err(err), reply, id, key, context.wall);
                }
                Err(_) if self.audit_enabled && self.audit.is_some() => {
                    let trail = self.trail(method, principal, attempt);
                    let journal = self.journal.take();
                    self.observe_unknown(
                        journal,
                        trail,
                        reply,
                        id,
                        "The request outcome is unknown",
                    );
                }
                Err(_) => {
                    let _ = reply.send(error(
                        id,
                        "RESULT_UNKNOWN",
                        "The request outcome is unknown",
                    ));
                }
            }
            return None;
        }
        if authorization.is_ok()
            && matches!(
                method,
                Method::TicketsIssue | Method::TicketsRevoke | Method::RejoinImport
            )
        {
            let wall = context.wall;
            let worker = if method == Method::RejoinImport {
                authorized(context.node)
                    .and_then(|state| self.rejoin.import(params, state, principal, wall))
                    .map(|publish| tokio::task::spawn_blocking(move || (None, publish())))
            } else {
                let network = context.node.trust.network;
                admin_artifacts::issuance(params, method == Method::TicketsRevoke, network)
                    .and_then(|(reference, claims)| {
                        let mut authority = self
                            .authority
                            .take()
                            .ok_or(Error::Rpc(RpcFailure::SignerUnavailable))?;
                        Ok(tokio::task::spawn_blocking(move || {
                            let result = authority.sign(reference, claims, wall);
                            (Some(authority), result)
                        }))
                    })
            };
            match worker {
                Ok(worker) => {
                    self.pending = Some(Pending::Artifact {
                        worker,
                        method,
                        principal,
                        attempt,
                        reply,
                        id,
                        key,
                    })
                }
                Err(error) => {
                    let trail = self.trail(method, principal, attempt);
                    self.finish_execution(trail, Err(error), reply, id, key, wall);
                }
            }
            return None;
        }
        let executed = authorization.and_then(|()| {
            if method == Method::ConfigReload {
                fields(&params, &["base_generation", "patch", "durable"])?;
                let applied = self.reload.as_mut().ok_or(INTERNAL)?.apply(
                    integer(&params, "base_generation")?,
                    &params["patch"],
                    params["durable"].as_bool().ok_or(BAD)?,
                    context,
                )?;
                Ok(applied)
            } else if method.is_connectivity_reload() {
                let reload = self.reload.as_mut().ok_or(INTERNAL)?;
                let (generation, patch) = connectivity_patch(method, params, reload)?;
                reload.apply(generation, &patch, false, context)
            } else {
                self.execute(method, params, &mut target, admin, context)
                    .map(reload::Apply::Complete)
            }
        });
        let executed = match executed {
            Ok(reload::Apply::Write { worker, prepared }) => {
                self.pending = Some(Pending::Reload {
                    worker,
                    prepared,
                    reply,
                    id,
                    key,
                    principal,
                    attempt,
                });
                return None;
            }
            Ok(reload::Apply::Complete(value)) => Ok(value),
            Err(err) => Err(err),
        };
        let trail = self.trail(method, principal, attempt);
        self.finish_execution(trail, executed, reply, id, key, context.wall);
        None
    }

    fn finish_execution(
        &mut self,
        mut trail: Trail,
        executed: Outcome,
        reply: Sender<Value>,
        id: Value,
        key: String,
        wall: u64,
    ) {
        if let Err(error @ Error::OutcomeUnknown { .. }) = executed {
            let response = failure(id.clone(), error);
            let journal = self.journal.take().expect("keyed request has journal");
            self.persist_unknown(journal, trail, reply, id, response, wall);
            return;
        }
        let (response, retryable) = match executed {
            Ok(value) => (result(id.clone(), value), false),
            Err(err) => {
                // 服务与访客对象共用一个存储 worker；忙碌是可重试的暂时状态。
                let retryable = matches!(
                    (trail.method, &err),
                    (
                        Method::ConnectivityStun,
                        Error::Rpc(RpcFailure::StunRateLimited)
                    ) | (Method::RejoinPrepare, Error::Rpc(RpcFailure::RejoinBusy))
                ) || (trail.method.is_reload()
                    && matches!(&err, Error::Rpc(RpcFailure::ReloadBusy)))
                    || (trail.method.is_proposal()
                        && matches!(&err, Error::Rpc(RpcFailure::ManagementProposalQueueFull)))
                    || (trail.method.is_object_write()
                        && matches!(&err, Error::Rpc(RpcFailure::ServiceCommitBusy)));
                let err = if trail.method == Method::ProxyStart {
                    proxy_failure(err)
                } else {
                    err
                };
                let mut response = failure(id.clone(), err);
                if !retryable {
                    response["error"]["retryable"] = json!(false);
                }
                (response, retryable)
            }
        };
        let reason = response
            .get("error")
            .and_then(|error| error.get("code"))
            .and_then(Value::as_str)
            .map(audit_reason);
        let mut journal = self.journal.take().expect("写请求需要日志");
        let mut saved = response.clone();
        saved["id"] = Value::Null;
        if let Some(value) = saved.get_mut("result").and_then(Value::as_object_mut) {
            match trail.method {
                Method::PeeringTransitIssue => {
                    value.remove("grant");
                }
                Method::TicketsIssue | Method::TicketsRevoke => {
                    value.remove("ticket");
                }
                Method::RejoinPrepare => {
                    value.remove("request");
                }
                _ => {}
            }
        }
        let worker = tokio::task::spawn_blocking(move || {
            // 先持久审计终态；失败则不碰 journal intent，回读保持未知且 key 不被释放。
            // 未知与写失败只由 durable 记录、未终结 attempt 和 RPC 结果表达，不写日志。
            let audited = match reason {
                Some(reason) => trail.failed(wall, reason),
                None => trail.succeeded(wall),
            };
            let result = match audited {
                Ok(()) => journal.run_write(|journal| {
                    if retryable {
                        journal.forget(&key)
                    } else {
                        journal.complete(&key, saved)
                    }
                }),
                Err(error) => Err(error),
            };
            (journal, trail, result)
        });
        self.pending = Some(Pending::Outcome {
            worker,
            reply,
            id,
            response,
        });
    }

    pub async fn poll_journal(&mut self, context: &mut Context<'_>) -> Option<Stop> {
        let finished = match self.pending.as_ref() {
            Some(Pending::Intent { worker, .. }) => {
                worker.is_finished() && !context.node.service_pending()
            }
            Some(Pending::Reload { worker, .. }) => worker.is_finished(),
            Some(Pending::Artifact { worker, .. }) => worker.is_finished(),
            Some(Pending::Service { .. }) => !context.node.service_pending(),
            Some(Pending::Outcome { worker, .. }) => worker.is_finished(),
            None => false,
        };
        if !finished {
            return None;
        }
        match self.pending.take().expect("已检查任务") {
            Pending::Intent { worker, request } => match worker.await {
                Ok((journal, audit, result)) => {
                    self.records = Some(journal.view());
                    self.journal = Some(journal);
                    self.audit = audit;
                    match result {
                        Ok(attempt) => self.finish_intent(request, attempt, context),
                        Err(err) => {
                            self.records = self.journal.as_ref().map(Journal::view);
                            let response =
                                if matches!(err, Error::Rpc(RpcFailure::ResourceExhausted)) {
                                    failure(request.id, err)
                                } else {
                                    error(
                                        request.id,
                                        "INTERNAL",
                                        "Request was not sent to the owner",
                                    )
                                };
                            let _ = request.reply.send(response);
                            None
                        }
                    }
                }
                Err(_) => {
                    let _ = request.reply.send(error(
                        request.id,
                        "INTERNAL",
                        "Request was not sent to the owner",
                    ));
                    None
                }
            },
            Pending::Reload {
                worker,
                prepared,
                reply,
                id,
                key,
                principal,
                attempt,
            } => {
                match worker.await {
                    Ok(written) => {
                        context.wall = management_wall(context.node, context.wall, context.now);
                        let executed = self
                            .reload
                            .as_mut()
                            .expect("重载状态存在")
                            .finish_write(*prepared, written, context);
                        let trail = self.trail(Method::ConfigReload, principal, attempt);
                        self.finish_execution(trail, executed, reply, id, key, context.wall);
                    }
                    Err(_) => {
                        self.reload.as_mut().expect("重载状态存在").unknown_write();
                        if self.audit_enabled && self.audit.is_some() {
                            let trail = self.trail(Method::ConfigReload, principal, attempt);
                            let journal = self.journal.take();
                            self.observe_unknown(
                                journal,
                                trail,
                                reply,
                                id,
                                "The request outcome is unknown",
                            );
                        } else {
                            let _ = reply.send(error(
                                id,
                                "RESULT_UNKNOWN",
                                "The request outcome is unknown",
                            ));
                        }
                    }
                }
                None
            }
            Pending::Artifact {
                worker,
                method,
                principal,
                attempt,
                reply,
                id,
                key,
            } => {
                let executed = match worker.await {
                    Ok((authority, result)) => {
                        if let Some(authority) = authority {
                            self.authority = Some(authority);
                        }
                        result.and_then(|value| {
                            if method == Method::TicketsRevoke {
                                let encoded = value["ticket"].as_str().ok_or(INTERNAL)?;
                                let bytes = decode_base64(encoded, TICKET_LEN)?;
                                let ticket = Ticket::decode(&bytes)?;
                                context.wall =
                                    management_wall(context.node, context.wall, context.now);
                                context.node.publish_member_ticket(
                                    ticket,
                                    context.wall,
                                    context.now,
                                )?;
                            }
                            Ok(value)
                        })
                    }
                    Err(error) => Err(bee_core::UncertainOperation::Management.caused_by(error)),
                };
                let trail = self.trail(method, principal, attempt);
                self.finish_execution(trail, executed, reply, id, key, context.wall);
                None
            }
            Pending::Service {
                object_id,
                method,
                principal,
                attempt,
                reply,
                id,
                key,
            } => {
                match context.node.service_store_contains(object_id) {
                    Ok(true) => {
                        let trail = self.trail(method, principal, attempt);
                        self.finish_execution(
                            trail,
                            encode(ObjectCommit {
                                object_id,
                                state: OperationState::Committed,
                            }),
                            reply,
                            id,
                            key,
                            context.wall,
                        );
                    }
                    _ => {
                        if self.audit_enabled && self.audit.is_some() {
                            let trail = self.trail(method, principal, attempt);
                            let journal = self.journal.take();
                            self.observe_unknown(
                                journal,
                                trail,
                                reply,
                                id,
                                "The service commit could not be confirmed",
                            );
                        } else {
                            let _ = reply.send(error(
                                id,
                                "RESULT_UNKNOWN",
                                "The service commit could not be confirmed",
                            ));
                        }
                    }
                }
                None
            }
            Pending::Outcome {
                worker,
                reply,
                id,
                response,
            } => {
                let persisted = match worker.await {
                    Ok((journal, mut trail, persisted)) => {
                        self.records = Some(journal.view());
                        self.journal = Some(journal);
                        self.audit = trail.audit.take();
                        persisted.is_ok()
                    }
                    Err(_) => false,
                };
                let response = if persisted {
                    response
                } else {
                    error(
                        id,
                        "RESULT_UNKNOWN",
                        "The request outcome could not be persisted",
                    )
                };
                let _ = reply.send(response);
                None
            }
        }
    }

    pub async fn shutdown_journal(&mut self) {
        match self.pending.take() {
            Some(Pending::Intent { worker, request }) => {
                let response = match worker.await {
                    Ok((journal, audit, result)) => {
                        self.records = Some(journal.view());
                        self.journal = Some(journal);
                        self.audit = audit;
                        match result {
                            Ok(attempt) => {
                                let principal = principal_id(
                                    &request.admin.expect("keyed write requires an admin").public,
                                )
                                .0;
                                let trail = self.trail(request.method, principal, attempt);
                                if self.observe(trail, true).await.is_err() {
                                    eprintln!("MANAGEMENT_AUDIT_TERMINAL_UNCONFIRMED");
                                }
                                error(request.id, "RESULT_UNKNOWN", "Daemon is stopping")
                            }
                            Err(err @ Error::Rpc(RpcFailure::ResourceExhausted)) => {
                                failure(request.id, err)
                            }
                            Err(_) => {
                                error(request.id, "INTERNAL", "Request was not sent to the owner")
                            }
                        }
                    }
                    Err(_) => error(request.id, "INTERNAL", "Request was not sent to the owner"),
                };
                let _ = request.reply.send(response);
            }
            Some(Pending::Reload {
                worker,
                reply,
                id,
                principal,
                attempt,
                ..
            }) => {
                let _ = worker.await;
                self.reload.as_mut().expect("重载状态存在").unknown_write();
                let trail = self.trail(Method::ConfigReload, principal, attempt);
                warn_observation(self.observe(trail, false).await);
                let _ = reply.send(error(id, "RESULT_UNKNOWN", "Daemon is stopping"));
            }
            Some(Pending::Artifact {
                worker,
                method,
                principal,
                attempt,
                reply,
                id,
                ..
            }) => {
                let _ = worker.await;
                let trail = self.trail(method, principal, attempt);
                warn_observation(self.observe(trail, false).await);
                let _ = reply.send(error(id, "RESULT_UNKNOWN", "Daemon is stopping"));
            }
            Some(Pending::Service {
                method,
                principal,
                attempt,
                reply,
                id,
                ..
            }) => {
                let trail = self.trail(method, principal, attempt);
                warn_observation(self.observe(trail, false).await);
                let _ = reply.send(error(id, "RESULT_UNKNOWN", "Daemon is stopping"));
            }
            Some(Pending::Outcome {
                worker,
                reply,
                id,
                response,
            }) => {
                let persisted = match worker.await {
                    Ok((journal, mut trail, result)) => {
                        self.records = Some(journal.view());
                        self.journal = Some(journal);
                        self.audit = trail.audit.take();
                        result.is_ok()
                    }
                    Err(_) => false,
                };
                let _ = reply.send(if persisted {
                    response
                } else {
                    if self.audit_enabled {
                        eprintln!("MANAGEMENT_RESULT_UNKNOWN");
                    }
                    error(
                        id,
                        "RESULT_UNKNOWN",
                        "The request outcome could not be persisted",
                    )
                });
            }
            None => {}
        }
    }

    pub async fn shutdown_reload(&mut self) -> Result<()> {
        match &mut self.reload {
            Some(reload) => reload.shutdown().await,
            None => Ok(()),
        }
    }

    fn wait(
        &mut self,
        params: Value,
        id: Value,
        reply: Sender<Value>,
        admin: AdminAccess,
        node: &Node,
        now: u64,
    ) {
        let params = match typed::<Wait>(params) {
            Ok(params) if params.timeout_ms <= 30_000 => params,
            _ => {
                let _ = reply.send(failure(id, BAD));
                return;
            }
        };
        let deadline = now.saturating_add(u64::from(params.timeout_ms));
        let waiter = Waiter {
            params,
            deadline,
            id,
            reply,
            admin,
        };
        if let Some(response) = wait_result(&waiter, node, now) {
            let _ = waiter.reply.send(response);
        } else {
            self.waiters.retain(|waiter| !waiter.reply.is_closed());
            if self.waiters.len() >= MAX_WAITERS
                || self
                    .waiters
                    .iter()
                    .filter(|waiter| {
                        waiter.admin.public == admin.public && waiter.admin.network == admin.network
                    })
                    .count()
                    >= 4
            {
                let _ = waiter.reply.send(failure(
                    waiter.id,
                    Error::Rpc(RpcFailure::ResourceExhausted),
                ));
            } else {
                self.waiters.push(waiter);
            }
        }
    }

    /// 登记一条订阅位置并用本次授权视图发首帧。首帧与后续帧走同一个 `deliver`，在同一
    /// 授权视图上鉴权并发帧。未知事件、未知字段和额外幂等 key 已在授权前被拒；这里不发
    /// 新持久化，也不改治理。
    ///
    /// 首帧不适用“提交进行中暂不发”的规则：初始授权不可用立即失败。
    fn subscribe(
        &mut self,
        params: Value,
        id: Value,
        reply: Sender<Value>,
        admin: AdminAccess,
        context: &mut Context<'_>,
        subscription: Subscription,
    ) {
        let Ok(Subscribe {
            event: SubscribeEvent::CommitPersisted,
        }) = typed::<Subscribe>(params)
        else {
            let _ = reply.send(failure(id, BAD));
            return;
        };
        let Subscription::Open { number, alive } = subscription else {
            let _ = reply.send(failure(id, BAD));
            return;
        };
        let now = context.now;
        // 已离开、已完成或已到期的位置先清理，释放它们持有的 oneshot。
        self.streams.retain(|stream| {
            stream.alive()
                && now < stream.deadline
                && !stream.reply.as_ref().is_some_and(Sender::is_closed)
        });
        if self.streams.len() >= MAX_STREAMS {
            let _ = reply.send(failure(id, Error::Rpc(RpcFailure::ResourceExhausted)));
            return;
        }
        let index = self.streams.len();
        self.streams.push(Stream {
            number,
            admin,
            id,
            subscribed: false,
            epoch: 0,
            seq: 0,
            deadline: now.saturating_add(STREAM_MS),
            alive,
            reply: Some(reply),
        });
        let wall = management_wall(context.node, context.wall, now);
        let _ = self.deliver(index, context.node, wall);
    }

    /// 处理连接层构造的后续拉取。外部 JSON 无法选到它。owner 不在这里等待客户端：
    /// 没有下一条提交时只保留这条 oneshot，由 `tick` 在同一轮重新鉴权后交付。
    pub fn subscription(
        &mut self,
        number: u64,
        subscription: Subscription,
        reply: Sender<Value>,
        context: &mut Context<'_>,
    ) {
        let Some(index) = self
            .streams
            .iter()
            .position(|stream| stream.number == number)
        else {
            // 位置已清理（到期、停机或已终止）：让连接自行结束，不留等待。
            return;
        };
        if context.now >= self.streams[index].deadline {
            self.streams.swap_remove(index);
            return;
        }
        let Subscription::Next { epoch, seq, .. } = subscription else {
            return;
        };
        // 位置与连接发来的上一次响应必须一致。
        let matches = self.streams[index].epoch == epoch && self.streams[index].seq == seq;
        let waiting = self.streams[index].reply.is_some();
        if !matches {
            let stream = self.streams.swap_remove(index);
            let _ = reply.send(error(
                stream.id,
                "CURSOR_EXPIRED",
                "List changed or cursor expired; start again",
            ));
            return;
        }
        if waiting {
            return;
        }
        self.streams[index].reply = Some(reply);
        let wall = management_wall(context.node, context.wall, context.now);
        let _ = self.deliver(index, context.node, wall);
    }

    /// 对一条等待位置重新鉴权并交付首帧或下一帧，或者结束、保持等待。
    /// 返回 `true` 表示该位置已被移除。
    fn deliver(&mut self, index: usize, node: &Node, wall: u64) -> bool {
        // 连接已离开：丢弃位置和它可能持有的 oneshot，不走到写侧。
        if !self.streams[index].alive() {
            drop(self.streams.swap_remove(index));
            return true;
        }
        match stream_emit(&self.streams[index], node, wall) {
            Emit::Wait => false,
            Emit::Subscribed { epoch, seq, value } => {
                let stream = &mut self.streams[index];
                stream.subscribed = true;
                stream.epoch = epoch;
                stream.seq = seq;
                if let Some(reply) = stream.reply.take() {
                    let _ = reply.send(value);
                }
                false
            }
            Emit::Frame { next, value } => {
                let stream = &mut self.streams[index];
                stream.seq = next;
                if let Some(reply) = stream.reply.take() {
                    let _ = reply.send(value);
                }
                false
            }
            Emit::Close(err) => {
                let stream = self.streams.swap_remove(index);
                if let Some(reply) = stream.reply {
                    let _ = reply.send(failure(stream.id, err));
                }
                true
            }
        }
    }

    pub fn cancel_waiters(&mut self) {
        // 停机时一并释放订阅位置：等待中的 oneshot 被丢弃，连接不会挂着。
        self.streams.clear();
        for waiter in self.waiters.drain(..) {
            let _ = waiter
                .reply
                .send(error(waiter.id, "RESULT_UNKNOWN", "Daemon is stopping"));
        }
    }

    pub async fn tick(&mut self, node: &mut Node, wall: u64, now: u64) {
        self.rejoin.expire();
        if let Some(reload) = &mut self.reload {
            reload.tick(node, now).await;
        }
        let wall = management_wall(node, wall, now);
        let mut index = 0;
        while index < self.waiters.len() {
            let waiter = &self.waiters[index];
            if waiter.reply.is_closed() {
                self.waiters.swap_remove(index);
            } else if let Err(err) = authorize(
                Method::ManagementWaitCommit,
                (&json!({}), &mut Authorized::default()),
                Some(waiter.admin),
                node,
                wall,
                false,
                None,
            ) {
                let waiter = self.waiters.swap_remove(index);
                let _ = waiter.reply.send(failure(waiter.id, err));
            } else if let Some(response) = wait_result(waiter, node, now) {
                let _ = self.waiters.swap_remove(index).reply.send(response);
            } else {
                index += 1;
            }
        }
        // 同一轮对每条等待位置重新鉴权：撤权拒绝，有下一条持久记录则发放，到期则清理。
        // 首帧未发出的位置也在这里首次发帧，因此首帧与后续帧走同一条鉴权路径。
        let mut index = 0;
        while index < self.streams.len() {
            let expired = {
                let stream = &self.streams[index];
                !stream.alive()
                    || now >= stream.deadline
                    || stream.reply.as_ref().is_some_and(Sender::is_closed)
            };
            if expired {
                self.streams.swap_remove(index);
                continue;
            }
            if self.streams[index].reply.is_none() {
                index += 1;
                continue;
            }
            if !self.deliver(index, node, wall) {
                index += 1;
            }
        }
    }

    fn mac(&self, purpose: &[u8], context: &[u8], body: &[u8]) -> HmacSha256 {
        let mut mac = HmacSha256::new_from_slice(&self.secret).expect("fixed key");
        for value in [purpose, context, body] {
            mac.update(&(value.len() as u64).to_be_bytes());
            mac.update(value);
        }
        mac
    }
    fn token(&self, purpose: &[u8], context: &[u8], body: &[u8; 12]) -> String {
        let mut bytes = Vec::with_capacity(44);
        bytes.extend_from_slice(body);
        bytes.extend_from_slice(&self.mac(purpose, context, body).finalize().into_bytes());
        hex(&bytes)
    }
    fn token_body(&self, purpose: &[u8], context: &[u8], token: &str, now: u64) -> Option<u32> {
        let bytes = decode::<44>(token).ok()?;
        let body = &bytes[..12];
        self.mac(purpose, context, body)
            .verify_slice(&bytes[12..])
            .ok()?;
        let deadline = u64::from_be_bytes(body[..8].try_into().ok()?);
        (now < deadline).then(|| u32::from_be_bytes(body[8..].try_into().expect("four bytes")))
    }
    fn new_token(&self, purpose: &[u8], context: &[u8], now: u64, offset: u32) -> String {
        let mut body = [0; 12];
        body[..8].copy_from_slice(&now.saturating_add(TOKEN_MS).to_be_bytes());
        body[8..].copy_from_slice(&offset.to_be_bytes());
        self.token(purpose, context, &body)
    }

    fn execute(
        &mut self,
        method: Method,
        params: Value,
        target: &mut Authorized,
        admin: Option<AdminAccess>,
        context: &mut Context<'_>,
    ) -> Outcome {
        let (wall, now) = (context.wall, context.now);
        let running = &context.running;
        let node = &mut *context.node;
        match method {
            Method::NodeStatus => {
                fields(&params, &["peering_target"])?;
                let target = params
                    .get("peering_target")
                    .map(|value| value.as_str().ok_or(BAD)?.parse().map_err(|_| BAD))
                    .transpose()?;
                serde_json::to_value(NodeStatusResponse {
                    node: node.status(wall),
                    platform: node.platform_status(now),
                    alias: Some(node.alias.clone()),
                    ready: Some(true),
                    peers: Some(crate::status::peer_status(node)),
                    management: Some(management_status(node)),
                    peering: Some(super::runtime::peering_status(node, wall, now, target)),
                    head: Some(node.management_state().map(head_ref)),
                    bind: Some(node.addresses()?),
                    transport: node.transport_status.clone(),
                    connectivity_summary: Some(connectivity::status(node, now)),
                    mode: None,
                    tun: None,
                    members: None,
                    neighbors: None,
                })
                .map_err(|_| INTERNAL)
            }
            Method::NodeStop => Err(BAD),
            Method::NodeBenchStart => {
                let p: BenchStart = typed(params)?;
                let channel = p
                    .channel
                    .as_deref()
                    .map(crate::bench::channel)
                    .transpose()
                    .map_err(|_| BAD)?;
                let peer = match p.target.parse::<std::net::IpAddr>() {
                    Ok(address) if address.to_string() == p.target => {
                        context.bridge.bench_resolve(node, address, now)?
                    }
                    Ok(_) => return Err(BAD),
                    Err(_) => decode::<32>(&p.target).map_err(|_| BAD)?,
                };
                if peer == [0; 32] || peer == node.id() {
                    return Err(BAD);
                }
                let started = node.bench_start(peer, channel, now)?;
                let run_id = decode::<4>(started["run_id"].as_str().ok_or(INTERNAL)?)
                    .map_err(|_| INTERNAL)?;
                encode(BenchStarted {
                    run_id,
                    state: BenchStartState::Started,
                })
            }
            Method::NodeBenchStatus => {
                let p: BenchStatus = typed(params)?;
                let id = u32::from_be_bytes(p.run_id.0);
                if id == 0 {
                    return Err(BAD);
                }
                encode(node.typed_bench_status(id)?)
            }
            Method::GuestResource => encode(GuestResourceStatus {
                resource_id: guest_resource(&params, node.trust.network)?,
            }),
            Method::GuestBundle => {
                let p = guest_bundle(params)?;
                let state = authorized(node)?;
                let include_addresses = state.permits(
                    principal_id(&admin.ok_or(DENIED)?.public),
                    ALLOCATE_ADDRESSES,
                    Scope::Network,
                    wall,
                );
                encode(GuestBundleResult {
                    bundle: node.guest_bundle_read(
                        p.grant.0,
                        usize::from(p.index),
                        wall,
                        now,
                        include_addresses,
                    )?,
                })
            }
            Method::GuestPrepareAddresses => {
                let p = guest_bundle(params)?;
                let prepared =
                    node.prepare_guest_addresses(p.grant.0, usize::from(p.index), wall, now)?;
                encode(GuestAddressPreparation {
                    state: if prepared {
                        PreparationState::Active
                    } else {
                        PreparationState::Pending
                    },
                })
            }
            Method::PeeringTransitIssue => {
                encode(typed::<TransitIssue>(params)?.issue(node, wall, now)?)
            }
            Method::TicketsInspect => admin_artifacts::inspect(params, node, wall),
            Method::TicketsAdmit => admin_artifacts::admit(params, node, wall, now),
            Method::RejoinPrepare => self.rejoin.prepare(
                params,
                node,
                authorized(node)?,
                principal_id(&admin.ok_or(DENIED)?.public).0,
            ),
            Method::NodeDisconnect => {
                fields(&params, &["peer"])?;
                let peer = target.peer(&params)?;
                if peer == node.id() {
                    return Err(BAD);
                }
                node.disconnect_mesh(peer, wall, now)?;
                encode(NodeDisconnectResponse {
                    peer,
                    state: NodeDisconnectState::Requested,
                })
            }
            Method::ConnectivityStatus => {
                fields(&params, &[])?;
                serde_json::to_value(connectivity::status(node, now)).map_err(|_| INTERNAL)
            }
            Method::ConnectivityStun => {
                fields(&params, &["socket", "server"])?;
                let socket =
                    usize::try_from(runtime::number(&params, "socket")?).map_err(|_| BAD)?;
                let server = runtime::text(&params, "server")?.parse().map_err(|_| BAD)?;
                node.begin_stun(socket, server, now)?;
                encode(StunStarted {
                    state: StunStartState::Started,
                    socket,
                    server,
                })
            }
            Method::ConnectivityDhtSecretRotate => {
                fields(&params, &["overlap_ms"])?;
                let overlap = params
                    .get("overlap_ms")
                    .map(|value| value.as_u64().ok_or(BAD))
                    .transpose()?
                    .unwrap_or(0);
                if overlap > 600_000 {
                    return Err(BAD);
                }
                #[cfg(feature = "connectivity-dht")]
                {
                    node.rotate_discovery_secret(overlap)?;
                    encode(SecretRotation {
                        state: OperationState::Queued,
                        overlap_ms: overlap,
                    })
                }
                #[cfg(not(feature = "connectivity-dht"))]
                {
                    Err(Error::Rpc(RpcFailure::Unsupported))
                }
            }
            Method::ConfigGet => {
                fields(&params, &[])?;
                let mut value = self.reload.as_ref().ok_or(INTERNAL)?.get();
                value["head"] = json!(node.management_state().map(head_ref));
                Ok(value)
            }
            Method::ConfigValidate => {
                fields(&params, &["base_generation", "patch"])?;
                self.reload.as_ref().ok_or(INTERNAL)?.validate(
                    integer(&params, "base_generation")?,
                    &params["patch"],
                    node,
                    wall,
                    now,
                )
            }
            Method::ConfigReloadStatus => {
                fields(&params, &["reload_id"])?;
                self.reload
                    .as_ref()
                    .ok_or(INTERNAL)?
                    .status(runtime::text(&params, "reload_id")?)
            }
            Method::ManagementHead => {
                fields(&params, &["author_public", "capability_proof"])?;
                let state = authorized(node)?;
                let mut head = head(node, state)?;
                if params.get("author_public").is_some() {
                    let public = target.author_public(&params)?;
                    if admin.is_none_or(|access| access.public != public) {
                        return Err(DENIED);
                    }
                    head.next_author_seq = Some(state.next_author_sequence(principal_id(&public))?);
                }
                encode(head)
            }
            Method::ManagementSelf => {
                fields(&params, &[])?;
                let state = authorized(node)?;
                let admin = admin.ok_or(DENIED)?;
                let principal = principal_id(&admin.public);
                // Only this subject's own grants; another admin's rows stay invisible, so
                // the method cannot be used to enumerate the capability table.
                let grants: Vec<CapabilityGrant> = state
                    .configured_capabilities()
                    .filter(|(_, grant, _)| grant.subject == principal)
                    .map(|(id, grant, revoked)| CapabilityGrant {
                        grant: id,
                        mask: grant.mask,
                        scope: grant.scope,
                        not_before: grant.not_before,
                        expires: grant.expires,
                        revoked_by: revoked,
                        active: state.capability(&id, wall).is_some(),
                    })
                    .collect();
                encode(ManagementSelf {
                    public: admin.public,
                    principal,
                    root: admin.public == state.root(),
                    local_root: node.config_root_local(),
                    next_author_seq: state.next_author_sequence(principal)?,
                    grants,
                })
            }
            Method::ManagementOpStatus => {
                fields(&params, &["op_id"])?;
                op_status(node, &OpId::from_bytes(key(&params, "op_id")?))
            }
            Method::ManagementPrepareOp => {
                let op = typed::<PrepareOp>(params)?.into_unsigned();
                let state = authorized(node)?;
                if op.claims.network != state.network() || op.claims.epoch != state.epoch() {
                    return Err(BAD);
                }
                let input = op.signing_input()?;
                encode(PreparedOperation {
                    signing_input_base64: signing_input_base64(&input),
                    prepare_token: self.new_token(b"prepare", &Sha256::digest(&input), now, 0),
                    expires_at: wall.saturating_add(TOKEN_MS / 1000),
                })
            }
            Method::ManagementSubmitOp | Method::MembersAdd | Method::MembersRemove => {
                let (op, prepare_token) = parse_submit(method, params)?;
                let state = authorized(node)?;
                let id = op.id()?;
                if state.has_op(&id) {
                    return op_status(node, &id);
                }
                let (network, epoch) = (state.network(), state.epoch());
                let action = op.action.clone();
                let submitted = (|| {
                    if let Some(token) = prepare_token {
                        let input = op.signing_input()?;
                        if self
                            .token_body(b"prepare", &Sha256::digest(&input), &token, now)
                            .is_none()
                        {
                            return Err(BAD);
                        }
                    }
                    op.verify(network, epoch, wall)?;
                    node.submit_config(op, wall, now)
                })();
                if let Err(error) = &submitted {
                    let reason = match error {
                        Error::Governance(_)
                        | Error::ManagementState(_)
                        | Error::Capacity(_)
                        | Error::Identifier(_)
                        | Error::Invalid(_)
                        | Error::Rpc(_) => "GOVERNANCE_SUBMISSION_REJECTED",
                        _ => "GOVERNANCE_SUBMISSION_FAILED",
                    };
                    crate::management::log_governance_action(&action, "rejected", Some(reason));
                }
                submitted?;
                encode(QueuedSubmission::new(id))
            }
            Method::MembersGet => {
                fields(&params, &["node"])?;
                let state = authorized(node)?;
                let member = state
                    .member(&key(&params, "node")?, wall)
                    .ok_or(Error::Rpc(RpcFailure::NotFound))?;
                encode(MemberDetail {
                    head: head_ref(state),
                    member: MemberRecord::from(member),
                })
            }
            Method::AclEvaluate => {
                fields(&params, &["subject", "resource", "target_node"])?;
                let state = authorized(node)?;
                let subject = key(&params, "subject")?;
                let resource = target.resource(&params, "resource")?.try_into()?;
                let access = if params.get("target_node").is_some() {
                    let destination = key(&params, "target_node")?;
                    if node_resource(&destination) != resource {
                        return Err(BAD);
                    }
                    state
                        .node_acl(&subject, &destination, wall)
                        .unwrap_or(Access::Deny)
                } else {
                    state.acl(&subject, &resource, wall)
                };
                let verdict = match access {
                    Access::Allow => "allow",
                    Access::Deny => "deny",
                    Access::Absent => "absent",
                };
                let verdict = match verdict {
                    "allow" => AclVerdict::Allow,
                    "deny" => AclVerdict::Deny,
                    _ => AclVerdict::Absent,
                };
                encode(AclEvaluation {
                    head: head_ref(state),
                    verdict,
                })
            }
            // 两个只读运行状态：只读本机当前运行表与既有租约索引。
            Method::ProxyStatus => {
                fields(&params, &["service"])?;
                let service = target.resource(&params, "service")?;
                if let Some(view) = running.proxy(&service) {
                    return encode(view);
                }
                // 授权已确认；此处才检查该服务是否有可证明的已发布定义，未知与无权一致。
                if !node.service_definition_published(service, wall)? {
                    return Err(DENIED);
                }
                encode(ProxyStatus {
                    service,
                    running: false,
                    listen: None,
                    active: None,
                    accepted: None,
                    rejected: None,
                    bytes: None,
                    selections: None,
                    healthy: None,
                    backends: None,
                })
            }
            Method::ExposureStatus => {
                fields(&params, &["exposure"])?;
                let id = target.resource(&params, "exposure")?;
                let service = exposure_service(&id, node, running, wall)?;
                encode(running.exposure(&id).unwrap_or(ExposureStatus {
                    exposure: id,
                    service,
                    running: false,
                    listening: false,
                    listen: None,
                    active: None,
                    accepted: None,
                    rejected: None,
                    bytes: None,
                    selections: None,
                }))
            }
            // 只读当前本机已配置的转发绑定：按该精确服务资源（kind 1）过滤 Host 快照与已安装
            // 网络的交集。不报告 host 全局状态、地址、访客身份或公钥、密钥、日志、同一 Grant
            // 的其他能力项；配置已安装不保证可连通。
            Method::GuestStatus => {
                // 管理或服务写入在途时运行表可能尚未重建，不把过时快照当作当前配置态。
                if node.management_pending() || node.service_pending() {
                    return Err(UNAVAILABLE);
                }
                fields(&params, &["resource"])?;
                let resource = target.resource(&params, "resource")?;
                let bindings = running
                    .guest_bindings(&resource)
                    .into_iter()
                    .map(|(object_id, index)| GuestBindingStatus { object_id, index })
                    .collect::<Vec<_>>();
                encode(GuestStatus { resource, bindings })
            }
            // Exposure 启停只改本机运行表。启动沿用授权时同一映射：plan、来源、期限和原生
            // permit 都由既有 owner 路径给出，plan 解析出的服务与授权范围不同即拒绝。
            Method::ExposureStart => {
                fields(&params, &["exposure"])?;
                let id = target.resource(&params, "exposure")?;
                let service = exposure_service(&id, node, &context.running, wall)?;
                context
                    .running
                    .bind_exposure(node, id, Some(service), wall, now)?;
                encode(ExposureStateChange {
                    exposure: id,
                    state: ServiceLifecycle::Started,
                })
            }
            // 已知但不在运行表时原位返回同一结果；未知仍由第一道授权按既有状态语义拒绝。
            Method::ExposureStop => {
                fields(&params, &["exposure"])?;
                let id = target.resource(&params, "exposure")?;
                context.running.stop_exposure(id);
                encode(ExposureStateChange {
                    exposure: id,
                    state: ServiceLifecycle::Stopped,
                })
            }
            // 本机代理启停只改运行表：监听地址与 backend 全由既有 plan 派生，不接受自报。
            Method::ProxyStart => {
                fields(&params, &["service", "ipv6"])?;
                let service = target.resource(&params, "service")?;
                let family6 = params.get("ipv6").and_then(Value::as_bool).ok_or(BAD)?;
                let listen = context
                    .running
                    .bind_proxy(node, service, family6, wall, now)?;
                encode(ProxyStateChange {
                    service,
                    state: ServiceLifecycle::Started,
                    listen: Some(listen),
                })
            }
            // 已授权但当前不在运行表时同样报告 `stopped`：不以未命中运行表拒绝。
            Method::ProxyStop => {
                fields(&params, &["service"])?;
                let service = target.resource(&params, "service")?;
                let _ = context.running.stop_proxy(service);
                encode(ProxyStateChange {
                    service,
                    state: ServiceLifecycle::Stopped,
                    listen: None,
                })
            }
            Method::ServicesDefinitionTemplate => {
                fields(&params, &[])?;
                encode(ServiceDefinitionTemplate {
                    network: node.trust.network,
                    member_public: node.identity.public(),
                    usage: "service = first 16 bytes of BLAKE3(\"mesh-service-id-v1\\0\" || network || member_public || namespace)".to_owned(),
                })
            }
            Method::ServicesList | Method::ServicesCandidates => {
                self.service_list(method, params, admin.ok_or(DENIED)?, context)
            }
            Method::AuditList => self.audit_list(params, admin.ok_or(DENIED)?, wall, now),
            Method::GuestGrantStatus => {
                self.grant_status(params, target, admin.ok_or(DENIED)?, context)
            }
            // 本机固定形状的统计快照：直接读固定原子表，不触发主动采样，也不报告
            // endpoint、relay punch 事件或任何 peer、flow 个体内容。
            Method::ObservabilityStatistics => {
                fields(&params, &[])?;
                let snapshot = node.statistics_registry().snapshot(wall, now);
                encode(crate::management_rpc::observability_statistics(
                    self.statistics_mode,
                    snapshot,
                )?)
            }
            Method::ManagementCommits
            | Method::ManagementDns
            | Method::ManagementFirewallRules
            | Method::MembersList
            | Method::AclRules
            | Method::IpamPools
            | Method::IpamClaims
            | Method::IpamAddresses
            | Method::ManagementCapabilities
            | Method::ManagementConnectivityPolicies
            | Method::ObservabilityPaths
            | Method::ObservabilityNeighbors
            | Method::ObservabilityTopology
            | Method::ObservabilityRouting
            | Method::ObservabilityNodes
            | Method::NetworkExport => self.list(method, params, admin.ok_or(DENIED)?, context),
            Method::RequestsGet
            | Method::ManagementWaitCommit
            | Method::EventsSubscribe
            | Method::ConnectivityMappingSet
            | Method::ConnectivityDhtSet
            | Method::ConnectivitySeedsReplace
            | Method::ConfigReload
            | Method::ServicesDefinitionPut
            | Method::ServicesInstancePut
            | Method::ServicesPolicyPut
            | Method::ServicesWithdraw
            | Method::ExposureLease
            | Method::GuestGrant
            | Method::GuestRevoke
            | Method::TicketsIssue
            | Method::TicketsRevoke
            | Method::RejoinImport => Err(Error::Rpc(RpcFailure::Unsupported)),
        }
    }

    fn service_list(
        &self,
        method: Method,
        params: Value,
        admin: AdminAccess,
        context: &mut Context<'_>,
    ) -> Outcome {
        let (wall, now) = (context.wall, context.now);
        let state = authorized(context.node)?;
        let (seq, id) = state.head();
        let view = json!({"network":hex(&state.network()),"epoch":state.epoch().to_string(),"head_seq":seq.to_string(),"head_id":id.to_string(),"digest":hex(&state.digest()?)});
        let (cursor, limit, service) = if method == Method::ServicesList {
            let p: PageParams = typed(params)?;
            (p.cursor, p.limit, None)
        } else {
            let p: CandidateParams = typed(params)?;
            (p.cursor, p.limit, Some(p.service.0))
        };
        let limit = usize::from(limit.unwrap_or(50));
        if !(1..=100).contains(&limit) {
            return Err(BAD);
        }
        let mut items: Vec<Value> = if let Some(service) = service {
            context
                .node
                .service_candidates(service, wall, now)?
                .into_iter()
                .map(|candidate| {
                    encode(ServiceCandidateRecord {
                        node: candidate.target,
                        port: candidate.port,
                        definition: candidate.definition,
                        instance: candidate.instance,
                    })
                })
                .collect::<Result<Vec<_>>>()?
        } else {
            context
                .node
                .current_service_definitions(wall, now)?
                .into_iter()
                .map(|(id, definition)| {
                    encode(ServiceDefinitionRecord {
                        object_id: id,
                        service: definition.service,
                        namespace: definition.namespace,
                        virtual_port: definition.virtual_port,
                        delegates: definition
                            .delegates
                            .into_iter()
                            .map(|delegate| ServiceDelegateRecord {
                                node: delegate.node,
                                port: delegate.port,
                            })
                            .collect(),
                    })
                })
                .collect::<Result<Vec<_>>>()?
        };
        items.sort_unstable_by_key(Value::to_string);
        let mut binding = Sha256::new();
        binding.update(admin.network);
        binding.update(admin.public);
        binding.update(digest(&view));
        if let Some(service) = service {
            binding.update(service);
        }
        for item in &items {
            binding.update(digest(item));
        }
        let binding = binding.finalize();
        let start = self.offset(method, cursor.as_deref(), &binding, now)?;
        let more = start.saturating_add(limit) < items.len();
        self.page(Page {
            method,
            binding: &binding,
            items: items.into_iter().skip(start).take(limit).collect(),
            start,
            more,
            view,
            now,
            wall,
        })
    }

    /// 按精确服务资源查询健康的已发布存储中的访客授权声明。
    ///
    /// 每条只报告该资源上的声明期限和已存在的签名撤销记录；缺失记录不推断原因，也不报告会话、
    /// 可用性、其他资源、凭证或地址事实。游标绑定管理员、资源、视图和条目内容。
    fn grant_status(
        &self,
        params: Value,
        target: &mut Authorized,
        admin: AdminAccess,
        context: &mut Context<'_>,
    ) -> Outcome {
        let (wall, now) = (context.wall, context.now);
        let state = authorized(context.node)?;
        let (seq, id) = state.head();
        let view = json!({"network":hex(&state.network()),"epoch":state.epoch().to_string(),"head_seq":seq.to_string(),"head_id":id.to_string(),"digest":hex(&state.digest()?)});
        let resource = target.resource(&params, "resource")?;
        let mut params = params;
        params.as_object_mut().ok_or(BAD)?.remove("resource");
        let GrantStatusPage { cursor, limit } = typed(params)?;
        let limit = usize::from(limit.unwrap_or(50));
        if !(1..=100).contains(&limit) {
            return Err(BAD);
        }
        let rows = context.node.guest_grant_status(resource, wall)?;
        // `State::snapshot()` 已按对象 ID 顺序遍历事实，条目沿用该稳定顺序，不再二次排序。
        let items: Vec<Value> = rows
            .into_iter()
            .map(|row| {
                encode(GuestGrantStatusRecord {
                    object_id: row.object_id,
                    resource,
                    expires: row.expires,
                    expired: row.expired,
                    revocation: row.revocation,
                    revoked_by: row.revoked_by,
                })
            })
            .collect::<Result<Vec<_>>>()?;
        let mut binding = Sha256::new();
        binding.update(admin.network);
        binding.update(admin.public);
        binding.update(digest(&view));
        binding.update(resource);
        for item in &items {
            binding.update(digest(item));
        }
        let binding = binding.finalize();
        let method = Method::GuestGrantStatus;
        let start = self.offset(method, cursor.as_deref(), &binding, now)?;
        let more = start.saturating_add(limit) < items.len();
        self.page(Page {
            method,
            binding: &binding,
            items: items.into_iter().skip(start).take(limit).collect(),
            start,
            more,
            view,
            now,
            wall,
        })
    }

    /// 只读本机审计摘要窗口：不读磁盘，不写入，也不产生审计记录。
    ///
    /// 序号用规范十进制字符串，主体用定长小写 hex，方法、结果与固定原因码复用枚举序列化。
    /// 游标绑定认证网络、管理员公钥、方法、当前窗口边界和 `after_seq`；窗口一变化就
    /// `CURSOR_EXPIRED`，不另存快照。日志还没有任何记录时边界为 `null`/`null`。
    fn audit_list(&self, params: Value, admin: AdminAccess, wall: u64, now: u64) -> Outcome {
        let method = Method::AuditList;
        let AuditParams {
            cursor,
            limit,
            after_seq,
        } = typed(params)?;
        let limit = usize::from(limit.unwrap_or(50));
        if !(1..=100).contains(&limit) {
            return Err(BAD);
        }
        let Some(audit) = self.audit.as_ref().filter(|audit| !audit.degraded()) else {
            return if self.audit_enabled {
                // 审计曾启用但写入句柄已丢失：不把不可用解释为空日志。
                Err(UNAVAILABLE)
            } else {
                Err(Error::Rpc(RpcFailure::Unsupported))
            };
        };
        // 窗口为空时边界为 null/null；内部用 0 表示没有可跟的序号。
        let window = audit.window();
        let (oldest, latest) = window.unwrap_or((0, 0));
        let after = after_seq.map_or(0, |seq| seq.0);
        if after_seq.is_some_and(|seq| seq.0 < oldest.saturating_sub(1)) {
            // 0 允许作为起点；只有比 `oldest - 1` 更早才能确认那一段已不可见。
            // 不带 `after_seq` 的查询始终从整个可见窗口开始；大于 `latest` 返回空页。
            return Err(Error::Rpc(RpcFailure::CursorExpired));
        }
        let mut binding = Sha256::new();
        binding.update(admin.network);
        binding.update(admin.public);
        binding.update(oldest.to_be_bytes());
        binding.update(latest.to_be_bytes());
        binding.update(after.to_be_bytes());
        let binding = binding.finalize();
        let matched = audit
            .retained()
            .iter()
            .filter(|record| record.seq > after)
            .count();
        let start = self.offset(method, cursor.as_deref(), &binding, now)?;
        if start > matched {
            return Err(Error::Rpc(RpcFailure::CursorExpired));
        }
        let items = audit
            .retained()
            .iter()
            .filter(|record| record.seq > after)
            .skip(start)
            .take(limit)
            .map(audit_item)
            .collect::<Result<Vec<_>>>()?;
        let more = start.saturating_add(items.len()) < matched;
        self.page(Page {
            method,
            binding: &binding,
            items,
            start,
            more,
            view: audit_view(window),
            now,
            wall,
        })
    }

    fn list(
        &self,
        method: Method,
        params: Value,
        admin: AdminAccess,
        context: &Context<'_>,
    ) -> Outcome {
        let node = &*context.node;
        let (wall, now) = (context.wall, context.now);
        let local = method.is_observability();
        let state = if local {
            node.management_state()
                .filter(|state| !state.is_unavailable())
        } else {
            Some(authorized(node)?)
        };
        let view = state.map(|state| -> Result<Value> {
            let (seq, id) = state.head();
            let mut view = json!({"network":hex(&state.network()),"epoch":state.epoch().to_string(),"head_seq":seq.to_string(),"head_id":id.to_string(),"digest":hex(&state.digest()?)});
            // 压缩清空原生日志但保留检查点：只报「保留窗口从哪开始」，让读取方能区分
            // 「压缩到 seq N」与「从未提交」。它进入视图摘要，所以压缩后旧游标必然过期。
            if method == Method::ManagementCommits {
                view["retained_from"] = json!(state.retained_from().to_string());
            }
            Ok(view)
        }).transpose()?.unwrap_or(Value::Null);
        let mut binding = Sha256::new();
        binding.update(admin.network);
        binding.update(admin.public);
        binding.update(digest(&view));
        let PageParams { cursor, limit } = typed(params)?;
        let limit = usize::from(limit.unwrap_or(50));
        if !(1..=PAGE_LIMIT).contains(&limit) {
            return Err(BAD);
        }
        let items = if local {
            match method {
                Method::ObservabilityPaths => path_values(node, now)
                    .into_values()
                    .map(|(_, value)| value)
                    .collect(),
                Method::ObservabilityNeighbors => neighbor_values(node, wall, now),
                Method::ObservabilityNodes => {
                    let state = state.ok_or(UNAVAILABLE)?;
                    let mut nodes = BTreeMap::new();
                    let (seq, head) = state.head();
                    nodes.insert(
                        node.id(),
                        ObservabilityNodeRecord {
                            node_id: node.id(),
                            network: state.network(),
                            epoch: Some(state.epoch()),
                            head_seq: Some(seq),
                            head_id: Some(head),
                            digest: Some(state.digest()?),
                            ready: Some(node.management_ready()),
                            address_forwarding_ready: Some(node.managed_business_ready()),
                            kernel_route_version: node.kernel_route_version(),
                            business_materialized: Some(node.kernel_route_version().is_some()),
                            source: ObservabilityNodeSource::Local,
                            member: None,
                        },
                    );
                    for member in state.configured_members() {
                        if member.node != node.id() && state.member(&member.node, wall).is_some() {
                            let node_id = member.node;
                            nodes.insert(
                                node_id,
                                ObservabilityNodeRecord {
                                    node_id,
                                    network: state.network(),
                                    epoch: None,
                                    head_seq: None,
                                    head_id: None,
                                    digest: None,
                                    ready: None,
                                    address_forwarding_ready: None,
                                    kernel_route_version: None,
                                    business_materialized: None,
                                    source: ObservabilityNodeSource::LocalGovernance,
                                    member: Some(MemberRecord::from(member)),
                                },
                            );
                        }
                    }
                    nodes
                        .into_values()
                        .map(encode)
                        .collect::<Result<Vec<_>>>()?
                }
                // 一次性快照：item 恒为 1，`routing` 为 null 表示本机未启用路由广告。
                Method::ObservabilityRouting => vec![encode(ObservabilityRoutingRecord {
                    routing: node.routing_observation().map(RoutingObservation::from),
                })?],
                _ => topology_values(node, wall, now)?,
            }
        } else {
            let state = state.ok_or(UNAVAILABLE)?;
            // 只有地址和能力列表随时钟或本地状态变化，其他治理列表由链头绑定。
            if method.is_declaration_page() {
                let binding = binding.finalize();
                let start = self.offset(method, cursor.as_deref(), &binding, now)?;
                let (items, more) =
                    declarations::page(method, state, node.config_realm(), start, limit)?;
                return self.page(Page {
                    method,
                    binding: &binding,
                    items,
                    start,
                    more,
                    view,
                    now,
                    wall,
                });
            }
            match method {
                Method::IpamAddresses => {
                    let mut address_view = node.address_view().ok_or(UNAVAILABLE)?;
                    address_view.entries.sort_unstable_by_key(|entry| entry.id);
                    address_view
                        .entries
                        .into_iter()
                        .map(|entry| encode(AddressRecord::from(entry)))
                        .collect::<Result<Vec<_>>>()?
                }
                Method::ManagementCapabilities => state
                    .configured_capabilities()
                    .map(|(id, grant, revoked)| {
                        encode(CapabilityRecord {
                            grant: id,
                            subject: grant.subject,
                            mask: grant.mask,
                            scope: grant.scope,
                            not_before: grant.not_before,
                            expires: grant.expires,
                            revoked_by: revoked,
                            active: state.capability(&id, wall).is_some(),
                        })
                    })
                    .collect::<Result<Vec<_>>>()?,
                _ => unreachable!("list method checked"),
            }
        };
        for item in &items {
            binding.update(digest(item));
        }
        let binding = binding.finalize();
        let start = self.offset(method, cursor.as_deref(), &binding, now)?;
        let more = start.saturating_add(limit) < items.len();
        self.page(Page {
            method,
            binding: &binding,
            items: items.into_iter().skip(start).take(limit).collect(),
            start,
            more,
            view,
            now,
            wall,
        })
    }

    fn offset(
        &self,
        method: Method,
        cursor: Option<&str>,
        binding: &[u8],
        now: u64,
    ) -> Result<usize> {
        cursor
            .map(|cursor| {
                self.token_body(method.as_str().as_bytes(), binding, cursor, now)
                    .map(|offset| offset as usize)
                    .ok_or(Error::Rpc(RpcFailure::CursorExpired))
            })
            .transpose()
            .map(Option::unwrap_or_default)
    }
    fn page(&self, mut page: Page<'_>) -> Outcome {
        let mut bytes = 0;
        let count = page
            .items
            .iter()
            .take_while(|item| {
                bytes += serde_json::to_vec(item).map_or(PAGE_BYTES, |encoded| encoded.len()) + 1;
                bytes <= PAGE_BYTES
            })
            .count();
        if count < page.items.len() {
            if count == 0 {
                return Err(Error::Rpc(RpcFailure::ResourceExhausted));
            }
            page.items.truncate(count);
            page.more = true;
        }
        if !page.view.is_null() {
            page.view["observed_at"] = json!(page.wall.to_string());
        }
        let cursor = page.more.then(|| {
            self.new_token(
                page.method.as_str().as_bytes(),
                page.binding,
                page.now,
                (page.start + count) as u32,
            )
        });
        Ok(json!({"items":page.items,"next_cursor":cursor,"view":page.view}))
    }
}

struct Page<'a> {
    method: Method,
    binding: &'a [u8],
    items: Vec<Value>,
    start: usize,
    more: bool,
    view: Value,
    now: u64,
    wall: u64,
}

fn digest(value: &Value) -> [u8; 32] {
    // Sort object keys regardless of feature unification in serde_json.
    fn canonical(value: &Value, hash: &mut Sha256) {
        match value {
            Value::Object(map) => {
                hash.update(b"{");
                for (key, value) in map.iter().collect::<BTreeMap<_, _>>() {
                    hash.update(serde_json::to_string(key).expect("string"));
                    hash.update(b":");
                    canonical(value, hash);
                    hash.update(b",");
                }
                hash.update(b"}");
            }
            Value::Array(items) => {
                hash.update(b"[");
                for item in items {
                    canonical(item, hash);
                    hash.update(b",");
                }
                hash.update(b"]");
            }
            _ => hash.update(value.to_string()),
        }
    }
    let mut hash = Sha256::new();
    canonical(value, &mut hash);
    hash.finalize().into()
}
fn service_definition(
    dto: ServiceDefinitionPut,
    node: &Node,
) -> Result<(registry::Definition, u64)> {
    let service = registry::service_id(
        node.trust.network,
        &node.identity.public(),
        &dto.definition.namespace.0,
    );
    if dto
        .definition
        .service
        .is_some_and(|provided| provided.0 != service)
    {
        return Err(BAD);
    }
    Ok(dto.definition.into_parts(service))
}

fn service_scope(
    method: Method,
    params: &Value,
    node: &Node,
    wall: u64,
    recorded: bool,
) -> Result<Scope> {
    // 服务存储必须可用；管理账号的授权不替代本机成员的签名权限。
    node.service_store_healthy()?;
    match method {
        Method::ServicesDefinitionPut => {
            let dto: ServiceDefinitionPut = typed(params.clone())?;
            let (definition, expires) = service_definition(dto, node)?;
            definition.encode_body().map_err(|_| BAD)?;
            if !recorded && expires <= wall {
                return Err(BAD);
            }
            Ok(Scope::Resource(definition.service.try_into()?))
        }
        Method::ServicesInstancePut => {
            let dto: ServiceInstancePut = typed(params.clone())?;
            let instance: registry::Instance = dto.instance.into();
            instance.encode_body().map_err(|_| BAD)?;
            if instance.target != node.id() {
                return Err(BAD);
            }
            Ok(Scope::Resource(instance.service.try_into()?))
        }
        Method::ServicesWithdraw => {
            let dto: ServiceWithdraw = typed(params.clone())?;
            let revoke: bee_core::service::grant::Revocation = dto.into();
            revoke.encode_body().map_err(|_| BAD)?;
            node.service_revocation_scope(&revoke)
                .map(|scope| scope.unwrap_or(Scope::Network))
        }
        _ => Err(BAD),
    }
}

/// 访客授权声明：按 Core 的 wire 校验派生 GuestID、能力数量与顺序，并返回记录期限。
fn guest_grant(params: &Value, node: &Node, wall: u64, recorded: bool) -> Result<(Grant, u64)> {
    node.service_store_healthy()?;
    let dto: GuestGrantPut = typed(params.clone())?;
    let (grant, expires) = dto.grant.into_parts()?;
    grant.encode_body(node.trust.network).map_err(|_| BAD)?;
    // 已持久化的结果可以晚于声明期限回读，仍按当前权限重新授权。
    if !recorded && expires <= wall {
        return Err(BAD);
    }
    Ok((grant, expires))
}

/// Exposure 租约声明：存储健康与 Core 的结构校验先于授权；期限只在新请求验证。
///
/// 回读已持久结果时仍经过本函数与当前授权；晚期声明不因回读重新变成新请求，也不能因回读
/// 获得超出当前授权的权限。
fn exposure_lease(params: &Value, node: &Node, wall: u64, recorded: bool) -> Result<(Lease, u64)> {
    node.service_store_healthy()?;
    let dto: ExposureLeasePut = typed(params.clone())?;
    let (lease, expires) = dto.lease.into_parts()?;
    // 结构、严格 CIDR、顺序、重复和限额上限的唯一校验入口。
    lease.encode_body().map_err(|_| BAD)?;
    if !recorded && expires <= wall {
        return Err(BAD);
    }
    Ok((lease, expires))
}

/// 本机代理启动时监听已被占用属于状态冲突；其余已知拒绝在产生点已是强类型错误。
fn proxy_failure(err: Error) -> Error {
    match err {
        Error::Io(error) if error.kind() == std::io::ErrorKind::AddrInUse => {
            Error::Rpc(RpcFailure::Conflict)
        }
        other => other,
    }
}

/// ExposureID 到服务资源的唯一映射：优先当前运行项，其次已验证的纯读租约索引。
///
/// 运行项来自已经通过 `exposure_plan` 校验的 plan；未运行时只读接收或恢复时已验签的索引，
/// 不重新验签、不推进时钟。缺失、过期和歧义都与无权一致，绝不改写成别的服务；
/// 只有事实存储本身的读取失败保留为不可用。
fn exposure_service(
    id: &[u8; 16],
    node: &Node,
    running: &runtime::Running<'_>,
    wall: u64,
) -> Result<[u8; 16]> {
    match running.exposure_service(id) {
        Some(service) => Ok(service),
        None => node.exposure_lease_service(*id, wall),
    }
}

fn submit_object(method: Method, params: Value, context: &mut Context<'_>) -> Result<[u8; 32]> {
    let (wall, now) = (context.wall, context.now);
    match method {
        Method::ExposureLease => {
            let dto: ExposureLeasePut = typed(params)?;
            let (lease, expires) = dto.lease.into_parts()?;
            context
                .node
                .submit_exposure_lease(lease, expires, wall, now)
        }
        Method::GuestGrant => {
            let dto: GuestGrantPut = typed(params)?;
            let (grant, expires) = dto.grant.into_parts()?;
            context.node.submit_guest_grant(grant, expires, wall, now)
        }
        Method::GuestRevoke => {
            let dto: GuestRevoke = typed(params)?;
            context.node.submit_guest_revocation(dto.into(), wall, now)
        }
        Method::ServicesDefinitionPut => {
            let dto: ServiceDefinitionPut = typed(params)?;
            let (definition, expires) = service_definition(dto, context.node)?;
            context
                .node
                .submit_service_definition(definition, expires, wall, now)
        }
        Method::ServicesInstancePut => {
            let dto: ServiceInstancePut = typed(params)?;
            context
                .node
                .submit_service_instance(dto.instance.into(), wall, now)
        }
        Method::ServicesPolicyPut => {
            let (event, expires, _) =
                typed::<crate::management_rpc::PolicyPut>(params)?.into_scoped_parts()?;
            context.node.submit_policy(event, expires, wall, now)
        }
        Method::ServicesWithdraw => {
            let dto: ServiceWithdraw = typed(params)?;
            context
                .node
                .submit_service_withdrawal(dto.kind.into(), dto.target.0, wall, now)
        }
        _ => Err(BAD),
    }
}

fn authorize(
    method: Method,
    input: (&Value, &mut Authorized),
    admin: Option<AdminAccess>,
    node: &Node,
    wall: u64,
    recorded: bool,
    running: Option<&runtime::Running<'_>>,
) -> Result<()> {
    let (params, target) = input;
    let Some(admin) = admin else {
        if !method.is_public_read() {
            return Err(Error::Rpc(RpcFailure::Unsupported));
        }
        if method == Method::ManagementHead
            && (params.get("author_public").is_some() || params.get("capability_proof").is_some())
        {
            return Err(BAD);
        }
        return Ok(());
    };
    if admin.network != node.trust.network {
        return Err(DENIED);
    }
    if method == Method::NodeStop && !admin.local_operator {
        return Err(DENIED);
    }
    let state = match authorized(node) {
        Ok(state) => state,
        Err(_) if method == Method::NodeStop && admin.local_operator => return Ok(()),
        // 写盘期间只用已提交的权限判断能否排队，返回状态前由 tick 按新视图重新鉴权。
        Err(_)
            if method == Method::ManagementWaitCommit
                && node.management_pending()
                && !node.management_materialization_failed() =>
        {
            node.check_management_available().map_err(|_| UNAVAILABLE)?;
            committed(node)?
        }
        Err(err) => return Err(err),
    };
    if state.network() != admin.network {
        return Err(DENIED);
    }
    let principal = principal_id(&admin.public);
    let permits = |permission, scope| state.permits(principal, permission, scope, wall);
    let network = |permission| permits(permission, Scope::Network);
    let local = || {
        if admin.local_operator {
            Ok(())
        } else {
            Err(DENIED)
        }
    };
    let permitted = match method {
        Method::NodeDisconnect => permits(
            MANAGE_PEERING,
            Scope::Resource(node_resource(&target.peer(params)?)),
        ),
        Method::ConnectivityStatus
        | Method::ManagementConnectivityPolicies
        | Method::ManagementFirewallRules => network(MANAGE_PEERING),
        Method::NodeStop
        | Method::NodeBenchStart
        | Method::NodeBenchStatus
        | Method::ConnectivityStun
        | Method::ConnectivityDhtSecretRotate
        | Method::ConnectivityMappingSet
        | Method::ConnectivityDhtSet
        | Method::ConnectivitySeedsReplace
        | Method::PeeringTransitIssue => {
            local()?;
            network(MANAGE_PEERING)
        }
        Method::ConfigGet | Method::ConfigReloadStatus => {
            local()?;
            network(MANAGE_PEERING) && network(MANAGE_ACL)
        }
        Method::ConfigValidate | Method::ConfigReload => {
            local()?;
            if !network(MANAGE_PEERING) {
                return Err(DENIED);
            }
            let patch = reload::flatten(params.get("patch").ok_or(BAD)?)?;
            !patch.contains_key("packet_acl") || network(MANAGE_ACL)
        }
        Method::MembersGet | Method::MembersList => network(MANAGE_MEMBERS),
        Method::TicketsInspect | Method::TicketsIssue | Method::TicketsRevoke => {
            network(MANAGE_MEMBERS)
        }
        Method::TicketsAdmit | Method::RejoinPrepare | Method::RejoinImport => {
            local()?;
            network(MANAGE_MEMBERS)
        }
        Method::AclEvaluate => permits(
            MANAGE_ACL,
            Scope::Resource(target.resource(params, "resource")?.try_into()?),
        ),
        Method::AclRules => network(MANAGE_ACL),
        Method::IpamPools => network(MANAGE_IP_POOLS),
        Method::IpamAddresses | Method::IpamClaims => network(ALLOCATE_ADDRESSES),
        Method::ManagementHead => {
            if params.get("author_public").is_some() {
                let public = target.author_public(params)?;
                if public != admin.public {
                    return Err(DENIED);
                }
            }
            if network(DELEGATE_ADMIN) {
                true
            } else if params.get("author_public").is_some()
                && params.get("capability_proof").is_some()
            {
                let proof = OpId::from_bytes(key(params, "capability_proof")?);
                state
                    .capability(&proof, wall)
                    .is_some_and(|grant| grant.subject == principal)
            } else {
                false
            }
        }
        // Any authenticated admin may read its own identity: the response is filtered to the
        // caller's own principal and takes no parameters, so it widens no exposure. Requiring
        // a capability here would hide "what may I do" from exactly the admins who need it.
        Method::ManagementSelf => true,
        Method::ManagementPrepareOp
        | Method::ManagementSubmitOp
        | Method::MembersAdd
        | Method::MembersRemove => {
            if matches!(method, Method::MembersAdd | Method::MembersRemove)
                && !network(MANAGE_MEMBERS)
            {
                return Err(DENIED);
            }
            let op = if method == Method::ManagementPrepareOp {
                typed::<PrepareOp>(params.clone())?.into_unsigned()
            } else {
                parse_submit(method, params.clone())?.0
            };
            if matches!(
                &op.action,
                Action::SetDnsDomain(_)
                    | Action::SetNodeName { .. }
                    | Action::SetServiceName { .. }
                    | Action::SetDnsAlias { .. }
            ) {
                op.action.encode()?;
            }
            if op.author_public != admin.public {
                return Err(DENIED);
            }
            if method.is_proposal() && (recorded || state.has_op(&op.id()?)) {
                state
                    .recheck_recorded_proposal_authority(&op, wall)
                    .map_err(|_| DENIED)?;
            } else {
                state
                    .check_unsigned_authorization(&op, wall)
                    .map_err(|err| match err {
                        // 仅返回已通过对应权限和范围校验的对象冲突。
                        Error::Governance(
                            GovernanceError::Unavailable
                            | GovernanceError::MissingDependency
                            | GovernanceError::StaleRule
                            | GovernanceError::MissingRuleParent
                            | GovernanceError::RuleRemoved
                            | GovernanceError::PathVersionConflict
                            | GovernanceError::FirewallVersionConflict
                            | GovernanceError::DnsNameConflict
                            | GovernanceError::DnsNameAbsent
                            | GovernanceError::DnsServiceLimit
                            | GovernanceError::DnsAliasLimit
                            | GovernanceError::DnsAliasCycle
                            | GovernanceError::PeeringVersionConflict,
                        )
                        | Error::Capacity(_) => err,
                        Error::Governance(
                            GovernanceError::UnknownMember | GovernanceError::MemberRemoved,
                        ) if method == Method::MembersRemove => err,
                        Error::Invalid("MANAGEMENT_BAD_MEMBER_TERM")
                            if method == Method::MembersAdd =>
                        {
                            BAD
                        }
                        _ => DENIED,
                    })?;
            }
            true
        }
        Method::ServicesDefinitionPut | Method::ServicesInstancePut | Method::ServicesWithdraw => {
            let scope = service_scope(method, params, node, wall, recorded)?;
            let signer = principal_id(&node.identity.public());
            permits(PUBLISH_SERVICES, scope) && state.permits(signer, PUBLISH_SERVICES, scope, wall)
        }
        Method::ServicesPolicyPut => {
            node.service_store_healthy()?;
            let (event, expires, scope) =
                typed::<crate::management_rpc::PolicyPut>(params.clone())?.into_scoped_parts()?;
            if !recorded && expires <= wall {
                return Err(BAD);
            }
            let signer = principal_id(&node.identity.public());
            permits(PUBLISH_SERVICES, scope)
                && permits(MANAGE_ACL, scope)
                && ((event.key.resource_kind == 1 && event.effect != policy::Effect::Allow)
                    || state.permits(signer, MANAGE_ACL, scope, wall))
        }
        // 两个只读运行状态：授权只看治理 `PUBLISH_SERVICES` 的精确服务范围，未知与无权一致。
        // 运行项本身不解宽任何权限，也不代表服务可连通。
        Method::ProxyStatus => permits(
            PUBLISH_SERVICES,
            Scope::Resource(target.resource(params, "service")?.try_into()?),
        ),
        // 本机代理启停：管理员在精确服务资源上持有 `PUBLISH_SERVICES` 即可。启动的本机成员
        // 租约、治理 ACL、策略、监听地址和后端判定全留在既有 `service_proxy_plan` 路径，
        // 授权不提前检查对象是否存在。
        Method::ProxyStart | Method::ProxyStop => permits(
            PUBLISH_SERVICES,
            Scope::Resource(target.resource(params, "service")?.try_into()?),
        ),
        Method::ExposureStatus => {
            let running = running.ok_or(DENIED)?;
            let id = target.resource(params, "exposure")?;
            let service = exposure_service(&id, node, running, wall)?;
            permits(PUBLISH_SERVICES, Scope::Resource(service.try_into()?))
        }
        Method::ServicesList | Method::ServicesDefinitionTemplate => network(PUBLISH_SERVICES),
        // 审计摘要窗口只读 admin socket 的本机日志：逐页按当前状态要求全网 DELEGATE_ADMIN。
        Method::AuditList => network(DELEGATE_ADMIN),
        // 本机单类提交事件订阅：首帧与每帧发放都按当前全网 `DELEGATE_ADMIN` 鉴权。
        Method::EventsSubscribe => network(DELEGATE_ADMIN),
        // The query performs the looked-up method's authorization before reading its outcome.
        Method::RequestsGet => true,
        // 访客授权声明查询只覆盖该精确资源：逐页仍按当前状态要求同一资源上的 `MANAGE_ACL`。
        Method::GuestGrantStatus => permits(
            MANAGE_ACL,
            Scope::Resource(target.resource(params, "resource")?.try_into()?),
        ),
        // 访客运行绑定查询同范围：只看该精确服务资源（kind 1）当前下发的绑定。
        Method::GuestStatus => permits(
            MANAGE_ACL,
            Scope::Resource(target.resource(params, "resource")?.try_into()?),
        ),
        Method::GuestResource => permits(
            MANAGE_ACL,
            Scope::Resource(guest_resource(params, state.network())?.try_into()?),
        ),
        Method::GuestBundle => {
            let p = guest_bundle(params.clone())?;
            let descriptor = node.guest_bundle_descriptor(p.grant.0)?;
            if !descriptor.capabilities.iter().all(|cap| {
                bee_core::management::ResourceId::new(cap.resource)
                    .is_some_and(|id| permits(MANAGE_ACL, Scope::Resource(id)))
            }) {
                return Err(DENIED);
            }
            if usize::from(p.index) >= descriptor.capabilities.len() {
                return Err(BAD);
            }
            true
        }
        Method::GuestPrepareAddresses => {
            let p = guest_bundle(params.clone())?;
            if !network(ALLOCATE_ADDRESSES) {
                return Err(DENIED);
            }
            let descriptor = node.guest_bundle_descriptor(p.grant.0)?;
            descriptor
                .capabilities
                .get(usize::from(p.index))
                .is_some_and(|cap| {
                    cap.member == node.id()
                        && bee_core::management::ResourceId::new(cap.resource)
                            .is_some_and(|id| permits(MANAGE_ACL, Scope::Resource(id)))
                })
        }
        Method::ServicesCandidates => {
            let p: CandidateParams = typed(params.clone())?;
            permits(PUBLISH_SERVICES, Scope::Resource(p.service.0.try_into()?))
        }
        // 管理调用者对每个能力项的精确资源分别重新检查，不要求全网范围。
        Method::GuestGrant => {
            let (grant, _) = guest_grant(params, node, wall, recorded)?;
            grant.capabilities.iter().all(|cap| {
                bee_core::management::ResourceId::new(cap.resource)
                    .is_some_and(|id| permits(MANAGE_ACL, Scope::Resource(id)))
            })
        }
        // 访客撤销：已知 Grant 按现有能力项的精确资源，Guest 和本地未知目标要求全网范围。
        // 管理员与本机成员签名者都在当前状态上分别重验，已存在的同一撤销记录也不例外。
        Method::GuestRevoke => {
            let revoke: Revocation = typed::<GuestRevoke>(params.clone())?.into();
            revoke.encode_body().map_err(|_| BAD)?;
            let scopes = node.guest_revocation_scopes(&revoke)?;
            let signer = principal_id(&node.identity.public());
            scopes.into_iter().all(|(mask, scope)| {
                permits(mask, scope) && state.permits(signer, mask, scope, wall)
            })
        }
        // 本机 Exposure 租约声明只保存声明：管理员与本机成员签名者分别需要该租约所声明服务
        // 资源的 `PUBLISH_SERVICES`，与 ExposureID 无关。
        Method::ExposureLease => {
            let (lease, _) = exposure_lease(params, node, wall, recorded)?;
            let scope = Scope::Resource(lease.service.try_into()?);
            let signer = principal_id(&node.identity.public());
            permits(PUBLISH_SERVICES, scope) && state.permits(signer, PUBLISH_SERVICES, scope, wall)
        }
        // 启动要求管理员和实际本机成员签名者都在该 ExposureID 唯一可证明的服务资源上持有
        // `PUBLISH_SERVICES`。映射与 `exposure.status` 相同：未知、过期和歧义与无权一致，
        // 读取运行表和已验签租约索引都不推进时钟。
        Method::ExposureStart => {
            let running = running.ok_or(DENIED)?;
            let service =
                exposure_service(&target.resource(params, "exposure")?, node, running, wall)?;
            let scope = Scope::Resource(service.try_into()?);
            let signer = principal_id(&node.identity.public());
            permits(PUBLISH_SERVICES, scope) && state.permits(signer, PUBLISH_SERVICES, scope, wall)
        }
        // 停止只要求管理员在同一映射上持有 `PUBLISH_SERVICES`：不要求本机签名者，也没有
        // `local_operator` 例外；治理视图不可用时整条请求不可用。
        Method::ExposureStop => {
            let running = running.ok_or(DENIED)?;
            let service =
                exposure_service(&target.resource(params, "exposure")?, node, running, wall)?;
            permits(PUBLISH_SERVICES, Scope::Resource(service.try_into()?))
        }
        Method::NetworkExport => [
            DELEGATE_ADMIN,
            MANAGE_MEMBERS,
            MANAGE_ACL,
            MANAGE_IP_POOLS,
            ALLOCATE_ADDRESSES,
            MANAGE_PEERING,
        ]
        .into_iter()
        .all(network),
        Method::NodeStatus
        | Method::ManagementOpStatus
        | Method::ManagementWaitCommit
        | Method::ManagementCommits
        | Method::ManagementDns
        | Method::ManagementCapabilities
        | Method::ObservabilityPaths
        | Method::ObservabilityNeighbors
        | Method::ObservabilityTopology
        | Method::ObservabilityRouting
        | Method::ObservabilityStatistics
        | Method::ObservabilityNodes => network(DELEGATE_ADMIN),
    };
    if permitted { Ok(()) } else { Err(DENIED) }
}

/// 可见窗口边界：`seq` 从 1 开始连续递增，`oldest` 随保留数满后前移。
fn audit_view(window: Option<(u64, u64)>) -> Value {
    match window {
        Some((oldest, latest)) => {
            json!({"oldest_seq":oldest.to_string(),"latest_seq":latest.to_string()})
        }
        None => json!({"oldest_seq":Value::Null,"latest_seq":Value::Null}),
    }
}

/// 一条记录即一条摘要：只含序号、墙钟、主体、固定方法、结果、attempt 和固定原因码。
fn audit_item(record: &audit::Record) -> Result<Value> {
    encode(AuditRecord {
        seq: record.seq,
        wall: record.wall,
        principal: PrincipalId(record.principal),
        method: record.method,
        outcome: record.outcome,
        attempt: record.attempt,
        reason: record.reason,
    })
}

fn management_wall(node: &Node, wall: u64, now: u64) -> u64 {
    node.access_gate
        .management_view
        .as_ref()
        .map_or(wall, |view| wall.max(view.wall_at(Some(now))))
}

fn authorized(node: &Node) -> Result<&State> {
    node.authorized_config().map_err(|_| UNAVAILABLE)
}
fn committed(node: &Node) -> Result<&State> {
    node.management_state()
        .filter(|state| !state.is_unavailable())
        .ok_or(UNAVAILABLE)
}
fn head_ref(state: &State) -> HeadRef {
    let (seq, id) = state.head();
    HeadRef { seq, commit_id: id }
}
fn head(node: &Node, state: &State) -> Result<GovernanceHead> {
    let head = head_ref(state);
    Ok(GovernanceHead {
        seq: head.seq,
        commit_id: head.commit_id,
        network: state.network(),
        epoch: state.epoch(),
        governance_public: state.root(),
        realm: node.config_realm(),
        digest: state.digest()?,
        ready: node.management_ready(),
        local_root: node.config_root_local(),
        node_default: state.node_default().map(Into::into),
        next_author_seq: None,
    })
}
fn op_status(node: &Node, id: &OpId) -> Outcome {
    let state = committed(node)?;
    let seq = state.op_sequence(id);
    let commit = seq.and_then(|seq| {
        state
            .commit_id(seq)
            .map(|commit_id| OperationCommit { seq, commit_id })
    });
    let state_name = if seq.is_some() {
        OperationState::Committed
    } else if node.config_proposal_queued(id) {
        OperationState::Queued
    } else {
        OperationState::Unknown
    };
    encode(OperationStatus {
        op_id: *id,
        state: state_name,
        committed: seq.is_some(),
        commit,
        materialized: seq.is_some() && node.management_ready(),
        business_materialized: seq.is_some() && node.kernel_route_version().is_some(),
        head: head(node, state)?,
    })
}
fn wait_result(waiter: &Waiter, node: &Node, now: u64) -> Option<Value> {
    let id = &waiter.params.op_id.0;
    let state = match committed(node) {
        Ok(state) => state,
        Err(err) => return Some(failure(waiter.id.clone(), err)),
    };
    // 待提交的操作可能撤销调用者权限，超时也不能从旧视图返回详情。
    let pending = node.management_pending() && !node.management_ready();
    if !pending
        && state.op_sequence(id).is_some()
        && (!waiter.params.require_materialized || node.management_ready())
    {
        return Some(match op_status(node, id) {
            Ok(value) => result(waiter.id.clone(), value),
            Err(err) => failure(waiter.id.clone(), err),
        });
    }
    if now < waiter.deadline {
        return None;
    }
    let mut response = failure(waiter.id.clone(), Error::Rpc(RpcFailure::WaitTimeout));
    response["error"]["details"] = if pending {
        Value::Null
    } else {
        op_status(node, id).unwrap_or(Value::Null)
    };
    Some(response)
}
/// 成员行。
///
/// `resource` 是 `node_resource(node)`，ACL 表单需要它。`principal` 恒为 `null`：成员声明
/// 只存 NodeID，而 `NodeId = BLAKE3("mesh-node-id-v1\0" ‖ 公钥)` 是单向的，从 NodeID
/// 推不出公钥，也就推不出 `principal_id(公钥)`。字段保留在响应里是为形状稳定，不是占位。
fn member_value(member: MemberView) -> Result<Value> {
    encode(MemberRecord::from(member))
}
fn path_values(node: &Node, now: u64) -> BTreeMap<bee_core::PathId, (NodeId, Value)> {
    let metrics: BTreeMap<_, _> = node.path_metrics().into_iter().collect();
    node.mesh_path_views(now).into_iter().map(|path| {
        let (origin, route, family, fallback) = node.path_policy_status(&path, now);
        (path.path, (path.peer, json!({"path":hex(&path.path),"peer":hex(&path.peer),"next_hop":hex(&path.next_hop),
            "kind":if path.next_hop == path.peer {"direct"} else {"relay"},"transport":path.kind.name(),
            "scheduler_mode":node.path_mode().map(|mode|mode.as_str()),"local":path.local_addr,"remote":path.remote_addr,
            "rule_origin":origin,"route_constraint":route,"family_constraint":family,
            "outer_family":if path.remote_addr.is_ipv6() { "ipv6" } else { "ipv4" },"fallback_reason":fallback,
            "generation":path.generation,"expires_at_ms":path.expires_at,"rtt_us":metrics.get(&path.path).and_then(|m|m.rtt_us)})))
    }).collect()
}
fn neighbor_values(node: &Node, wall: u64, now: u64) -> Vec<Value> {
    let mut paths: BTreeMap<_, Vec<_>> = BTreeMap::new();
    for (peer, value) in path_values(node, now).into_values() {
        paths.entry(peer).or_default().push(value);
    }
    node.trust.members.keys().filter(|peer| **peer != node.id()).map(|peer| {
        let active = paths.remove(peer).unwrap_or_default();
        let mut endpoints = BTreeSet::new();
        if let Some(neighbor) = node.transports.neighbors.get(peer) {
            endpoints.extend(neighbor.configured.iter().copied());
            endpoints.extend(neighbor.live_endpoints(now));
        }
        json!({"node":hex(peer),"alias":Value::Null,"node_ipv4":node.business_ip(*peer,false,wall),"node_ipv6":node.business_ip(*peer,true,wall),
            "endpoints":endpoints,"neighbor":node.neighbor_epoch(*peer).is_some(),"active_paths":active})
    }).collect()
}
fn topology_values(node: &Node, wall: u64, now: u64) -> Result<Vec<Value>> {
    let mut view = runtime::topology_view(node, wall, now)?;
    let mut result = Vec::new();
    for (name, kind) in [("nodes", "node"), ("links", "link"), ("routes", "route")] {
        if let Some(items) = view.get_mut(name).and_then(Value::as_array_mut) {
            items.sort_unstable_by_key(Value::to_string);
            result.extend(items.drain(..).map(|mut item| {
                item["kind"] = json!(kind);
                item
            }));
        }
    }
    Ok(result)
}

#[cfg(test)]
mod error_mapping_tests {
    use super::*;

    #[test]
    fn authorization_target_is_reused_for_execution() {
        let mut target = Authorized::default();
        let mut params = json!({"service": hex(&[1; 16]), "ipv6": false});
        assert_eq!(target.resource(&params, "service").unwrap(), [1; 16]);
        params["service"] = json!(hex(&[2; 16]));
        assert_eq!(target.resource(&params, "service").unwrap(), [1; 16]);
    }

    #[test]
    fn empty_method_is_rejected_in_the_envelope() {
        let bytes = br#"{"v":1,"id":"x","method":"","params":{}}"#;
        let response = match parse(bytes, true) {
            Some(Err(response)) => response,
            _ => panic!("empty method was not rejected"),
        };
        assert_eq!(response["error"]["code"], "INVALID_ARGUMENT");
    }

    #[test]
    fn parse_errors_report_only_safe_paths_and_categories() {
        let cases = [
            (json!({}), "params.service", "missing_field"),
            (
                json!({"service": hex(&[1; 16]), "limit": "secret-value"}),
                "params.limit",
                "invalid_type",
            ),
            (
                json!({"service": hex(&[1; 16]), "secret-value": true}),
                "params",
                "unknown_field",
            ),
        ];
        for (params, path, kind) in cases {
            let error = serde_path_to_error::deserialize::<_, CandidateParams>(params.clone())
                .err()
                .expect("invalid parameters");
            let diagnostic = parse_diagnostic("params", &error);
            assert!(diagnostic.contains(&format!("path={path}")), "{diagnostic}");
            assert!(
                diagnostic.contains(&format!("error={kind}")),
                "{diagnostic}"
            );
            assert!(!diagnostic.contains("secret-value"), "{diagnostic}");
            let error = typed::<CandidateParams>(params)
                .err()
                .expect("invalid parameters");
            assert_eq!(
                failure(json!("x"), error)["error"]["code"],
                "INVALID_ARGUMENT"
            );
        }
    }

    /// `failure()` 的顶层码映射。治理写入的这些短码此前全部落进 `INVALID_ARGUMENT`
    /// 兜底，界面因此分不清「额度满」「版本过期」与「参数写错」。
    #[test]
    fn governance_refusals_keep_their_meaning_in_the_top_level_code() {
        // 容量：界面唯一能区分「额度满」与「参数错」的信号。
        let exhausted = failure(
            json!("t"),
            Error::Capacity(bee_core::CapacityError::Governance(
                bee_core::management::CapacityKind::Material,
            )),
        );
        assert_eq!(exhausted["error"]["code"], json!("RESOURCE_EXHAUSTED"));
        assert_eq!(exhausted["error"]["retryable"], json!(true), "容量可重试");
        // 版本/祖先冲突。
        for short in [
            GovernanceError::StaleRule,
            GovernanceError::MissingRuleParent,
            GovernanceError::NotAncestor,
            GovernanceError::AuthorEquivocation,
            GovernanceError::AlreadyRevoked,
        ] {
            let body = failure(json!("t"), Error::Governance(short));
            assert_eq!(body["error"]["code"], json!("CONFLICT"), "{short}");
        }
        // 越权。
        for short in [
            GovernanceError::ScopeEscalation,
            GovernanceError::MaskEscalation,
            GovernanceError::TermEscalation,
            GovernanceError::ProofSubjectMismatch,
            GovernanceError::ProofDepthExceeded,
        ] {
            let body = failure(json!("t"), Error::Governance(short));
            assert_eq!(body["error"]["code"], json!("PERMISSION_DENIED"), "{short}");
        }
        // 成员不存在。
        assert_eq!(
            failure(
                json!("t"),
                Error::Governance(GovernanceError::UnknownMember)
            )["error"]["code"],
            json!("NOT_FOUND")
        );
        assert_eq!(
            failure(
                json!("t"),
                Error::Governance(GovernanceError::MemberRemoved)
            )["error"]["code"],
            json!("CONFLICT")
        );
        // 其它语法类短码仍按参数错处理。
        for short in [
            "MANAGEMENT_POOL_OVERLAP",
            "MANAGEMENT_VIP_OVERLAP",
            "MANAGEMENT_BAD_PREFIX",
        ] {
            let body = failure(json!("t"), Error::Invalid(short));
            assert_eq!(body["error"]["code"], json!("INVALID_ARGUMENT"), "{short}");
        }
    }
}
