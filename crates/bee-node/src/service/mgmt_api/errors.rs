//! 将领域错误转换为稳定的管理 RPC 响应。
use bee_control_protocol::proto::Response;
use bee_core::{Error, RpcFailure, management::GovernanceError};

use super::error_with_reason;

fn governance_code(reason: GovernanceError) -> RpcFailure {
    use GovernanceError::*;
    match reason {
        NotEnabled | Unavailable | ViewUnavailable => RpcFailure::ManagementUnavailable,
        MissingDependency => RpcFailure::MissingDependency,
        DnsInvalidDomain | DnsInvalidName | DnsNameReserved | DnsInvalidService => RpcFailure::InvalidArgument,
        DnsServiceLimit | DnsAliasLimit => RpcFailure::ResourceExhausted,
        DnsRootRequired => RpcFailure::PermissionDenied,
        DnsNameConflict | DnsAliasCycle => RpcFailure::Conflict,
        DnsNameAbsent => RpcFailure::NotFound,
        UnknownMember | UnknownRule | UnknownPeeringRelation => RpcFailure::NotFound,
        InvalidPeeringPolicy => RpcFailure::InvalidArgument,
        AlreadySubmitted
        | LegacyGroupForbidden
        | LegacyGroupsRequireMigration
        | NodeDefaultCannotRevert
        | StaleRule
        | MissingRuleParent
        | RuleRemoved
        | MemberRemoved
        | ClaimReleased
        | GuestIdentityConflict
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
        InvalidProof | MemberDataDenied | AclDenied | ProofRequired | ProofSubjectMismatch | ProofDepthExceeded
        | ExpiredCapability | RevokedCapability | ScopeForbidden | ScopeEscalation | MaskEscalation
        | TermEscalation | Denied | AuthorIsolated | MissingPermission => RpcFailure::PermissionDenied,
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
            bee_core::IpamError::GuestIsMember => RpcFailure::Conflict,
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
            bee_core::ManagementStateError::AuthorSequenceExhausted => RpcFailure::ResourceExhausted,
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
            bee_core::StoreError::IpamContext => RpcFailure::Conflict,
            bee_core::StoreError::IpamExists => RpcFailure::Conflict,
            bee_core::StoreError::IpamLocked => RpcFailure::Conflict,
            bee_core::StoreError::ManagementRecoveryRequired => RpcFailure::ManagementUnavailable,
            bee_core::StoreError::ManagementCorrupt => RpcFailure::ManagementUnavailable,
            bee_core::StoreError::ManagementBindingInvalid => RpcFailure::ManagementUnavailable,
            bee_core::StoreError::IpamRecoveryRequired => RpcFailure::ManagementUnavailable,
            bee_core::StoreError::IpamPoisoned => RpcFailure::ManagementUnavailable,
            bee_core::StoreError::IpamCorrupt => RpcFailure::ManagementUnavailable,
            bee_core::StoreError::ManagementFormatIncompatible => RpcFailure::Unsupported,
            bee_core::StoreError::IpamFormatIncompatible => RpcFailure::Unsupported,
            bee_core::StoreError::ManagementRequired => RpcFailure::MissingDependency,
            bee_core::StoreError::IpamStateRequired => RpcFailure::MissingDependency,
            bee_core::StoreError::ManagementGenerationExhausted => RpcFailure::ResourceExhausted,
            bee_core::StoreError::IpamGenerationExhausted => RpcFailure::ResourceExhausted,
            bee_core::StoreError::ManagementImageTooLarge => RpcFailure::RequestTooLarge,
            bee_core::StoreError::IpamImageTooLarge => RpcFailure::RequestTooLarge,
            bee_core::StoreError::UnsafeManagement => RpcFailure::PermissionDenied,
            bee_core::StoreError::UnsafeIpam => RpcFailure::PermissionDenied,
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
            bee_core::StoreError::ServiceStateUnavailableSticky => RpcFailure::ManagementUnavailable,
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
            bee_core::StoreError::DiscoverySecretUnpublished
            | bee_core::StoreError::DiscoveryFileRetained
            | bee_core::StoreError::DiscoveryCleanupUnknown => RpcFailure::ManagementUnavailable,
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
            bee_core::TransportError::PendingTimedOut => RpcFailure::WaitTimeout,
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
            bee_core::ServiceError::ServiceExposureRealNetworkPermitRequired => RpcFailure::Conflict,
            bee_core::ServiceError::ServiceGuestRealNetworkPermitRequired => RpcFailure::Conflict,
            bee_core::ServiceError::ServiceMemberProofRequired => RpcFailure::Conflict,
            bee_core::ServiceError::RetiredGuestRecord => RpcFailure::PermissionDenied,
            bee_core::ServiceError::IssuerNotCurrentMember => RpcFailure::Conflict,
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
            bee_core::MulticastError::Lease(_) | bee_core::MulticastError::Membership(_) => RpcFailure::Conflict,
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
            bee_core::MulticastError::UnsupportedBackend | bee_core::MulticastError::UdpRequired => {
                RpcFailure::Unsupported
            }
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

pub(super) fn failure(id: String, failure: Error) -> Response {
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
            bee_core::FragmentError::Overlap | bee_core::FragmentError::Conflict => RpcFailure::Conflict,
            bee_core::FragmentError::TooManyFragments | bee_core::FragmentError::ReassemblyLimitExceeded { .. } => {
                RpcFailure::ResourceExhausted
            }
        },
        Error::OutcomeUnknown {
            operation: bee_core::UncertainOperation::RejoinPublish,
            ..
        } => RpcFailure::RejoinPublishUncertain,
        Error::OutcomeUnknown { .. } => RpcFailure::ResultUnknown,
        Error::Io(source) => {
            #[cfg(target_os = "linux")]
            if let Some(diagnostic) = source
                .get_ref()
                .and_then(|cause| cause.downcast_ref::<super::super::member_config::MemberDiagnostic>())
            {
                return error_with_reason(
                    id,
                    RpcFailure::InvalidArgument.code(),
                    "CONFIG_INVALID",
                    &format!("{}: {}", diagnostic.path, diagnostic.reason),
                );
            }
            let code = if source.kind() == std::io::ErrorKind::PermissionDenied {
                RpcFailure::PermissionDenied.code()
            } else {
                RpcFailure::Internal.code()
            };
            return error_with_reason(id, code, code, code);
        }
        Error::Wire(_) | Error::Control(_) | Error::Noise(_) => RpcFailure::Internal,
        _ => domain_category(&failure),
    };
    let message = failure.to_string();
    error_with_reason(id, category.code(), category.code(), &message)
}
