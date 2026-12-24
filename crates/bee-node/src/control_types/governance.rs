use super::{Wire, wire};
use crate::management_rpc as m;
use bee_control_protocol::proto as p;
use bee_core::management as g;
use bee_core::{Error, Result, RpcFailure};

const BAD: Error = Error::Rpc(RpcFailure::InvalidArgument);

macro_rules! enum_wire {
    ($domain:ty, $proto:ty, {$($variant:ident),+ $(,)?}) => {
        impl Wire<i32> for $domain {
            fn wire(self) -> Result<i32> { Ok(match self { $(Self::$variant => <$proto>::$variant as i32),+ }) }
        }
        impl Wire<$domain> for i32 {
            fn wire(self) -> Result<$domain> {
                match <$proto>::try_from(self).map_err(|_| BAD)? {
                    $(<$proto>::$variant => Ok(<$domain>::$variant),)+
                    _ => Err(BAD),
                }
            }
        }
    };
}

enum_wire!(m::OperationState, p::OperationState, {Committed, Queued, Unknown});
enum_wire!(m::EffectName, p::Effect, {Allow, Deny});
enum_wire!(g::Effect, p::Effect, {Allow, Deny});
enum_wire!(m::DirectionName, p::Direction, {LocalToRemote, RemoteToLocal});
enum_wire!(m::AccessDirectionName, p::Direction, {LocalToRemote, RemoteToLocal});
enum_wire!(m::DiscoveryVisibilityName, p::PeeringDiscoveryVisibility, {OnDemand, ListAllowed, SharedDirectory});
enum_wire!(m::RelayPolicyRoleName, p::PeeringRelayPolicyRole, {Borrow, Provide});
enum_wire!(m::PoolKindName, p::PoolKind, {Member, Guest});
enum_wire!(g::PoolKind, p::PoolKind, {Member, Guest});
enum_wire!(m::AddressClaimKindName, p::AddressClaimKind, {Static, Dynamic, Guest, Vip, Pinned});
enum_wire!(g::AddressClaimKind, p::AddressClaimKind, {Static, Dynamic, Guest, Vip, Pinned});
enum_wire!(g::DhtMode, p::DhtMode, {Off, Lookup, Announce});
enum_wire!(m::EnforcementName, p::Enforcement, {Advisory, Guarded});
enum_wire!(m::RoutePolicyName, p::RoutePolicy, {PreferDirect, PreferRelay, DirectOnly, RelayOnly});
enum_wire!(m::PathFamilyName, p::PathFamily, {Any, Ipv4Only, Ipv6Only});
enum_wire!(m::AclVerdict, p::AclVerdict, {Allow, Deny, Absent});
enum_wire!(m::AddressPhase, p::AddressPhase, {Unassigned, Proposed, Tentative, Active, Conflict, Renumbering, Released, Expired});
enum_wire!(m::AuditOutcome, p::AuditOutcome, {Attempt, Succeeded, Failed, Cancelled, Unknown});
enum_wire!(m::AuditReason, p::AuditReason, {InvalidArgument, PermissionDenied, NotFound, Conflict, IdempotencyConflict, RateLimited, ResourceExhausted, RequestTooLarge, RestartRequired, SignerUnavailable, ManagementUnavailable, MissingDependency, StaleVersion, ResultUnknown, Cancelled, Unsupported, Internal});

macro_rules! id_wire {
    ($($id:ty),+ $(,)?) => {$(
        impl Wire<Vec<u8>> for $id {
            fn wire(self) -> Result<Vec<u8>> { Ok(self.as_bytes().to_vec()) }
        }
        impl Wire<$id> for Vec<u8> {
            fn wire(self) -> Result<$id> { <$id>::try_from(<[_; 16]>::try_from(self).map_err(|_| BAD)?).map_err(|_| BAD) }
        }
    )+};
}
id_wire!(g::PoolId, g::RealmId, g::RuleId);
impl Wire<Vec<u8>> for g::AddressClaimId {
    fn wire(self) -> Result<Vec<u8>> {
        Ok(self.as_bytes().to_vec())
    }
}
impl Wire<g::AddressClaimId> for Vec<u8> {
    fn wire(self) -> Result<g::AddressClaimId> {
        g::AddressClaimId::try_from(<[u8; 32]>::try_from(self).map_err(|_| BAD)?).map_err(|_| BAD)
    }
}
impl<T> Wire<Vec<u8>> for g::Identifier<T>
where
    T: Wire<Vec<u8>>,
{
    fn wire(self) -> Result<Vec<u8>> {
        wire(self.0)
    }
}
impl<T> Wire<g::Identifier<T>> for Vec<u8>
where
    Vec<u8>: Wire<T>,
{
    fn wire(self) -> Result<g::Identifier<T>> {
        Ok(g::Identifier(wire(self)?))
    }
}

macro_rules! record {
    ($name:ident, $(required: [$($plain:ident),*])? $(convert: [$($converted:ident),*])? $(optional: [$($optional:ident),*])? $(optional_convert: [$($optional_wire:ident),*])? $(repeated: [$($repeated:ident),*])?) => {
        impl Wire<p::$name> for m::$name {
            fn wire(self) -> Result<p::$name> {
                Ok(p::$name { $($($plain: Some(self.$plain),)*)? $($($converted: Some(wire(self.$converted)?),)*)? $($($optional: self.$optional,)*)? $($($optional_wire: wire(self.$optional_wire)?,)*)? $($($repeated: wire(self.$repeated)?,)*)? })
            }
        }
        impl Wire<m::$name> for p::$name {
            fn wire(self) -> Result<m::$name> {
                Ok(m::$name { $($($plain: self.$plain.ok_or(BAD)?,)*)? $($($converted: wire(self.$converted.ok_or(BAD)?)?,)*)? $($($optional: self.$optional,)*)? $($($optional_wire: wire(self.$optional_wire)?,)*)? $($($repeated: wire(self.$repeated)?,)*)? })
            }
        }
    };
}
record!(SecretRotation, required: [overlap_ms] convert: [state]);
record!(MemberRecord, required: [expires, relay, data] convert: [node, resource, op] optional_convert: [principal]);
record!(MemberDetail, convert: [head, member]);
record!(AclEvaluation, convert: [head, verdict]);
record!(PoolRecord, required: [lease_secs] convert: [pool, realm, address, prefix_len, kind, op]);
record!(AddressClaimRecord, required: [generation, valid_until] convert: [claim, realm, pool, node, address, kind, op]);
record!(AddressRecord, required: [valid_until] convert: [claim, node, pool, address, kind, phase, proof]);
record!(ConnectivityPolicyRecord, required: [mapping_allow] convert: [node, dht_allow, op]);
record!(CapabilityGrant, required: [not_before, expires, active] convert: [grant, mask, scope] optional_convert: [revoked_by]);
record!(ManagementSelf, required: [root, local_root, next_author_seq] convert: [public, principal] repeated: [grants]);
record!(GovernanceHead, required: [seq, epoch, ready, local_root] convert: [commit_id, network, governance_public, digest] optional: [next_author_seq] optional_convert: [realm, node_default]);
record!(NodeAclRuleRecord, required: [valid_until] convert: [rule, subject, resource, effect, op]);
record!(AuditWindow, optional: [oldest_seq, latest_seq]);

impl Wire<u32> for u8 {
    fn wire(self) -> Result<u32> {
        Ok(self.into())
    }
}
impl Wire<u8> for u32 {
    fn wire(self) -> Result<u8> {
        self.try_into().map_err(|_| BAD)
    }
}
impl Wire<u32> for u16 {
    fn wire(self) -> Result<u32> {
        Ok(self.into())
    }
}
impl Wire<u16> for u32 {
    fn wire(self) -> Result<u16> {
        self.try_into().map_err(|_| BAD)
    }
}

impl Wire<p::Scope> for m::ScopeDto {
    fn wire(self) -> Result<p::Scope> {
        Ok(p::Scope {
            kind: Some(match self {
                m::ScopeDto::Network => p::scope::Kind::Network(p::Empty {}),
                m::ScopeDto::Resource { resource_id } => p::scope::Kind::Resource(p::ResourceScope {
                    resource_id: Some(wire(resource_id)?),
                }),
            }),
        })
    }
}
impl Wire<m::ScopeDto> for p::Scope {
    fn wire(self) -> Result<m::ScopeDto> {
        Ok(match self.kind.ok_or(BAD)? {
            p::scope::Kind::Network(_) => m::ScopeDto::Network,
            p::scope::Kind::Resource(v) => m::ScopeDto::Resource {
                resource_id: wire(v.resource_id.ok_or(BAD)?)?,
            },
        })
    }
}

impl Wire<p::OperationStatus> for m::OperationStatus {
    fn wire(self) -> Result<p::OperationStatus> {
        Ok(p::OperationStatus {
            op_id: Some(wire(self.op_id)?),
            state: Some(wire(self.state)?),
            committed: Some(self.committed),
            commit: wire(self.commit)?,
            materialized: Some(self.materialized),
            business_materialized: Some(self.business_materialized),
            head: Some(wire(self.head)?),
        })
    }
}
impl Wire<m::OperationStatus> for p::OperationStatus {
    fn wire(self) -> Result<m::OperationStatus> {
        let value = m::OperationStatus {
            op_id: wire(self.op_id.ok_or(BAD)?)?,
            state: wire(self.state.ok_or(BAD)?)?,
            committed: self.committed.ok_or(BAD)?,
            commit: wire(self.commit)?,
            materialized: self.materialized.ok_or(BAD)?,
            business_materialized: self.business_materialized.ok_or(BAD)?,
            head: wire(self.head.ok_or(BAD)?)?,
        };
        match value.state {
            m::OperationState::Committed if value.committed && value.commit.is_some() => Ok(value),
            m::OperationState::Queued | m::OperationState::Unknown
                if !value.committed
                    && value.commit.is_none()
                    && !value.materialized
                    && !value.business_materialized =>
            {
                Ok(value)
            }
            _ => Err(BAD),
        }
    }
}
impl Wire<p::QueuedSubmission> for m::QueuedSubmission {
    fn wire(self) -> Result<p::QueuedSubmission> {
        Ok(p::QueuedSubmission {
            op_id: Some(wire(self.op_id())?),
            state: Some(wire(m::OperationState::Queued)?),
            committed: Some(false),
        })
    }
}
impl Wire<m::QueuedSubmission> for p::QueuedSubmission {
    fn wire(self) -> Result<m::QueuedSubmission> {
        if wire::<m::OperationState>(self.state.ok_or(BAD)?)? != m::OperationState::Queued
            || self.committed.ok_or(BAD)?
        {
            return Err(BAD);
        }
        Ok(m::QueuedSubmission::new(wire(self.op_id.ok_or(BAD)?)?))
    }
}
impl Wire<p::Submission> for m::Submission {
    fn wire(self) -> Result<p::Submission> {
        Ok(p::Submission {
            kind: Some(match self {
                m::Submission::Status(v) => p::submission::Kind::Status(wire(*v)?),
                m::Submission::Queued(v) => p::submission::Kind::Queued(wire(v)?),
            }),
        })
    }
}
impl Wire<m::Submission> for p::Submission {
    fn wire(self) -> Result<m::Submission> {
        Ok(match self.kind.ok_or(BAD)? {
            p::submission::Kind::Status(v) => m::Submission::Status(Box::new(wire(v)?)),
            p::submission::Kind::Queued(v) => m::Submission::Queued(wire(v)?),
        })
    }
}
impl Wire<p::PreparedOperation> for m::PreparedOperation {
    fn wire(self) -> Result<p::PreparedOperation> {
        use base64::{Engine, engine::general_purpose::STANDARD};
        Ok(p::PreparedOperation {
            signing_input_base64: Some(STANDARD.decode(self.signing_input_base64).map_err(|_| BAD)?),
            prepare_token: Some(self.prepare_token),
            expires_at: Some(self.expires_at),
        })
    }
}
impl Wire<m::PreparedOperation> for p::PreparedOperation {
    fn wire(self) -> Result<m::PreparedOperation> {
        Ok(m::PreparedOperation {
            signing_input_base64: m::signing_input_base64(&self.signing_input_base64.ok_or(BAD)?),
            prepare_token: self.prepare_token.ok_or(BAD)?,
            expires_at: self.expires_at.ok_or(BAD)?,
        })
    }
}
impl Wire<p::AuditRecord> for m::AuditRecord {
    fn wire(self) -> Result<p::AuditRecord> {
        Ok(p::AuditRecord {
            seq: Some(self.seq),
            wall: Some(self.wall),
            principal: Some(wire(self.principal)?),
            method: Some(self.method.name().to_owned()),
            outcome: Some(wire(self.outcome)?),
            attempt: self.attempt,
            reason: wire(self.reason)?,
        })
    }
}
impl Wire<m::AuditRecord> for p::AuditRecord {
    fn wire(self) -> Result<m::AuditRecord> {
        Ok(m::AuditRecord {
            seq: self.seq.ok_or(BAD)?,
            wall: self.wall.ok_or(BAD)?,
            principal: wire(self.principal.ok_or(BAD)?)?,
            method: m::AuditMethod::parse(&self.method.ok_or(BAD)?).ok_or(BAD)?,
            outcome: wire(self.outcome.ok_or(BAD)?)?,
            attempt: self.attempt,
            reason: wire(self.reason)?,
        })
    }
}

impl Wire<u64> for m::Decimal {
    fn wire(self) -> Result<u64> {
        Ok(self.0)
    }
}
impl Wire<m::Decimal> for u64 {
    fn wire(self) -> Result<m::Decimal> {
        Ok(m::Decimal(self))
    }
}
impl Wire<p::Hex32List> for m::HexList<32> {
    fn wire(self) -> Result<p::Hex32List> {
        Ok(p::Hex32List { items: wire(self.0)? })
    }
}
impl Wire<m::HexList<32>> for p::Hex32List {
    fn wire(self) -> Result<m::HexList<32>> {
        Ok(m::HexList(wire(self.items)?))
    }
}
impl Wire<String> for m::PrefixName {
    fn wire(self) -> Result<String> {
        let prefix: bee_core::routing::CidrPrefix = self.into();
        Ok(prefix.to_string())
    }
}
impl Wire<m::PrefixName> for String {
    fn wire(self) -> Result<m::PrefixName> {
        let (addr, len) = self.split_once('/').ok_or(BAD)?;
        Ok(
            bee_core::routing::CidrPrefix::new(addr.parse().map_err(|_| BAD)?, len.parse().map_err(|_| BAD)?)
                .map_err(|_| BAD)?
                .into(),
        )
    }
}
impl Wire<String> for m::Selector {
    fn wire(self) -> Result<String> {
        let v: g::PacketAddrMatch = self.into();
        Ok(bee_core::network_config::PacketSelector::from(v).to_string())
    }
}
impl Wire<m::Selector> for String {
    fn wire(self) -> Result<m::Selector> {
        use bee_core::network_config::{Cidr, PacketSelector};
        let v = if self == "any" {
            PacketSelector::Any
        } else if let Some(id) = self.strip_prefix("node:") {
            PacketSelector::Node(bee_core::encoding::decode(id).ok_or(BAD)?)
        } else {
            PacketSelector::Prefix(self.parse::<Cidr>().map_err(|_| BAD)?)
        };
        Ok(g::PacketAddrMatch::from(v).into())
    }
}
impl Wire<p::PacketProtocol> for bee_core::network_config::PacketProtocol {
    fn wire(self) -> Result<p::PacketProtocol> {
        use bee_core::network_config::{PacketProtocol as D, PacketProtocolName as N};
        let value = match self {
            D::Other(n) => p::packet_protocol::Value::Other(n.into()),
            D::Named(n) => p::packet_protocol::Value::Named(match n {
                N::Any => p::PacketProtocolName::Any,
                N::Tcp => p::PacketProtocolName::Tcp,
                N::Udp => p::PacketProtocolName::Udp,
                N::Icmp => p::PacketProtocolName::Icmp,
                N::Icmpv6 => p::PacketProtocolName::Icmpv6,
            } as i32),
        };
        Ok(p::PacketProtocol { value: Some(value) })
    }
}
impl Wire<bee_core::network_config::PacketProtocol> for p::PacketProtocol {
    fn wire(self) -> Result<bee_core::network_config::PacketProtocol> {
        use bee_core::network_config::{PacketProtocol as D, PacketProtocolName as N};
        Ok(match self.value.ok_or(BAD)? {
            p::packet_protocol::Value::Other(n) => D::Other(n.try_into().map_err(|_| BAD)?),
            p::packet_protocol::Value::Named(n) => {
                D::Named(match p::PacketProtocolName::try_from(n).map_err(|_| BAD)? {
                    p::PacketProtocolName::Any => N::Any,
                    p::PacketProtocolName::Tcp => N::Tcp,
                    p::PacketProtocolName::Udp => N::Udp,
                    p::PacketProtocolName::Icmp => N::Icmp,
                    p::PacketProtocolName::Icmpv6 => N::Icmpv6,
                    _ => return Err(BAD),
                })
            }
        })
    }
}
record!(FirewallRuleDto, convert: [context, rule, priority, init_direction, src, dst, protocol, src_port_start, src_port_end, dst_port_start, dst_port_end, icmp_type, icmp_code, effect, valid_until]);
impl Wire<p::FirewallRuleRecord> for m::FirewallRuleRecord {
    fn wire(self) -> Result<p::FirewallRuleRecord> {
        Ok(p::FirewallRuleRecord {
            rule: Some(wire(m::FirewallRuleDto::from(self.rule))?),
            op: Some(wire(self.op)?),
        })
    }
}
impl Wire<m::FirewallRuleRecord> for p::FirewallRuleRecord {
    fn wire(self) -> Result<m::FirewallRuleRecord> {
        Ok(m::FirewallRuleRecord {
            rule: wire::<m::FirewallRuleDto>(self.rule.ok_or(BAD)?)?.into(),
            op: wire(self.op.ok_or(BAD)?)?,
        })
    }
}
impl Wire<p::OperationClaims> for m::OperationClaimsDto {
    fn wire(self) -> Result<p::OperationClaims> {
        Ok(p::OperationClaims {
            network: Some(wire(self.network)?),
            epoch: Some(self.epoch.0),
            author_seq: Some(self.author_seq.0),
            issued: Some(self.issued.0),
            expires: Some(self.expires.0),
            capability_proof: Some(wire(self.capability_proof)?),
            parents: Some(p::Hex32List {
                items: wire(self.parents)?,
            }),
        })
    }
}
impl Wire<m::OperationClaimsDto> for p::OperationClaims {
    fn wire(self) -> Result<m::OperationClaimsDto> {
        Ok(m::OperationClaimsDto {
            network: wire(self.network.ok_or(BAD)?)?,
            epoch: m::Decimal(self.epoch.ok_or(BAD)?),
            author_seq: m::Decimal(self.author_seq.ok_or(BAD)?),
            issued: m::Decimal(self.issued.ok_or(BAD)?),
            expires: m::Decimal(self.expires.ok_or(BAD)?),
            capability_proof: wire(self.capability_proof.ok_or(BAD)?)?,
            parents: wire(self.parents.ok_or(BAD)?.items)?,
        })
    }
}
record!(PrepareOp, convert: [claims, author_public, action]);
record!(OpDto, convert: [claims, author_public, action, signature]);
record!(CommitDto, convert: [op, seq, previous, committed_at, signature, commit_id]);
impl Wire<p::CommitDto> for m::CommitRecord {
    fn wire(self) -> Result<p::CommitDto> {
        wire(m::CommitDto::try_from(self.commit)?)
    }
}
impl Wire<m::CommitRecord> for p::CommitDto {
    fn wire(self) -> Result<m::CommitRecord> {
        Ok(m::CommitRecord {
            commit: g::Commit::try_from(wire::<m::CommitDto>(self)?)?,
        })
    }
}

impl Wire<Vec<u8>> for m::RelationIdDto {
    fn wire(self) -> Result<Vec<u8>> {
        Ok(self.0.bytes().to_vec())
    }
}
impl Wire<m::RelationIdDto> for Vec<u8> {
    fn wire(self) -> Result<m::RelationIdDto> {
        Ok(m::RelationIdDto(
            g::PeeringRelationId::from_bytes(self.try_into().map_err(|_| BAD)?).map_err(|_| BAD)?,
        ))
    }
}
record!(PortRangeDto, convert: [start, end]);

impl Wire<p::PeeringMemberSelector> for m::PeeringMemberSelectorDto {
    fn wire(self) -> Result<p::PeeringMemberSelector> {
        use p::peering_member_selector::Kind;
        Ok(p::PeeringMemberSelector {
            kind: Some(match self {
                Self::Fixed { node } => Kind::Fixed(p::PeeringFixedSelector {
                    node: Some(wire(node)?),
                }),
                Self::Dynamic { group, include_future } => Kind::Dynamic(p::PeeringDynamicSelector {
                    group,
                    include_future: Some(include_future),
                }),
                Self::Guest { guest } => Kind::Guest(p::PeeringGuestSelector {
                    guest: Some(wire(guest)?),
                }),
                Self::GuestAny => Kind::GuestAny(p::PeeringGuestAnySelector {}),
            }),
        })
    }
}
impl Wire<m::PeeringMemberSelectorDto> for p::PeeringMemberSelector {
    fn wire(self) -> Result<m::PeeringMemberSelectorDto> {
        use p::peering_member_selector::Kind;
        Ok(match self.kind.ok_or(BAD)? {
            Kind::Fixed(v) => m::PeeringMemberSelectorDto::Fixed {
                node: wire(v.node.ok_or(BAD)?)?,
            },
            Kind::Dynamic(v) => m::PeeringMemberSelectorDto::Dynamic {
                group: v.group,
                include_future: v.include_future.ok_or(BAD)?,
            },
            Kind::Guest(v) => m::PeeringMemberSelectorDto::Guest {
                guest: wire(v.guest.ok_or(BAD)?)?,
            },
            Kind::GuestAny(_) => m::PeeringMemberSelectorDto::GuestAny,
        })
    }
}

macro_rules! action_to_proto_field {
    (source, $value:expr) => {
        $value.0.map(wire).transpose()?
    };
    (destination, $value:expr) => {
        $value.0.map(wire).transpose()?
    };
    (guest_address, $value:expr) => {
        $value.0.map(wire).transpose()?
    };
    ($field:ident, $value:expr) => {
        Some(wire($value)?)
    };
}
macro_rules! action_from_proto_field {
    (source, $value:expr) => {
        m::OptionalPrefix($value.map(wire).transpose()?)
    };
    (destination, $value:expr) => {
        m::OptionalPrefix($value.map(wire).transpose()?)
    };
    (guest_address, $value:expr) => {
        m::OptionalAddress($value.map(wire).transpose()?)
    };
    ($field:ident, $value:expr) => {
        wire($value.ok_or(BAD)?)?
    };
}

macro_rules! action_wire {
    ($( $variant:ident => $proto:ident { $($plain:ident),* ; $($conv:ident),* ; $($opt:ident),* ; $($custom:ident),* } ),+ $(,)?) => {
        impl Wire<p::Action> for m::ActionDto {
            fn wire(self) -> Result<p::Action> {
                Ok(p::Action { kind: Some(match self {
                    $(m::ActionDto::$variant { $($plain,)* $($conv,)* $($opt,)* $($custom,)* } =>
                        p::action::Kind::$variant(p::$proto { $($plain: Some($plain),)* $($conv: action_to_proto_field!($conv, $conv),)* $($opt,)* $($custom: $custom.map(|v| v.get()),)* }),)+
                }) })
            }
        }
        impl Wire<m::ActionDto> for p::Action {
            fn wire(self) -> Result<m::ActionDto> {
                Ok(match self.kind.ok_or(BAD)? {
                    $(p::action::Kind::$variant(v) => m::ActionDto::$variant { $($plain: v.$plain.ok_or(BAD)?,)* $($conv: action_from_proto_field!($conv, v.$conv),)* $($opt: v.$opt,)* $($custom: v.$custom.map(|v| std::num::NonZeroU32::new(v).ok_or(BAD)).transpose()?,)* },)+
                })
            }
        }
    };
}
action_wire! {
    SetNodeDefault => SetNodeDefaultAction { ; effect ; ; },
    SetDnsDomain => SetDnsDomainAction { domain ; ; ; },
    SetNodeName => SetNodeNameAction { ; node ; name ; },
    SetServiceName => SetServiceNameAction { ; service ; name ; },
    SetDnsAlias => SetDnsAliasAction { name ; ; target ; },
    GrantCapability => GrantCapabilityAction { ; subject, mask, scope, not_before, expires ; ; },
    RevokeCapability => RevokeCapabilityAction { ; grant ; ; },
    AddMember => AddMemberAction { relay, data ; node, expires ; ; group },
    RemoveMember => RemoveMemberAction { ; node ; ; },
    PutAclRule => PutAclRuleAction { ; rule, subject, resource, effect, valid_until ; ; },
    RemoveAclRule => RemoveAclRuleAction { ; rule, expected ; ; },
    SetIpPool => SetIpPoolAction { lease_secs ; pool, realm, address, prefix_len, kind ; ; },
    ReserveAddress => ReserveAddressAction { ; claim, realm, pool, node, address, kind, generation, valid_until ; ; },
    ReleaseAddress => ReleaseAddressAction { ; claim ; ; },
    SetGuestPolicy => SetGuestPolicyAction { enabled, max_lease_secs ; resource ; ; },
    SetGuestAddress => SetGuestAddressAction { ; claim, realm, pool, guest_public, guest_address, generation, valid_until ; ; },
    SetConnectivityPolicy => SetConnectivityPolicyAction { mapping_allow ; node, dht_allow ; ; },
    PutPacketAclRule => PutPacketAclRuleAction { ; rule, priority, src, dst, proto, src_port_start, src_port_end, dst_port_start, dst_port_end, effect, valid_until ; ; },
    RemovePacketAclRule => RemovePacketAclRuleAction { ; rule, expected ; ; },
    PutPathPolicy => PutPathPolicyAction { ; node, peer, expected_op, enforcement, route, family ; ; },
    RemovePathPolicy => RemovePathPolicyAction { ; node, peer, expected_op ; ; },
    PutFirewallRule => PutFirewallRuleAction { ; rule, expected_op ; ; },
    RemoveFirewallRule => RemoveFirewallRuleAction { ; context, rule, expected_op ; ; },
    PutPeeringRelation => PutPeeringRelationAction { enabled ; remote_network, remote_root, generation, not_before, expires, expected_op ; ; },
    PutPeeringDiscovery => PutPeeringDiscoveryAction { enabled ; relation, version, visibility, audience, targets, fields, valid_until, expected_op, dht ; ; },
    PutPeeringAccessRule => PutPeeringAccessRuleAction { ; rule, relation, direction, effect, subject, target, source, destination, protocol, source_ports, destination_ports, version, valid_until, expected_op ; ; },
    RemovePeeringAccessRule => RemovePeeringAccessRuleAction { ; relation, rule, expected_op ; ; },
    PutPeeringRelayPolicy => PutPeeringRelayPolicyAction { enabled, max_queued_bytes, max_bytes_per_sec ; relation, role, version, members, providers, max_circuits, max_pending, valid_until, expected_op ; ; },
    PutPeeringResources => PutPeeringResourcesAction { enabled, access_forward, relay_forward, max_queued_bytes, max_bytes_per_sec ; relation, version, max_sessions, max_circuits, max_pending, valid_until, expected_op ; ; },
}

impl Wire<p::PacketAclRuleRecord> for m::PacketAclRuleRecord {
    fn wire(self) -> Result<p::PacketAclRuleRecord> {
        let r = self.rule;
        Ok(p::PacketAclRuleRecord {
            rule: Some(wire(r.rule)?),
            priority: Some(wire(r.priority)?),
            src: Some(wire(m::Selector::from(r.src))?),
            dst: Some(wire(m::Selector::from(r.dst))?),
            proto: Some(wire(bee_core::network_config::PacketProtocol::from(r.proto))?),
            src_port_start: Some(wire(r.src_port_start)?),
            src_port_end: Some(wire(r.src_port_end)?),
            dst_port_start: Some(wire(r.dst_port_start)?),
            dst_port_end: Some(wire(r.dst_port_end)?),
            effect: Some(wire(r.effect)?),
            valid_until: Some(r.valid_until),
            op: Some(wire(self.op)?),
        })
    }
}
impl Wire<m::PacketAclRuleRecord> for p::PacketAclRuleRecord {
    fn wire(self) -> Result<m::PacketAclRuleRecord> {
        Ok(m::PacketAclRuleRecord {
            rule: g::PacketFilterRule {
                rule: wire(self.rule.ok_or(BAD)?)?,
                priority: wire(self.priority.ok_or(BAD)?)?,
                src: wire::<m::Selector>(self.src.ok_or(BAD)?)?.into(),
                dst: wire::<m::Selector>(self.dst.ok_or(BAD)?)?.into(),
                proto: wire::<bee_core::network_config::PacketProtocol>(self.proto.ok_or(BAD)?)?.into(),
                src_port_start: wire(self.src_port_start.ok_or(BAD)?)?,
                src_port_end: wire(self.src_port_end.ok_or(BAD)?)?,
                dst_port_start: wire(self.dst_port_start.ok_or(BAD)?)?,
                dst_port_end: wire(self.dst_port_end.ok_or(BAD)?)?,
                effect: wire(self.effect.ok_or(BAD)?)?,
                valid_until: self.valid_until.ok_or(BAD)?,
            },
            op: wire(self.op.ok_or(BAD)?)?,
        })
    }
}
impl Wire<p::AclRuleRecord> for m::AclRuleRecord {
    fn wire(self) -> Result<p::AclRuleRecord> {
        Ok(p::AclRuleRecord {
            kind: Some(match self {
                m::AclRuleRecord::Node(v) => p::acl_rule_record::Kind::Node(wire(v)?),
                m::AclRuleRecord::Packet(v) => p::acl_rule_record::Kind::Packet(wire(v)?),
            }),
        })
    }
}
impl Wire<m::AclRuleRecord> for p::AclRuleRecord {
    fn wire(self) -> Result<m::AclRuleRecord> {
        Ok(match self.kind.ok_or(BAD)? {
            p::acl_rule_record::Kind::Node(v) => m::AclRuleRecord::Node(wire(v)?),
            p::acl_rule_record::Kind::Packet(v) => m::AclRuleRecord::Packet(wire(v)?),
        })
    }
}

impl Wire<p::FirewallRuleDto> for bee_core::firewall::FirewallRule {
    fn wire(self) -> Result<p::FirewallRuleDto> {
        wire(m::FirewallRuleDto::from(self))
    }
}
impl Wire<bee_core::firewall::FirewallRule> for p::FirewallRuleDto {
    fn wire(self) -> Result<bee_core::firewall::FirewallRule> {
        Ok(wire::<m::FirewallRuleDto>(self)?.into())
    }
}
