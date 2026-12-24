use super::{Wire, wire};
use crate::management_rpc as m;
use bee_control_protocol::proto as p;
use bee_core::{Error, Result, RpcFailure};

const BAD: Error = Error::Rpc(RpcFailure::InvalidArgument);

macro_rules! enums {
    ($domain:ty { $($variant:ident = $number:literal),+ $(,)? }) => {
        impl Wire<i32> for $domain {
            fn wire(self) -> Result<i32> {
                Ok(match self { $(Self::$variant => $number),+ })
            }
        }
        impl Wire<$domain> for i32 {
            fn wire(self) -> Result<$domain> {
                match self { $($number => Ok(<$domain>::$variant),)+ _ => Err(BAD) }
            }
        }
    };
}

enums!(m::ServiceLifecycle { Started = 1, Stopped = 2 });
enums!(m::PreparationState { Active = 1, Pending = 2 });
enums!(m::GuestRevocationTarget { Grant = 1, Guest = 2 });
enums!(m::GuestRevocationKind { Grant = 1, Guest = 2 });
enums!(m::ServiceWithdrawKind { Definition = 1, Instance = 2 });
enums!(m::PolicyEffectName { Allow = 1, Deny = 2, Revoke = 3 });

// Each field category specifies presence and the conversion independently in both directions.
macro_rules! encode {
    (plain, $v:expr) => {
        Some($v)
    };
    (conv, $v:expr) => {
        Some(wire($v)?)
    };
    (num, $v:expr) => {
        Some($v.try_into().map_err(|_| BAD)?)
    };
    (decimal, $v:expr) => {
        Some($v.0)
    };
    (optional, $v:expr) => {
        $v
    };
    (direct, $v:expr) => {
        $v
    };
    (optconv, $v:expr) => {
        wire($v)?
    };
    (optnum, $v:expr) => {
        $v.map(|v| v.try_into().map_err(|_| BAD)).transpose()?
    };
    (list, $v:expr) => {
        wire($v)?
    };
    (delegates, $v:expr) => {
        Some(p::ServiceDelegateList { items: wire($v)? })
    };
    (capabilities, $v:expr) => {
        Some(p::GuestCapabilityList { items: wire($v)? })
    };
    (parents, $v:expr) => {
        Some(p::Hex32List { items: wire($v)? })
    };
    (strings, $v:expr) => {
        Some(p::StringList { items: $v })
    };
    (backends, $v:expr) => {
        $v.map(|v| -> Result<_> { Ok(p::ProxyBackendStatusList { items: wire(v)? }) })
            .transpose()?
    };
    (ip, $v:expr) => {
        Some($v.to_string())
    };
}
macro_rules! decode {
    (plain, $v:expr) => {
        $v.ok_or(BAD)?
    };
    (conv, $v:expr) => {
        wire($v.ok_or(BAD)?)?
    };
    (num, $v:expr) => {
        $v.ok_or(BAD)?.try_into().map_err(|_| BAD)?
    };
    (decimal, $v:expr) => {
        m::Decimal($v.ok_or(BAD)?)
    };
    (optional, $v:expr) => {
        $v
    };
    (direct, $v:expr) => {
        $v
    };
    (optconv, $v:expr) => {
        wire($v)?
    };
    (optnum, $v:expr) => {
        $v.map(|v| v.try_into().map_err(|_| BAD)).transpose()?
    };
    (list, $v:expr) => {
        wire($v)?
    };
    (delegates, $v:expr) => {
        wire($v.ok_or(BAD)?.items)?
    };
    (capabilities, $v:expr) => {
        wire($v.ok_or(BAD)?.items)?
    };
    (parents, $v:expr) => {
        wire($v.ok_or(BAD)?.items)?
    };
    (strings, $v:expr) => {
        $v.ok_or(BAD)?.items
    };
    (backends, $v:expr) => {
        $v.map(|v| wire(v.items)).transpose()?
    };
    (ip, $v:expr) => {
        $v.ok_or(BAD)?.parse().map_err(|_| BAD)?
    };
}
macro_rules! record {
    ($name:ident { $($field:ident : $kind:ident),* $(,)? }) => {
        impl Wire<p::$name> for m::$name {
            fn wire(self) -> Result<p::$name> {
                Ok(p::$name { $($field: encode!($kind, self.$field)),* })
            }
        }
        impl Wire<m::$name> for p::$name {
            fn wire(self) -> Result<m::$name> {
                Ok(m::$name { $($field: decode!($kind, self.$field)),* })
            }
        }
    };
}

record!(ObjectCommit {
    object_id: conv,
    state: conv
});
record!(ServiceDefinitionTemplate {
    network: conv,
    member_public: conv,
    usage: plain
});
record!(ServiceDelegateRecord { node: conv, port: num });
record!(ServiceDefinitionRecord {
    object_id: conv,
    service: conv,
    namespace: conv,
    virtual_port: num,
    delegates: list
});
record!(ServiceCandidateRecord {
    node: conv,
    port: num,
    definition: conv,
    instance: conv
});
record!(ProxyBackendStatus {
    addr: conv,
    healthy: plain,
    selected: plain
});
record!(ProxyStatus {
    service: conv,
    running: plain,
    listen: optconv,
    active: optnum,
    accepted: optional,
    rejected: optional,
    bytes: optional,
    selections: optional,
    healthy: optnum,
    backends: backends
});
record!(ProxyStateChange {
    service: conv,
    state: conv,
    listen: optconv
});
record!(ExposureStatus {
    exposure: conv,
    service: conv,
    running: plain,
    listening: plain,
    listen: optconv,
    active: optnum,
    accepted: optional,
    rejected: optional,
    bytes: optional,
    selections: optional
});
record!(ExposureStateChange {
    exposure: conv,
    state: conv
});
record!(GuestBindingStatus {
    object_id: conv,
    index: num
});
record!(GuestStatus {
    resource: conv,
    bindings: list
});
record!(GuestResourceStatus { resource_id: conv });
record!(GuestGrantStatusRecord {
    object_id: conv,
    resource: conv,
    expires: plain,
    expired: plain,
    revocation: optconv,
    revoked_by: optconv
});
record!(GuestAddressStatusRecord {
    claim: conv,
    realm: conv,
    pool: conv,
    guest_public: conv,
    guest_address: optconv,
    generation: plain,
    valid_until: plain,
    op: conv,
    phase: optconv,
    effective_address: optconv,
    expired: plain
});
record!(GuestAddressPreparation { state: conv });
record!(GuestBundlePolicy {
    record: plain,
    ticket: plain,
    expired: plain,
    historical: plain
});
record!(GuestBundleAddresses { ipv4: ip, ipv6: ip });
record!(GuestBundle {
    format: plain,
    network: conv,
    grant: plain,
    cap_index: num,
    tickets: direct,
    policies: list,
    guest_addresses: optconv
});
record!(GuestBundleResult { bundle: conv });
record!(ServiceDelegateDto { node: conv, port: num });
record!(ServiceDefinitionDto {
    service: optconv,
    namespace: conv,
    virtual_port: num,
    delegates: delegates,
    expires: decimal
});
record!(ServiceInstanceDto {
    service: conv,
    id: conv,
    definition: conv,
    target: conv,
    target_port: num,
    weight: num
});
record!(ServicePolicyDto {
    resource_kind: num,
    resource_id: conv,
    subject_kind: num,
    subject_id: conv,
    action: num,
    direction: num,
    effect: conv,
    parents: parents,
    expires: decimal
});
record!(ServiceWithdraw {
    kind: conv,
    target: conv
});
record!(GuestCapabilityDto {
    resource_kind: num,
    resource_id: conv,
    member_id: conv,
    target_port: num,
    action: num,
    direction: num,
    policy_head: conv
});
record!(GuestGrantDto {
    guest_public: conv,
    guest_id: conv,
    nonce: conv,
    guest_epoch: conv,
    connection_limit: num,
    rate_bytes_per_second: plain,
    byte_budget: decimal,
    flags: num,
    capabilities: capabilities,
    expires: decimal
});
record!(GuestRevoke {
    kind: conv,
    target: conv
});
record!(ExposureLeaseDto {
    exposure_id: conv,
    service_id: conv,
    listen: conv,
    sources: strings,
    connection_limit: num,
    rate_bytes_per_second: plain,
    policy_head: conv,
    public_bind: plain,
    expires: decimal
});

macro_rules! request_wrapper {
    ($domain:ident, $proto:ident, $field:ident) => {
        impl Wire<p::$proto> for m::$domain {
            fn wire(self) -> Result<p::$proto> {
                Ok(p::$proto {
                    $field: Some(wire(self.$field)?),
                })
            }
        }
        impl Wire<m::$domain> for p::$proto {
            fn wire(self) -> Result<m::$domain> {
                Ok(m::$domain {
                    $field: wire(self.$field.ok_or(BAD)?)?,
                })
            }
        }
    };
}
request_wrapper!(ServiceDefinitionPut, ServicesDefinitionPutRequest, definition);
request_wrapper!(ServiceInstancePut, ServicesInstancePutRequest, instance);
request_wrapper!(GuestGrantPut, GuestGrantRequest, grant);
request_wrapper!(ExposureLeasePut, ExposureLeaseRequest, lease);

impl Wire<p::ServicesPolicyPutRequest> for m::PolicyPut {
    fn wire(self) -> Result<p::ServicesPolicyPutRequest> {
        use p::services_policy_put_request::Kind;
        let kind = match self {
            Self::Service(v) => Kind::Policy(wire(v)?),
            Self::GuestEpoch(v) => Kind::GuestEpoch(wire(v)?),
            Self::GuestLocalService(v) => Kind::GuestLocalService(wire(v)?),
        };
        Ok(p::ServicesPolicyPutRequest { kind: Some(kind) })
    }
}
impl Wire<m::PolicyPut> for p::ServicesPolicyPutRequest {
    fn wire(self) -> Result<m::PolicyPut> {
        use p::services_policy_put_request::Kind;
        Ok(match self.kind.ok_or(BAD)? {
            Kind::Policy(v) => m::PolicyPut::Service(wire(v)?),
            Kind::GuestEpoch(v) => m::PolicyPut::GuestEpoch(wire(v)?),
            Kind::GuestLocalService(v) => m::PolicyPut::GuestLocalService(wire(v)?),
        })
    }
}
impl Wire<p::ServicesPolicyPutRequest> for m::ServicePolicyPut {
    fn wire(self) -> Result<p::ServicesPolicyPutRequest> {
        wire(m::PolicyPut::Service(self.policy))
    }
}
impl Wire<m::ServicePolicyPut> for p::ServicesPolicyPutRequest {
    fn wire(self) -> Result<m::ServicePolicyPut> {
        match wire(self)? {
            m::PolicyPut::Service(policy) => Ok(m::ServicePolicyPut { policy }),
            _ => Err(BAD),
        }
    }
}
