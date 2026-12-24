use super::*;

pub const AUDIT_WINDOW_LIMIT: usize = 4096;

macro_rules! define_audit_methods {
    ($($variant:ident => $name:literal),+ $(,)?) => {
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub enum AuditMethod { $($variant),+ }

        impl AuditMethod {
            pub fn parse(name: &str) -> Option<Self> {
                match name {
                    $($name => Some(Self::$variant),)+
                    _ => None,
                }
            }

            pub fn name(self) -> &'static str {
                match self { $(Self::$variant => $name),+ }
            }

            #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
            pub(crate) fn from_rpc(method: Method) -> Option<Self> {
                Self::parse(method.as_str())
            }
        }
    };
}

define_audit_methods! {
    NodeDisconnect => "node.disconnect",
    NodeStop => "node.stop",
    ConnectivityStun => "connectivity.stun",
    ConnectivityDhtSecretRotate => "connectivity.dht_secret_rotate",
    ConnectivityMappingSet => "connectivity.mapping_set",
    ConnectivityDhtSet => "connectivity.dht_set",
    ConnectivitySeedsReplace => "connectivity.seeds_replace",
    NodeBenchStart => "node.bench_start",
    TicketsAdmit => "tickets.admit",
    PeeringInstallAccessCredential => "peering.install_access_credential",
    PeeringInstallRevocation => "peering.install_revocation",
    PeeringInstallIssuerDelegation => "peering.install_issuer_delegation",
    PeeringSetBootstrapEndpoint => "peering.set_bootstrap_endpoint",
    PeeringSetRendezvousEndpoint => "peering.set_rendezvous_endpoint",
    PeeringRemoveBootstrapEndpoint => "peering.remove_bootstrap_endpoint",
    PeeringSetDht => "peering.set_dht",
    TicketsIssue => "tickets.issue",
    TicketsRevoke => "tickets.revoke",
    RejoinPrepare => "rejoin.prepare",
    RejoinImport => "rejoin.import",
    ManagementSubmitOp => "management.submit_op",
    MembersAdd => "members.add",
    MembersRemove => "members.remove",
    ConfigReload => "config.reload",
    ServicesDefinitionPut => "services.definition_put",
    ServicesInstancePut => "services.instance_put",
    ServicesPolicyPut => "services.policy_put",
    ServicesWithdraw => "services.withdraw",
    GuestGrant => "guest.grant",
    GuestRevoke => "guest.revoke",
    ExposureStart => "exposure.start",
    ExposureStop => "exposure.stop",
    ExposureLease => "exposure.lease",
    ProxyStart => "proxy.start",
    ProxyStop => "proxy.stop",
}

impl Serialize for AuditMethod {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        serializer.serialize_str(self.name())
    }
}

impl<'de> Deserialize<'de> for AuditMethod {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        let name = String::deserialize(deserializer)?;
        Self::parse(&name).ok_or_else(|| de::Error::custom("unknown audit method"))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditOutcome {
    Attempt,
    Succeeded,
    Failed,
    Cancelled,
    Unknown,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum AuditReason {
    InvalidArgument,
    PermissionDenied,
    NotFound,
    Conflict,
    IdempotencyConflict,
    RateLimited,
    ResourceExhausted,
    RequestTooLarge,
    RestartRequired,
    SignerUnavailable,
    ManagementUnavailable,
    MissingDependency,
    StaleVersion,
    ResultUnknown,
    Cancelled,
    Unsupported,
    Internal,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditWindow {
    #[serde(default, with = "optional_decimal_text")]
    pub oldest_seq: Option<u64>,
    #[serde(default, with = "optional_decimal_text")]
    pub latest_seq: Option<u64>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditRecord {
    #[serde(with = "decimal_text")]
    pub seq: u64,
    #[serde(with = "decimal_text")]
    pub wall: u64,
    #[serde(with = "principal_text")]
    pub principal: PrincipalId,
    pub method: AuditMethod,
    pub outcome: AuditOutcome,
    #[serde(default, with = "optional_decimal_text")]
    pub attempt: Option<u64>,
    #[serde(default)]
    pub reason: Option<AuditReason>,
}
