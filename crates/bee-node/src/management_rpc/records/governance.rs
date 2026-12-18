use super::*;

/// One committed operation row as returned by `management.commits`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CommitRecord {
    pub commit: Commit,
}

impl Serialize for CommitRecord {
    fn serialize<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        CommitDto::try_from(self.commit.clone())
            .map_err(<S::Error as serde::ser::Error>::custom)?
            .serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for CommitRecord {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        Commit::try_from(CommitDto::deserialize(deserializer)?)
            .map(|commit| Self { commit })
            .map_err(de::Error::custom)
    }
}

/// Governance view shared by committed tables and exports.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GovernanceView {
    #[serde(with = "hex_bytes")]
    pub network: NetworkId,
    #[serde(with = "decimal_text")]
    pub epoch: u64,
    #[serde(with = "decimal_text")]
    pub head_seq: u64,
    #[serde(with = "identifier_text")]
    pub head_id: CommitId,
    #[serde(with = "hex_bytes")]
    pub digest: [u8; 32],
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "optional_decimal_text"
    )]
    pub retained_from: Option<u64>,
}

/// Complete `management.head` payload.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GovernanceHead {
    #[serde(with = "decimal_text")]
    pub seq: u64,
    #[serde(with = "identifier_text")]
    pub commit_id: CommitId,
    #[serde(with = "hex_bytes")]
    pub network: NetworkId,
    #[serde(with = "decimal_text")]
    pub epoch: u64,
    #[serde(with = "hex_bytes")]
    pub governance_public: [u8; 32],
    #[serde(with = "optional_identifier_text")]
    pub realm: Option<RealmId>,
    #[serde(with = "hex_bytes")]
    pub digest: [u8; 32],
    pub ready: bool,
    pub local_root: bool,
    pub node_default: Option<EffectName>,
    #[serde(default, with = "optional_decimal_text")]
    pub next_author_seq: Option<u64>,
}

/// One capability grant visible to the authenticated administrator.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapabilityGrant {
    #[serde(with = "identifier_text")]
    pub grant: OpId,
    pub mask: u16,
    #[serde(with = "scope_text")]
    pub scope: Scope,
    #[serde(with = "decimal_text")]
    pub not_before: u64,
    #[serde(with = "decimal_text")]
    pub expires: u64,
    #[serde(with = "optional_identifier_text")]
    pub revoked_by: Option<OpId>,
    pub active: bool,
}

/// Complete `management.self` payload.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManagementSelf {
    #[serde(with = "hex_bytes")]
    pub public: [u8; 32],
    #[serde(with = "principal_text")]
    pub principal: PrincipalId,
    pub root: bool,
    pub local_root: bool,
    #[serde(with = "decimal_text")]
    pub next_author_seq: u64,
    pub grants: Vec<CapabilityGrant>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OperationState {
    Committed,
    Queued,
    Unknown,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OperationCommit {
    #[serde(with = "decimal_text")]
    pub seq: u64,
    #[serde(with = "identifier_text")]
    pub commit_id: CommitId,
}

/// Result of `management.op_status` and `management.wait_commit`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub struct OperationStatus {
    #[serde(with = "identifier_text")]
    pub op_id: OpId,
    pub state: OperationState,
    pub committed: bool,
    pub commit: Option<OperationCommit>,
    pub materialized: bool,
    pub business_materialized: bool,
    pub head: GovernanceHead,
}

impl OperationStatus {
    fn consistent(&self) -> bool {
        match self.state {
            OperationState::Committed => self.committed && self.commit.is_some(),
            OperationState::Queued | OperationState::Unknown => {
                !self.committed
                    && self.commit.is_none()
                    && !self.materialized
                    && !self.business_materialized
            }
        }
    }
}

impl<'de> Deserialize<'de> for OperationStatus {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Wire {
            #[serde(with = "identifier_text")]
            op_id: OpId,
            state: OperationState,
            committed: bool,
            commit: Option<OperationCommit>,
            materialized: bool,
            business_materialized: bool,
            head: GovernanceHead,
        }
        let wire = Wire::deserialize(deserializer)?;
        let status = Self {
            op_id: wire.op_id,
            state: wire.state,
            committed: wire.committed,
            commit: wire.commit,
            materialized: wire.materialized,
            business_materialized: wire.business_materialized,
            head: wire.head,
        };
        if !status.consistent() {
            return Err(de::Error::custom("inconsistent operation status"));
        }
        Ok(status)
    }
}

/// Result of `management.prepare_op`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PreparedOperation {
    pub signing_input_base64: String,
    pub prepare_token: String,
    #[serde(with = "decimal_text")]
    pub expires_at: u64,
}

/// Accepted governance operation that has not committed yet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct QueuedSubmission {
    op_id: OpId,
}

impl QueuedSubmission {
    pub fn new(op_id: OpId) -> Self {
        Self { op_id }
    }

    pub fn op_id(self) -> OpId {
        self.op_id
    }
}

impl Serialize for QueuedSubmission {
    fn serialize<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        #[derive(Serialize)]
        struct Wire {
            #[serde(with = "identifier_text")]
            op_id: OpId,
            state: OperationState,
            committed: bool,
        }
        Wire {
            op_id: self.op_id,
            state: OperationState::Queued,
            committed: false,
        }
        .serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for QueuedSubmission {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Wire {
            #[serde(with = "identifier_text")]
            op_id: OpId,
            state: OperationState,
            committed: bool,
        }
        let wire = Wire::deserialize(deserializer)?;
        if wire.state != OperationState::Queued || wire.committed {
            return Err(de::Error::custom("inconsistent queued submission"));
        }
        Ok(Self { op_id: wire.op_id })
    }
}

/// Result of submitting a governance operation. Duplicate submissions may resolve to the
/// full current operation status while new submissions are only accepted into the queue.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum Submission {
    Status(Box<OperationStatus>),
    Queued(QueuedSubmission),
}

impl Submission {
    pub fn op_id(&self) -> OpId {
        match self {
            Self::Status(status) => status.op_id,
            Self::Queued(queued) => queued.op_id(),
        }
    }

    pub fn state(&self) -> OperationState {
        match self {
            Self::Status(status) => status.state,
            Self::Queued(_) => OperationState::Queued,
        }
    }

    pub fn committed(&self) -> bool {
        match self {
            Self::Status(status) => status.committed,
            Self::Queued(_) => false,
        }
    }
}

/// Result of a committed service, guest, or exposure object write.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObjectCommit {
    #[serde(with = "hex_bytes")]
    pub object_id: [u8; 32],
    pub state: OperationState,
}

/// Result of `connectivity.dht_secret_rotate`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecretRotation {
    pub state: OperationState,
    pub overlap_ms: u64,
}
