//! 端口映射后端、网关与地址分配器的运行时失败；配置字段校验仍保留在通用 Invalid。
#[derive(Debug, thiserror::Error)]
pub enum PortMappingError {
    #[error("PORT_MAPPING_CLIENT_FAILED")]
    ClientFailed {
        #[source]
        source: Box<dyn std::error::Error + Send + Sync>,
    },
    #[error("PORT_MAPPING_ALREADY_ACTIVE")]
    AlreadyActive,
    #[error("PORT_MAPPING_AMBIGUOUS_INTERFACE")]
    AmbiguousInterface,
    #[error("PORT_MAPPING_BINDING_MISMATCH")]
    BindingMismatch,
    #[error("PORT_MAPPING_CLEANUP_PENDING")]
    CleanupPending,
    #[error("PORT_MAPPING_GENERATION_EXHAUSTED")]
    GenerationExhausted,
    #[error("PORT_MAPPING_NO_GATEWAY")]
    NoGateway,
    #[error("PORT_MAPPING_NO_INTERFACE")]
    NoInterface,
    #[error("PORT_MAPPING_NO_RUNTIME")]
    NoRuntime,
    #[error("PORT_MAPPING_OBSERVATION_FAILED")]
    ObservationFailed,
    #[error("PORT_MAPPING_POLICY_PENDING")]
    PolicyPending,
    #[error("PORT_MAPPING_POLICY_UNAVAILABLE")]
    PolicyUnavailable,
    #[error("PORT_MAPPING_POLICY_UNKNOWN")]
    PolicyUnknown,
    #[error("PORT_MAPPING_REQUIRES_HOP_AUTH")]
    RequiresHopAuth,
    #[error("PORT_MAPPING_SHUTDOWN_FAILED")]
    ShutdownFailed,
    #[error("PORT_MAPPING_SOCKET_AMBIGUOUS")]
    SocketAmbiguous,
    #[error("PORT_MAPPING_TCP_ONLY_UNSUPPORTED")]
    TcpOnlyUnsupported,
}
impl PortMappingError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::ClientFailed { .. } => "PORT_MAPPING_CLIENT_FAILED",
            Self::AlreadyActive => "PORT_MAPPING_ALREADY_ACTIVE",
            Self::AmbiguousInterface => "PORT_MAPPING_AMBIGUOUS_INTERFACE",
            Self::BindingMismatch => "PORT_MAPPING_BINDING_MISMATCH",
            Self::CleanupPending => "PORT_MAPPING_CLEANUP_PENDING",
            Self::GenerationExhausted => "PORT_MAPPING_GENERATION_EXHAUSTED",
            Self::NoGateway => "PORT_MAPPING_NO_GATEWAY",
            Self::NoInterface => "PORT_MAPPING_NO_INTERFACE",
            Self::NoRuntime => "PORT_MAPPING_NO_RUNTIME",
            Self::ObservationFailed => "PORT_MAPPING_OBSERVATION_FAILED",
            Self::PolicyPending => "PORT_MAPPING_POLICY_PENDING",
            Self::PolicyUnavailable => "PORT_MAPPING_POLICY_UNAVAILABLE",
            Self::PolicyUnknown => "PORT_MAPPING_POLICY_UNKNOWN",
            Self::RequiresHopAuth => "PORT_MAPPING_REQUIRES_HOP_AUTH",
            Self::ShutdownFailed => "PORT_MAPPING_SHUTDOWN_FAILED",
            Self::SocketAmbiguous => "PORT_MAPPING_SOCKET_AMBIGUOUS",
            Self::TcpOnlyUnsupported => "PORT_MAPPING_TCP_ONLY_UNSUPPORTED",
        }
    }
}
