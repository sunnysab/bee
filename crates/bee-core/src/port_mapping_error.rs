//! 端口映射后端、网关与地址分配器的运行时失败；配置字段校验仍保留在通用 Invalid。
#[derive(Debug, thiserror::Error)]
pub enum PortMappingError {
    #[error("port mapping client failed")]
    ClientFailed {
        #[source]
        source: Box<dyn std::error::Error + Send + Sync>,
    },
    #[error("port mapping is already active")]
    AlreadyActive,
    #[error("port mapping interface is ambiguous")]
    AmbiguousInterface,
    #[error("port mapping binding mismatch")]
    BindingMismatch,
    #[error("port mapping cleanup is pending")]
    CleanupPending,
    #[error("port mapping generation exhausted")]
    GenerationExhausted,
    #[error("no port mapping gateway available")]
    NoGateway,
    #[error("no port mapping interface available")]
    NoInterface,
    #[error("no port mapping runtime available")]
    NoRuntime,
    #[error("port mapping observation failed")]
    ObservationFailed,
    #[error("port mapping policy is pending")]
    PolicyPending,
    #[error("port mapping policy is unavailable")]
    PolicyUnavailable,
    #[error("port mapping policy is unknown")]
    PolicyUnknown,
    #[error("port mapping requires hop authentication")]
    RequiresHopAuth,
    #[error("port mapping shutdown failed")]
    ShutdownFailed,
    #[error("port mapping socket is ambiguous")]
    SocketAmbiguous,
    #[error("TCP-only port mapping is unsupported")]
    TcpOnlyUnsupported,
}
