//! This module implements the same features as the main crate, but using async io.

mod gateway;

/// Host-provided controlled I/O interfaces.
pub mod controlled;

#[cfg(feature = "aio_tokio")]
pub mod tokio;

use std::future::Future;
use std::io;

use crate::{GatewayBinding, RequestError};

pub use self::gateway::Gateway;
#[cfg(feature = "ipv6")]
pub use self::gateway::Ipv6FirewallGateway;
pub use crate::common::options::RequestGuard;

pub(crate) const MAX_RESPONSE_SIZE: usize = 1500;
pub(crate) const HEADER_NAME: &str = "SOAPAction";

/// Trait to allow abstracting over `tokio`.
pub trait Provider {
    /// Guarded control requests are opt-in; providers must not silently drop authorization.
    fn send_async_guarded(
        url: &str,
        action: &str,
        body: &str,
        binding: Option<&GatewayBinding>,
        guard: Option<&RequestGuard>,
    ) -> impl Future<Output = Result<String, RequestError>> + Send {
        async move {
            if guard.is_some() {
                return Err(RequestError::IoError(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "this provider does not support a request guard",
                )));
            }
            Self::send_async_bound(url, action, body, binding).await
        }
    }

    /// Send an async request over the executor.
    fn send_async(url: &str, action: &str, body: &str) -> impl Future<Output = Result<String, RequestError>> + Send;

    /// Send an async request that must honour `binding` when one is configured.
    ///
    /// The default implementation keeps [`Provider::send_async`] behavior when no binding is
    /// requested and rejects a binding it cannot honour, so a custom provider can not silently
    /// drop the transport constraint.
    fn send_async_bound(
        url: &str,
        action: &str,
        body: &str,
        binding: Option<&GatewayBinding>,
    ) -> impl Future<Output = Result<String, RequestError>> + Send {
        async move {
            match binding {
                None => Self::send_async(url, action, body).await,
                Some(_) => Err(RequestError::IoError(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "this provider does not support a gateway binding",
                ))),
            }
        }
    }
}
