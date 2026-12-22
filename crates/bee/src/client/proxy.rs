use super::*;

impl Client {
    /// 本机代理运行状态与启停接口。
    pub fn proxy(&self) -> Proxy<'_> {
        Proxy { client: self }
    }
}

/// 本机代理控制。启动和停止是带幂等键的写操作。
#[derive(Clone, Copy)]
pub struct Proxy<'a> {
    client: &'a Client,
}

impl Proxy<'_> {
    pub fn status(&self, service: &[u8; 16]) -> Result<ProxyStatus, ClientError> {
        self.client.typed_call(
            Operation::ProxyStatus(p::ProxyStatusRequest {
                service: Some(service.to_vec()),
            }),
            |outcome| match outcome {
                Outcome::ProxyStatus(value) => Some(value),
                _ => None,
            },
        )
    }

    pub fn start(&self, service: &[u8; 16], ipv6: bool) -> Result<ProxyStateChange, ClientError> {
        self.client.typed_write(
            Operation::ProxyStart(p::ProxyStartRequest {
                service: Some(service.to_vec()),
                ipv6: Some(ipv6),
            }),
            None,
            |outcome| match outcome {
                Outcome::ProxyStart(value) => Some(value),
                _ => None,
            },
        )
    }

    pub fn stop(&self, service: &[u8; 16]) -> Result<ProxyStateChange, ClientError> {
        self.client.typed_write(
            Operation::ProxyStop(p::ProxyStopRequest {
                service: Some(service.to_vec()),
            }),
            None,
            |outcome| match outcome {
                Outcome::ProxyStop(value) => Some(value),
                _ => None,
            },
        )
    }
}
