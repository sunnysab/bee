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
        self.client
            .call_as(Method::ProxyStatus, json!({"service": hex(service)}))
    }

    pub fn start(&self, service: &[u8; 16], ipv6: bool) -> Result<ProxyStateChange, ClientError> {
        self.client.write_as(
            Method::ProxyStart,
            json!({"service": hex(service), "ipv6": ipv6}),
            None,
        )
    }

    pub fn stop(&self, service: &[u8; 16]) -> Result<ProxyStateChange, ClientError> {
        self.client
            .write_as(Method::ProxyStop, json!({"service": hex(service)}), None)
    }
}
