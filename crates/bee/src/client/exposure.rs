use super::*;

impl Client {
    /// Exposure 运行状态与启停接口。
    pub fn exposure(&self) -> Exposure<'_> {
        Exposure { client: self }
    }
}

/// Exposure 运行控制。启动和停止是带幂等键的写操作。
#[derive(Clone, Copy)]
pub struct Exposure<'a> {
    client: &'a Client,
}

impl Exposure<'_> {
    pub fn status(&self, exposure: &[u8; 16]) -> Result<ExposureStatus, ClientError> {
        self.client
            .call_as(Method::ExposureStatus, json!({"exposure": hex(exposure)}))
    }

    pub fn start(&self, exposure: &[u8; 16]) -> Result<ExposureStateChange, ClientError> {
        self.client.write_as(
            Method::ExposureStart,
            json!({"exposure": hex(exposure)}),
            None,
        )
    }

    pub fn stop(&self, exposure: &[u8; 16]) -> Result<ExposureStateChange, ClientError> {
        self.client.write_as(
            Method::ExposureStop,
            json!({"exposure": hex(exposure)}),
            None,
        )
    }
}
