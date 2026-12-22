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
        self.client.typed_call(
            Operation::ExposureStatus(p::ExposureRequest {
                exposure: Some(exposure.to_vec()),
            }),
            |outcome| match outcome {
                Outcome::ExposureStatus(value) => Some(value),
                _ => None,
            },
        )
    }

    pub fn start(&self, exposure: &[u8; 16]) -> Result<ExposureStateChange, ClientError> {
        self.client.typed_write(
            Operation::ExposureStart(p::ExposureRequest {
                exposure: Some(exposure.to_vec()),
            }),
            None,
            |outcome| match outcome {
                Outcome::ExposureStart(value) => Some(value),
                _ => None,
            },
        )
    }

    pub fn stop(&self, exposure: &[u8; 16]) -> Result<ExposureStateChange, ClientError> {
        self.client.typed_write(
            Operation::ExposureStop(p::ExposureRequest {
                exposure: Some(exposure.to_vec()),
            }),
            None,
            |outcome| match outcome {
                Outcome::ExposureStop(value) => Some(value),
                _ => None,
            },
        )
    }
}
