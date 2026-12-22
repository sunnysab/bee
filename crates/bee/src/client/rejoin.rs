use super::*;

impl Client {
    pub fn rejoin(&self) -> Rejoin<'_> {
        Rejoin { client: self }
    }
}

pub struct Rejoin<'a> {
    client: &'a Client,
}

impl Rejoin<'_> {
    pub fn prepare(&self, checkpoint_id: Option<CommitId>, key: Option<&str>) -> Result<RejoinPrepared, ClientError> {
        let params = p::RejoinPrepareRequest {
            checkpoint_id: checkpoint_id.map(|id| id.as_bytes().to_vec()),
        };
        self.client
            .typed_write(Operation::RejoinPrepare(params), key, |outcome| match outcome {
                Outcome::RejoinPrepare(value) => Some(value),
                _ => None,
            })
    }

    pub fn import(
        &self,
        rejoin_id: &[u8; 16],
        package: &str,
        key: Option<&str>,
    ) -> Result<RejoinImported, ClientError> {
        let params = p::RejoinImportRequest {
            rejoin_id: Some(rejoin_id.to_vec()),
            package: Some(Client::decode_base64(package)?),
        };
        self.client
            .typed_write(Operation::RejoinImport(params), key, |outcome| match outcome {
                Outcome::RejoinImport(value) => Some(value),
                _ => None,
            })
    }
}
