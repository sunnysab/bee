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
    pub fn prepare(
        &self,
        checkpoint_id: Option<CommitId>,
        key: Option<&str>,
    ) -> Result<RejoinPrepared, ClientError> {
        let mut params = json!({});
        if let Some(checkpoint_id) = checkpoint_id {
            params["checkpoint_id"] = json!(checkpoint_id.to_string());
        }
        self.client.write_as(Method::RejoinPrepare, params, key)
    }

    pub fn import(
        &self,
        rejoin_id: &[u8; 16],
        package: &str,
        key: Option<&str>,
    ) -> Result<RejoinImported, ClientError> {
        self.client.write_as(
            Method::RejoinImport,
            json!({"rejoin_id": hex(rejoin_id), "package": package}),
            key,
        )
    }
}
