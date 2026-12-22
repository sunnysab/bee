use super::*;

impl Client {
    pub fn requests(&self) -> Requests<'_> {
        Requests { client: self }
    }
}

pub struct Requests<'a> {
    client: &'a Client,
}

impl Requests<'_> {
    /// 按原始写操作与幂等键回查，节点会重新校验授权和参数摘要。
    pub fn get(&self, original: Operation, key: &str) -> Result<p::RequestResult, ClientError> {
        let request = p::RequestsGetRequest {
            idempotency_key: Some(Client::request_key(key)?.to_owned()),
            original: Some(original.try_into().map_err(|_| ClientError::InvalidResponse)?),
        };
        match self.client.exchange_typed(Operation::RequestsGet(request), None)? {
            Outcome::RequestsGet(value) => Ok(value),
            _ => Err(ClientError::InvalidResponse),
        }
    }
}
