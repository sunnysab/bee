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
    pub fn get(
        &self,
        method: Method,
        key: &str,
        params: &Value,
    ) -> Result<RequestResult, ClientError> {
        self.get_named(method.as_str(), key, params)
    }

    pub fn get_named(
        &self,
        method: &str,
        key: &str,
        params: &Value,
    ) -> Result<RequestResult, ClientError> {
        self.client.call_as(
            Method::RequestsGet,
            json!({"method": method, "idempotency_key": key, "params": params}),
        )
    }
}
