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
    /// 回放并查询原写请求的结果。`params` 必须是原请求的完整线上 JSON 参数对象：
    /// 服务端按原方法与参数重新授权和比对幂等键，因此这里保留异构 `Value` 形状。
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
