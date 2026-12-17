use super::*;

impl Client {
    /// 本地管理审计摘要查询接口。
    pub fn audit(&self) -> Audit<'_> {
        Audit { client: self }
    }
}

/// 本地管理审计摘要。`after_seq` 只读取该序号之后的可见记录。
#[derive(Clone, Copy)]
pub struct Audit<'a> {
    client: &'a Client,
}

impl Audit<'_> {
    pub fn page(
        &self,
        after_seq: Option<u64>,
        cursor: Option<&str>,
        limit: Option<u8>,
    ) -> Result<Page<AuditRecord, AuditWindow>, ClientError> {
        let mut params = json!({});
        if let Some(seq) = after_seq {
            params["after_seq"] = json!(seq.to_string());
        }
        if let Some(limit) = limit {
            params["limit"] = json!(limit);
        }
        if let Some(cursor) = cursor {
            params["cursor"] = json!(cursor);
        }
        self.client.call_as(Method::AuditList, params)
    }

    pub fn list(
        &self,
        after_seq: Option<u64>,
    ) -> Result<Listing<AuditRecord, AuditWindow>, ClientError> {
        let base = after_seq.map_or_else(|| json!({}), |seq| json!({"after_seq": seq.to_string()}));
        self.client
            .paged_typed(Method::AuditList, base, AUDIT_WINDOW_LIMIT)
    }
}
