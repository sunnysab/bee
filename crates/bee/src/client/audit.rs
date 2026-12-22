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
        let params = p::AuditListRequest {
            after_seq,
            cursor: cursor.map(str::to_owned),
            limit: limit.map(u32::from),
        };
        let outcome = self.client.exchange_typed(Operation::AuditList(params), None)?;
        decode_page!(outcome, AuditList, required)
    }

    pub fn list(&self, after_seq: Option<u64>) -> Result<Listing<AuditRecord, AuditWindow>, ClientError> {
        self.client.collect_typed(AUDIT_WINDOW_LIMIT, |cursor| {
            self.page(after_seq, cursor, Some(PAGE_LIMIT as u8))
        })
    }
}
