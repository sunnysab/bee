use super::*;

impl Client {
    /// 节点与报文 ACL 查询和评估接口。
    pub fn acl(&self) -> Acl<'_> {
        Acl { client: self }
    }
}

/// ACL 规则与权限评估。`acl.evaluate` 不需要管理员身份。
#[derive(Clone, Copy)]
pub struct Acl<'a> {
    client: &'a Client,
}

impl Acl<'_> {
    pub fn rules(&self) -> Result<Listing<AclRuleRecord, GovernanceView>, ClientError> {
        self.client.list_typed(Collection::AclRules)
    }

    pub fn evaluate(
        &self,
        subject: &NodeId,
        resource: &ResourceId,
        target_node: Option<&NodeId>,
    ) -> Result<AclEvaluation, ClientError> {
        let mut params = json!({
            "subject": hex(subject),
            "resource": resource.to_string(),
        });
        if let Some(node) = target_node {
            params["target_node"] = json!(hex(node));
        }
        self.client.call_as(Method::AclEvaluate, params)
    }
}
