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
        let params = p::AclEvaluateRequest {
            subject: Some(subject.to_vec()),
            resource: Some(resource.as_bytes().to_vec()),
            target_node: target_node.map(|node| node.to_vec()),
        };
        self.client
            .typed_call(Operation::AclEvaluate(params), |outcome| match outcome {
                Outcome::AclEvaluate(value) => Some(value),
                _ => None,
            })
    }
}
