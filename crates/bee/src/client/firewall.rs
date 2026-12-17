use super::*;

impl Client {
    /// 跨网防火墙规则查询接口。调用要求管理员身份。
    pub fn firewall(&self) -> Firewall<'_> {
        Firewall { client: self }
    }
}

/// 跨网防火墙查询。
#[derive(Clone, Copy)]
pub struct Firewall<'a> {
    client: &'a Client,
}

impl Firewall<'_> {
    pub fn list(&self) -> Result<Listing<FirewallRuleRecord, GovernanceView>, ClientError> {
        self.client.list_typed(Collection::FirewallRules)
    }
}
