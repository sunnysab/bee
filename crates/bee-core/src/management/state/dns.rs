//! 名称只绑定身份，不复制地址。网络根签名后，成员从已确认的地址视图解析。
use super::*;

const MAX_SERVICE_NAMES: usize = 256;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum NameOwner {
    Node(NodeId),
    Service([u8; 16]),
}

#[derive(Clone, Default)]
pub(super) struct Dns {
    pub(super) domain: Option<(String, OpId)>,
    pub(super) nodes: BTreeMap<NodeId, String>,
    services: BTreeMap<[u8; 16], String>,
    pub(super) aliases: BTreeMap<String, String>,
    pub(super) alias_versions: BTreeMap<String, OpId>,
    // 显式撤销也保留最新操作，防止较旧的名称随检查点重新出现。
    pub(super) versions: BTreeMap<NameOwner, OpId>,
}

impl Dns {
    pub(super) fn name(&self, owner: NameOwner) -> Option<&String> {
        match owner {
            NameOwner::Node(node) => self.nodes.get(&node),
            NameOwner::Service(service) => self.services.get(&service),
        }
    }

    pub(super) fn set(&mut self, owner: NameOwner, name: &Option<String>, id: OpId) {
        self.versions.insert(owner, id);
        match owner {
            NameOwner::Node(node) => match name {
                Some(name) => self.nodes.insert(node, name.clone()),
                None => self.nodes.remove(&node),
            },
            NameOwner::Service(service) => match name {
                Some(name) => self.services.insert(service, name.clone()),
                None => self.services.remove(&service),
            },
        };
    }

    pub(super) fn set_alias(&mut self, name: &str, target: &Option<String>, id: OpId) {
        self.alias_versions.insert(name.to_owned(), id);
        if let Some(target) = target {
            self.aliases.insert(name.to_owned(), target.clone());
        } else {
            self.aliases.remove(name);
        }
    }

    pub(super) fn facts(&self) -> impl Iterator<Item = (OpId, Action)> + '_ {
        let domain = self
            .domain
            .as_ref()
            .map(|(domain, id)| (*id, Action::SetDnsDomain(domain.clone())));
        domain
            .into_iter()
            .chain(self.versions.iter().map(|(&owner, &id)| {
                let name = self.name(owner).cloned();
                let action = match owner {
                    NameOwner::Node(node) => Action::SetNodeName { node, name },
                    NameOwner::Service(service) => Action::SetServiceName { service, name },
                };
                (id, action)
            }))
            .chain(self.alias_versions.iter().map(|(name, &id)| {
                (
                    id,
                    Action::SetDnsAlias {
                        name: name.clone(),
                        target: self.aliases.get(name).cloned(),
                    },
                )
            }))
    }
}

impl State {
    pub fn dns_domain(&self) -> Option<&str> {
        self.dns.domain.as_ref().map(|(name, _)| name.as_str())
    }

    pub fn node_names(&self) -> &BTreeMap<NodeId, String> {
        &self.dns.nodes
    }

    pub fn service_names(&self) -> &BTreeMap<[u8; 16], String> {
        &self.dns.services
    }

    pub fn dns_aliases(&self) -> &BTreeMap<String, String> {
        &self.dns.aliases
    }

    pub fn dns_alias_records(&self) -> impl Iterator<Item = (&str, Option<&str>)> {
        self.dns
            .alias_versions
            .keys()
            .map(|name| (name.as_str(), self.dns.aliases.get(name).map(String::as_str)))
    }

    fn guest_node_active(&self, node: &NodeId, at: u64) -> bool {
        self.guest_addresses.values().any(|entry| {
            entry.released.is_none()
                && entry.address.valid_until > at
                && (crate::identity::node_id(&entry.address.guest_public) == *node
                    || crate::identity::guest_id(self.network, &entry.address.guest_public) == *node)
        })
    }

    pub(super) fn check_dns(&self, op: &Op, at: u64) -> Result<()> {
        if op.author_public != self.root {
            return Err(GovernanceError::DnsRootRequired.into());
        }
        if let Action::SetDnsAlias { name, target } = &op.action {
            if let Some(target) = target {
                if !self.dns.alias_versions.contains_key(name) && self.dns.alias_versions.len() >= MAX_DNS_ALIASES {
                    return Err(GovernanceError::DnsAliasLimit.into());
                }
                if self
                    .dns
                    .nodes
                    .values()
                    .chain(self.dns.services.values())
                    .any(|old| old == name)
                {
                    return Err(GovernanceError::DnsNameConflict.into());
                }
                let mut next = target.as_str();
                while let Some(target) = self.dns.aliases.get(next) {
                    if next == name {
                        return Err(GovernanceError::DnsAliasCycle.into());
                    }
                    next = target;
                }
                if next == name {
                    return Err(GovernanceError::DnsAliasCycle.into());
                }
            } else if !self.dns.aliases.contains_key(name) {
                return Err(GovernanceError::DnsNameAbsent.into());
            }
            return Ok(());
        }
        let (owner, name) = match &op.action {
            Action::SetNodeName { node, name } => {
                if name.is_some() && !self.member_active(node, at) && !self.guest_node_active(node, at) {
                    return Err(GovernanceError::UnknownMember.into());
                }
                (NameOwner::Node(*node), name)
            }
            Action::SetServiceName { service, name } => {
                if name.is_some()
                    && !self.dns.services.contains_key(service)
                    && self.dns.services.len() >= MAX_SERVICE_NAMES
                {
                    return Err(GovernanceError::DnsServiceLimit.into());
                }
                (NameOwner::Service(*service), name)
            }
            _ => return Ok(()),
        };
        if let Some(name) = name {
            if self.dns.name(owner) != Some(name)
                && self
                    .dns
                    .nodes
                    .values()
                    .chain(self.dns.services.values())
                    .any(|old| old == name)
                || self.dns.aliases.contains_key(name)
            {
                return Err(GovernanceError::DnsNameConflict.into());
            }
        } else if self.dns.name(owner).is_none() {
            return Err(GovernanceError::DnsNameAbsent.into());
        }
        Ok(())
    }

    pub(super) fn validate_dns(&self) -> Result<()> {
        let mut labels = BTreeSet::new();
        if self.dns.services.len() > MAX_SERVICE_NAMES
            || self.dns.alias_versions.len() > MAX_DNS_ALIASES
            || self.dns.aliases.keys().any(|s| !labels.insert(s))
            || self
                .dns
                .nodes
                .values()
                .chain(self.dns.services.values())
                .any(|s| !labels.insert(s))
        {
            return Err(GovernanceError::SnapshotConflict.into());
        }
        for name in self.dns.aliases.keys() {
            let mut seen = BTreeSet::new();
            let mut next = name;
            while let Some(target) = self.dns.aliases.get(next) {
                if !seen.insert(next) {
                    return Err(GovernanceError::DnsAliasCycle.into());
                }
                next = target;
            }
        }
        for owner in self.dns.versions.keys() {
            if let NameOwner::Node(node) = owner
                && self.configured_member(node).is_none()
            {
                return Err(GovernanceError::SnapshotConflict.into());
            }
        }
        let mut expected: BTreeSet<_> = self.dns.versions.values().copied().collect();
        expected.extend(self.dns.alias_versions.values().copied());
        if let Some((_, id)) = &self.dns.domain {
            expected.insert(*id);
        }
        if !expected.is_empty() {
            if let Some(ops) = self.authors.get(&principal_id(&self.root)) {
                for id in ops.values() {
                    expected.remove(id);
                }
            }
            if !expected.is_empty() {
                return Err(GovernanceError::DnsRootRequired.into());
            }
        }
        Ok(())
    }
}

impl Declarations<'_> {
    pub fn dns_aliases(&self) -> &BTreeMap<String, String> {
        self.state.dns_aliases()
    }
    pub fn dns_domain(&self) -> Option<&str> {
        self.state.dns_domain()
    }
    pub fn node_names(&self) -> &BTreeMap<NodeId, String> {
        self.state.node_names()
    }
    pub fn service_names(&self) -> &BTreeMap<[u8; 16], String> {
        self.state.service_names()
    }
}
