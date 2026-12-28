//! 同一治理头上的有版本策略。只接受声明型写入，不接受任意操作或签名材料。
use super::*;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PolicySet {
    pub root: Option<[u8; 32]>,
    pub versions: BTreeMap<String, OpId>,
    /// 已移除规则仍约束重建时的所属关系和最低版本。
    pub removed_access: BTreeMap<RuleId, (PeeringRelationId, u64)>,
    rows: BTreeMap<(&'static str, String), Action>,
}

fn key(action: &Action) -> Result<(&'static str, String)> {
    Ok(match action {
        Action::PutPathPolicy(p) => ("path_policies", format!("{}:{}", hex(&p.node), hex(&p.peer))),
        Action::PutFirewallRule(p) => ("firewall", format!("{}:{}", hex(&p.rule.context), p.rule.rule)),
        Action::PutPeeringRelation(p) => (
            "peering_relations",
            format!("{}:{}", hex(&p.remote_network), hex(&p.remote_root)),
        ),
        Action::PutPeeringAccessRule(p) => ("peering_access", p.rule.to_string()),
        Action::PutPeeringDiscovery(p) => ("peering_discovery", hex(&p.relation.bytes())),
        Action::PutPeeringResources(p) => ("peering_resources", hex(&p.relation.bytes())),
        Action::PutPeeringRelayPolicy(p) => (
            "peering_relay",
            format!("{}:{}", hex(&p.relation.bytes()), p.role.name()),
        ),
        _ => return Err(Error::Invalid("NETWORK_CONFIG_POLICY_TYPE")),
    })
}

fn expected(action: &mut Action) -> Result<&mut OpId> {
    Ok(match action {
        Action::PutPathPolicy(p) => &mut p.expected_op,
        Action::PutFirewallRule(p) => &mut p.expected_op,
        Action::PutPeeringRelation(p) => &mut p.expected_op,
        Action::PutPeeringAccessRule(p) => &mut p.expected_op,
        Action::PutPeeringDiscovery(p) => &mut p.expected_op,
        Action::PutPeeringResources(p) => &mut p.expected_op,
        Action::PutPeeringRelayPolicy(p) => &mut p.expected_op,
        _ => return Err(Error::Invalid("NETWORK_CONFIG_POLICY_TYPE")),
    })
}

fn relation(action: &Action) -> Option<PeeringRelationId> {
    match action {
        Action::PutPeeringAccessRule(p) => Some(p.relation),
        Action::PutPeeringDiscovery(p) => Some(p.relation),
        Action::PutPeeringResources(p) => Some(p.relation),
        Action::PutPeeringRelayPolicy(p) => Some(p.relation),
        _ => None,
    }
}

impl PolicySet {
    pub fn insert(&mut self, mut action: Action) -> Result<()> {
        *expected(&mut action)? = OpId::NONE;
        action.encode()?;
        if self.rows.insert(key(&action)?, action).is_some() {
            return Err(Error::Invalid("NETWORK_CONFIG_DUPLICATE_POLICY"));
        }
        Ok(())
    }
    pub fn operation(&self, action: &Action) -> Result<OpId> {
        let (section, id) = key(action)?;
        self.versions
            .get(&format!("{section}:{id}"))
            .copied()
            .ok_or(Error::Invalid("NETWORK_CONFIG_RULE_VERSION_MISSING"))
    }
    pub fn access_operation(&self, rule: RuleId) -> Option<OpId> {
        self.versions.get(&format!("peering_access:{rule}")).copied()
    }
    pub fn actions(&self) -> impl Iterator<Item = &Action> {
        self.rows.values()
    }
    pub(super) fn read(view: &Declarations<'_>) -> Result<Self> {
        let mut set = Self {
            root: Some(view.governance_root()),
            ..Default::default()
        };
        for (rule, op) in view.rules() {
            set.versions.insert(format!("acl:{}", rule.rule), op);
        }
        for (rule, op) in view.packet_rules() {
            set.versions.insert(format!("packet_acl:{}", rule.rule), op);
        }
        for (action, op, deleted) in view.policy_versions() {
            let (section, id) = key(&action)?;
            set.versions.insert(format!("{section}:{id}"), op);
            if !deleted {
                set.insert(action)?;
            } else if let Action::PutPeeringAccessRule(p) = action {
                set.removed_access.insert(p.rule, (p.relation, p.version));
            }
        }
        Ok(set)
    }
}

#[derive(Default)]
pub(super) struct Changes {
    pub restrict: Vec<Action>,
    pub relations: Vec<Action>,
    pub grant: Vec<Action>,
}

fn withdraw(action: &Action, expected_op: OpId) -> Option<Action> {
    let mut next = action.clone();
    match &mut next {
        Action::PutFirewallRule(p) => {
            return Some(Action::RemoveFirewallRule(RemoveFirewallRule {
                context: p.rule.context,
                rule: p.rule.rule,
                expected_op,
            }));
        }
        Action::PutPathPolicy(p) => {
            return Some(Action::RemovePathPolicy(RemovePathPolicy {
                node: p.node,
                peer: p.peer,
                expected_op,
            }));
        }
        Action::PutPeeringAccessRule(p) => {
            return Some(Action::RemovePeeringAccessRule(RemovePeeringAccessRule {
                relation: p.relation,
                rule: p.rule,
                expected_op,
            }));
        }
        Action::PutPeeringRelation(p) if p.enabled => p.enabled = false,
        Action::PutPeeringDiscovery(p) if p.enabled => p.enabled = false,
        Action::PutPeeringRelayPolicy(p) if p.enabled => p.enabled = false,
        Action::PutPeeringResources(p) if p.enabled => p.enabled = false,
        _ => return None,
    }
    *expected(&mut next).ok()? = expected_op;
    Some(next)
}

pub(super) fn plan(
    desired: &NetworkConfig,
    current: &NetworkConfig,
    summary: &mut NetworkPlanSummary,
) -> Result<Changes> {
    let mut changes = Changes::default();
    let old = &current.policies;
    let new = &desired.policies;
    let mut known = BTreeSet::new();
    let mut scopes = BTreeSet::new();
    for a in old.actions().chain(new.actions()) {
        if let Action::PutPeeringRelation(p) = a {
            let root = old.root.ok_or(Error::Invalid("NETWORK_CONFIG_ROOT_MISSING"))?;
            known.insert(p.id(current.network, root)?);
        }
    }
    let version = |section: &str, id: &str| old.versions.get(&format!("{section}:{id}")).copied();
    for ((section, id), action) in &new.rows {
        if let Some(r) = relation(action)
            && !known.contains(&r)
        {
            return Err(GovernanceError::UnknownPeeringRelation.into());
        }
        if let Action::PutFirewallRule(p) = action {
            scopes.insert((*section, p.rule.context));
        }
        if let Action::PutPeeringAccessRule(p) = action {
            scopes.insert((*section, p.relation.bytes()));
        }
        let entry = PlanEntry {
            section,
            id: id.clone(),
        };
        let before = old.rows.get(&(*section, id.clone()));
        if before == Some(action) {
            summary.unchanged.push(entry);
            continue;
        }
        let op = version(section, id);
        if before.is_some() && op.is_none() {
            return Err(Error::Invalid("NETWORK_CONFIG_RULE_VERSION_MISSING"));
        }
        if before.is_some() {
            summary.to_update.push(entry);
        } else {
            summary.to_add.push(entry);
        }
        let mut next = action.clone();
        *expected(&mut next)? = op.unwrap_or(OpId::NONE);
        if let Some(previous) = before {
            advance(&mut next, previous)?;
        } else if let Action::PutPeeringAccessRule(p) = &mut next
            && let Some(&(relation, version)) = old.removed_access.get(&p.rule)
        {
            if p.relation != relation || op.is_none() {
                return Err(GovernanceError::PeeringVersionConflict.into());
            }
            p.version = p
                .version
                .max(version.checked_add(1).ok_or(GovernanceError::PeeringVersionConflict)?);
        }
        let bucket = match &next {
            Action::PutPeeringRelation(p) if !p.enabled && before.is_some() => &mut changes.restrict,
            Action::PutPeeringRelation(_) => &mut changes.relations,
            Action::PutFirewallRule(p) if p.rule.effect == Effect::Deny => &mut changes.restrict,
            Action::PutPeeringAccessRule(p) if p.effect == Effect::Deny => &mut changes.grant,
            Action::PutPeeringDiscovery(p) if !p.enabled && before.is_some() => &mut changes.restrict,
            Action::PutPeeringResources(p) if !p.enabled && before.is_some() => &mut changes.restrict,
            Action::PutPeeringRelayPolicy(p) if !p.enabled && before.is_some() => &mut changes.restrict,
            _ => &mut changes.grant,
        };
        bucket.push(next);
    }
    for ((section, id), action) in &old.rows {
        if new.rows.contains_key(&(*section, id.clone())) {
            continue;
        }
        let scoped = match action {
            Action::PutFirewallRule(p) => scopes.contains(&(*section, p.rule.context)),
            Action::PutPeeringAccessRule(p) => scopes.contains(&(*section, p.relation.bytes())),
            _ => false,
        };
        if !scoped && !desired.clear.contains(section) {
            continue;
        }
        let op = version(section, id).ok_or(Error::Invalid("NETWORK_CONFIG_RULE_VERSION_MISSING"))?;
        if let Some(remove) = withdraw(action, op) {
            summary.to_remove.push(PlanEntry {
                section,
                id: id.clone(),
            });
            let relax = matches!(action,Action::PutFirewallRule(p) if p.rule.effect==Effect::Deny)
                || matches!(action,Action::PutPeeringAccessRule(p) if p.effect==Effect::Deny);
            if relax {
                changes.grant.push(remove);
            } else {
                changes.restrict.push(remove);
            }
        }
    }
    changes.grant.sort_by_key(|a| match a {
        Action::PutPeeringAccessRule(p) if p.effect == Effect::Deny => 0,
        Action::RemoveFirewallRule(_) | Action::RemovePeeringAccessRule(_) => 2,
        _ => 1,
    });
    Ok(changes)
}

fn advance(next: &mut Action, old: &Action) -> Result<()> {
    let (version, previous) = match (next, old) {
        (Action::PutPeeringRelation(a), Action::PutPeeringRelation(b)) => (&mut a.generation, b.generation),
        (Action::PutPeeringAccessRule(a), Action::PutPeeringAccessRule(b)) => {
            if a.relation != b.relation {
                return Err(GovernanceError::PeeringVersionConflict.into());
            }
            (&mut a.version, b.version)
        }
        (Action::PutPeeringDiscovery(a), Action::PutPeeringDiscovery(b)) => (&mut a.version, b.version),
        (Action::PutPeeringResources(a), Action::PutPeeringResources(b)) => (&mut a.version, b.version),
        (Action::PutPeeringRelayPolicy(a), Action::PutPeeringRelayPolicy(b)) => (&mut a.version, b.version),
        _ => return Ok(()),
    };
    if *version < previous {
        return Err(GovernanceError::PeeringVersionConflict.into());
    }
    if *version == previous {
        *version = previous.checked_add(1).ok_or(GovernanceError::PeeringVersionConflict)?;
    }
    Ok(())
}
