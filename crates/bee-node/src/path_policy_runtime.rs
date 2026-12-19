use super::Endpoint;
use bee_core::path_policy::{
    CompiledPathPolicy, Effective, PathFamily, PolicyAuthority, RoutePolicy,
};
use bee_core::{Error, NodeId, PathId, Result, control::Payload, label::RelayPolicy};
use bee_path::Installer;
use std::collections::{BTreeMap, BTreeSet};

pub(super) struct PathPolicyRuntime {
    pub(super) policy: RelayPolicy,
    pub(super) local: CompiledPathPolicy,
    pub(super) authority: PolicyAuthority,
    pub(super) governed: BTreeMap<NodeId, Effective>,
    // 这五项是成员治理面（`controller` 写入、服务运行时 API 读取）的策略状态；
    // Android 没有治理面，因此也没有可报告的策略世代、阻断集与回退计数。
    #[cfg(any(target_os = "linux", windows))]
    pub(super) generation: u64,
    #[cfg(any(target_os = "linux", windows))]
    pub(super) blocked: BTreeSet<NodeId>,
    #[cfg(any(target_os = "linux", windows))]
    pub(super) fallback_count: u64,
    #[cfg(any(target_os = "linux", windows))]
    pub(super) fallback_paths: BTreeSet<PathId>,
    #[cfg(any(target_os = "linux", windows))]
    pub(super) bind_stale: bool,
    pub(super) routes: BTreeMap<NodeId, NodeId>,
    pub(super) paths: Installer,
    pub(super) path_metrics: BTreeMap<PathId, super::metrics::PathMetrics>,
    pub(super) source_paths: BTreeSet<PathId>,
    #[cfg(target_os = "linux")]
    pub(super) family_preferences: Vec<super::bind::FamilyPreference>,
}

impl PathPolicyRuntime {
    pub(super) fn new(paths: Installer, allow_relay: bool) -> Self {
        Self {
            policy: RelayPolicy {
                allow_relay,
                live_neighbors: BTreeSet::new(),
            },
            local: CompiledPathPolicy::default(),
            authority: PolicyAuthority::Off,
            governed: BTreeMap::new(),
            #[cfg(any(target_os = "linux", windows))]
            generation: 0,
            #[cfg(any(target_os = "linux", windows))]
            blocked: BTreeSet::new(),
            #[cfg(any(target_os = "linux", windows))]
            fallback_count: 0,
            #[cfg(any(target_os = "linux", windows))]
            fallback_paths: BTreeSet::new(),
            #[cfg(any(target_os = "linux", windows))]
            bind_stale: false,
            routes: BTreeMap::new(),
            paths,
            path_metrics: BTreeMap::new(),
            source_paths: BTreeSet::new(),
            #[cfg(target_os = "linux")]
            family_preferences: Vec::new(),
        }
    }

    pub(super) fn endpoint_family_rank(&self, endpoint: Endpoint) -> u8 {
        #[cfg(target_os = "linux")]
        {
            let preferred = self
                .family_preferences
                .get(endpoint.socket)
                .copied()
                .unwrap_or_default();
            u8::from(matches!(
                (preferred, endpoint.address.is_ipv6()),
                (super::bind::FamilyPreference::PreferIpv4, true)
                    | (super::bind::FamilyPreference::PreferIpv6, false)
            ))
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = endpoint;
            0
        }
    }

    pub(super) fn effective_path_rule(&self, peer: NodeId) -> Option<Effective> {
        self.governed.get(&peer).copied().or_else(|| {
            bee_core::path_policy::effective(
                self.local.rule_for(&peer).map(|(rule, _, _)| rule),
                None,
                self.authority,
            )
        })
    }

    pub(super) fn check_policy_distance(&self, peer: NodeId, distance: usize) -> Result<()> {
        match self.effective_path_rule(peer) {
            Some(Effective::Conflict) => Err(Error::Path(bee_core::PathError::PolicyConflict)),
            Some(Effective::Rule { route, .. })
                if !bee_core::path_policy::allows_hop_count(route, distance) =>
            {
                Err(Error::Path(match route {
                    RoutePolicy::RelayOnly => bee_core::PathError::PolicyNoRelayPath,
                    _ => bee_core::PathError::PolicyDirectOnly,
                }))
            }
            _ => Ok(()),
        }
    }

    pub(super) fn check_neighbor_policy(&self, peer: NodeId) -> Result<()> {
        self.check_policy_distance(peer, 1)
    }

    pub(super) fn check_policy_family(&self, peer: NodeId, ipv6: bool) -> Result<()> {
        match self.effective_path_rule(peer) {
            Some(Effective::Conflict) => Err(Error::Path(bee_core::PathError::PolicyConflict)),
            Some(Effective::Rule { family, .. })
                if matches!(
                    (family, ipv6),
                    (PathFamily::Ipv4Only, true) | (PathFamily::Ipv6Only, false)
                ) =>
            {
                Err(Error::Path(bee_core::PathError::PolicyFamilyDenied))
            }
            _ => Ok(()),
        }
    }

    pub(super) fn check_path_policy_hops(&self, hops: &[NodeId], local: NodeId) -> Result<()> {
        if self.local.is_empty() && self.governed.is_empty() {
            return Ok(());
        }
        let at = hops
            .iter()
            .position(|peer| *peer == local)
            .ok_or(Error::Path(bee_core::PathError::NotOnPath))?;
        for (index, peer) in hops.iter().enumerate() {
            if index != at {
                self.check_policy_distance(*peer, at.abs_diff(index))?;
            }
        }
        Ok(())
    }

    pub(super) fn path_policy_family(
        &self,
        path: PathId,
        requested: Option<bool>,
        local: NodeId,
    ) -> Result<Option<bool>> {
        if self.local.is_empty() && self.governed.is_empty() {
            return Ok(requested);
        }
        let hops = self
            .paths
            .hops(path)
            .ok_or(Error::Invalid("UNKNOWN_PATH"))?;
        self.hops_policy_family(hops, requested, local)
    }

    pub(super) fn hops_policy_family(
        &self,
        hops: &[NodeId],
        requested: Option<bool>,
        local: NodeId,
    ) -> Result<Option<bool>> {
        if self.local.is_empty() && self.governed.is_empty() {
            return Ok(requested);
        }
        self.check_path_policy_hops(hops, local)?;
        let mut required = requested;
        for peer in hops.iter().filter(|peer| **peer != local) {
            if let Some(Effective::Rule { family, .. }) = self.effective_path_rule(*peer) {
                let family = match family {
                    PathFamily::Any => continue,
                    PathFamily::Ipv4Only => false,
                    PathFamily::Ipv6Only => true,
                };
                if required.is_some_and(|value| value != family) {
                    return Err(Error::Path(bee_core::PathError::PolicyFamilyDenied));
                }
                required = Some(family);
            }
        }
        Ok(required)
    }

    pub(super) fn forward_control_family(
        &self,
        bytes: &[u8],
        local: NodeId,
    ) -> Result<Option<bool>> {
        if self.local.is_empty() && self.governed.is_empty() {
            return Ok(None);
        }
        let raw = bee_wire::envelope::SignedFrame::decode(bytes, bee_wire::envelope::STREAM_MAX)?;
        let payload = Payload::decode(raw.header.message_type, raw.payload)?;
        self.policy_control_family(&payload, local)
    }

    pub(super) fn policy_control_family(
        &self,
        payload: &Payload,
        local: NodeId,
    ) -> Result<Option<bool>> {
        if matches!(payload, Payload::Release { .. } | Payload::Abort { .. }) {
            return Ok(None);
        }
        let hops = match payload {
            Payload::Request(request) => Some(request.hops.as_slice()),
            _ => payload.path().and_then(|(path, _)| self.paths.hops(path)),
        };
        hops.map_or(Ok(None), |hops| self.hops_policy_family(hops, None, local))
    }
}
