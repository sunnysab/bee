//! Distributed signed service discovery; TCP health and connection ACLs remain separate.
use super::*;
use bee_core::RpcFailure;
use bee_core::service::{
    grant::Revocation,
    registry::{self, Candidate, Definition, Instance},
};
impl Plane {
    pub(super) fn accept_registry(&mut self, r: Record, m: &Members, wall: u64, now: u64) -> Result<Apply> {
        let mut cancel = Vec::new();
        if r.claims.kind == Kind::Revocation {
            let revoke = Revocation::decode_body(&r.body)?;
            let before = self.registry.snapshot();
            if revoke.target_kind == 5 {
                for fact in before.instances {
                    if fact.record.id()? == revoke.target && node_id(&fact.record.origin) == self.owner {
                        let instance = Instance::decode_body(&fact.record.body)?;
                        cancel.push((instance.service, instance.id));
                    }
                }
            } else if revoke.target_kind == 6 {
                for fact in before.definitions {
                    if fact.record.id()? == revoke.target {
                        let d = Definition::decode_body(&fact.record.body)?;
                        cancel.extend(self.local_instances.keys().filter(|key| key.0 == d.service).copied());
                    }
                }
            }
        }
        let mut candidate = self.registry.clone();
        let result = candidate.accept(r, m, wall, now)?;
        if result != registry::Apply::Duplicate {
            self.persist_components(
                self.policy.clone(),
                self.guests.clone(),
                candidate,
                self.exposures.clone(),
            )?;
        }
        if !matches!(result, registry::Apply::CapacityDenied) {
            for key in cancel {
                self.local_instances.remove(&key);
            }
        }
        match result {
            registry::Apply::Duplicate => Ok(Apply::Duplicate),
            registry::Apply::Conflict => Ok(Apply::Conflict),
            registry::Apply::CapacityDenied => Err(Error::Rpc(RpcFailure::RegistryUnavailable)),
            _ => Ok(Apply::Inserted),
        }
    }
    fn publish_registry(
        &mut self,
        identity: &Identity,
        m: &Members,
        object: (Kind, Vec<u8>),
        expires: u64,
        wall: u64,
        now: u64,
    ) -> Result<Record> {
        let r = self.make_record(identity, m, object, expires, wall, now)?;
        self.accept(r.clone(), None, m, wall, now)?;
        Ok(r)
    }
    pub(super) fn refresh_instances(
        &mut self,
        identity: &Identity,
        m: &Members,
        peers: &[NodeId],
        wall: u64,
        now: u64,
    ) -> Result<()> {
        let due: Vec<_> = self
            .local_instances
            .iter()
            .filter(|(_, (_, next))| now >= *next)
            .map(|(key, (port, _))| (*key, *port))
            .collect();
        for ((service, id), port) in due {
            if self.store.busy() {
                break;
            }
            if let Some(config) = self.local_instances.get_mut(&(service, id)) {
                config.1 = now.saturating_add(10_000);
            }
            let Some((definition, body)) = self.registry.definition(&service, m, wall, now) else {
                continue;
            };
            if !m.get(&identity.id(), wall, now).is_ok_and(|member| member.data)
                || !body.delegates.contains(&registry::Delegate {
                    node: identity.id(),
                    port,
                })
            {
                self.local_instances.remove(&(service, id));
                continue;
            }
            let instance = Instance {
                service,
                id,
                definition,
                target: identity.id(),
                target_port: port,
                weight: 1,
            };
            let r = self.publish_registry(
                identity,
                m,
                (Kind::ServiceInstance, instance.encode_body()?),
                wall.saturating_add(30),
                wall,
                now,
            )?;
            self.enqueue(r.id()?, peers, None)?;
        }
        Ok(())
    }
}
impl Node {
    /// 检查服务存储的健康状态，不扫描已持久化对象。
    pub(super) fn service_store_healthy(&self) -> Result<()> {
        let plane = self
            .service_plane
            .as_ref()
            .ok_or(Error::Rpc(RpcFailure::ServiceNotEnabled))?;
        if plane.store.unavailable()? {
            return Err(Error::Rpc(RpcFailure::ServiceStateUnavailable));
        }
        Ok(())
    }

    /// 核对已持久化的服务存储镜像；成功不代表治理提交。
    pub(super) fn service_store_contains(&self, object_id: [u8; 32]) -> Result<bool> {
        let plane = self
            .service_plane
            .as_ref()
            .ok_or(Error::Rpc(RpcFailure::ServiceNotEnabled))?;
        if plane.store.unavailable()? {
            return Err(Error::Rpc(RpcFailure::ServiceStateUnavailable));
        }
        for row in plane.store.rows()? {
            if row.record.id()? == object_id {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// 按 object_id 排序，只返回当前有效的公开 Definition。
    /// 使用 Registry 副本进行时间校验，读取本身不改变已发布的状态。
    pub(super) fn current_service_definitions(&self, wall: u64, now: u64) -> Result<Vec<([u8; 32], Definition)>> {
        let enrollment = self
            .enrollment
            .as_ref()
            .ok_or(Error::Rpc(RpcFailure::ServiceRequiresEnrollment))?;
        let plane = self
            .service_plane
            .as_ref()
            .ok_or(Error::Rpc(RpcFailure::ServiceNotEnabled))?;
        if plane.store.unavailable()? || plane.registry.unavailable() {
            return Err(Error::Rpc(RpcFailure::ServiceStateUnavailable));
        }
        let services = plane
            .registry
            .snapshot()
            .definitions
            .into_iter()
            .map(|fact| Definition::decode_body(&fact.record.body).map(|body| body.service))
            .collect::<Result<std::collections::BTreeSet<_>>>()?;
        let mut registry = plane.registry.clone();
        let mut definitions: Vec<_> = services
            .into_iter()
            .filter_map(|service| registry.definition(&service, &enrollment.members, wall, now))
            .collect();
        definitions.sort_unstable_by_key(|(object_id, _)| *object_id);
        Ok(definitions)
    }

    /// 纯读：该服务有且仅有一条当前有效、未撤销的已发布定义事实。
    ///
    /// 只读已接受的签名事实快照与撤销索引：不推进时钟、不 clone Registry、不调用
    /// `definition()`、不重验签，也不构造候选。返回 `false` 表示没有可证明的发布事实，
    /// 不区分从未发布、过期、撤销和冲突；调用方按未知处理。
    pub(super) fn service_definition_published(&self, service: [u8; 16], wall: u64) -> Result<bool> {
        // 与写入路径共用同一健康判断：写入 worker 毒化后不再回答已发布事实。
        self.service_store_healthy()
            .map_err(|_| Error::Rpc(RpcFailure::ServiceStateUnavailable))?;
        let plane = self
            .service_plane
            .as_ref()
            .ok_or(Error::Rpc(RpcFailure::ServiceStateUnavailable))?;
        if plane.registry.unavailable() {
            return Err(Error::Rpc(RpcFailure::ServiceStateUnavailable));
        }
        let mut matched = Vec::new();
        for fact in plane.registry.snapshot().definitions {
            let definition = Definition::decode_body(&fact.record.body)
                .map_err(|_| Error::Rpc(RpcFailure::ServiceStateUnavailable))?;
            if definition.service == service {
                matched.push(fact);
            }
        }
        let [fact] = matched.as_slice() else {
            return Ok(false);
        };
        if fact.expired || fact.record.claims.expires <= wall {
            return Ok(false);
        }
        let id = fact
            .record
            .id()
            .map_err(|_| Error::Rpc(RpcFailure::ServiceStateUnavailable))?;
        Ok(!plane.registry.is_revoked(6, &id))
    }

    /// 推导撤销权限范围；未知目标由上层使用 Network 范围。
    pub(super) fn service_revocation_scope(&self, revoke: &Revocation) -> Result<Option<Scope>> {
        if !matches!(revoke.target_kind, 5 | 6) {
            return Err(Error::Invalid("NOT_REGISTRY_REVOCATION"));
        }
        let plane = self
            .service_plane
            .as_ref()
            .ok_or(Error::Rpc(RpcFailure::ServiceNotEnabled))?;
        if plane.store.unavailable()? || plane.registry.unavailable() {
            return Err(Error::Rpc(RpcFailure::ServiceStateUnavailable));
        }
        let snapshot = plane.registry.snapshot();
        let resources: Vec<([u8; 16], u16)> = if revoke.target_kind == 5 {
            snapshot
                .instances
                .into_iter()
                .filter(|fact| fact.record.id().is_ok_and(|id| id == revoke.target))
                .filter_map(|fact| {
                    Instance::decode_body(&fact.record.body)
                        .ok()
                        .map(|instance| (instance.service, PUBLISH_SERVICES))
                })
                .collect()
        } else {
            snapshot
                .definitions
                .into_iter()
                .filter(|fact| fact.record.id().is_ok_and(|id| id == revoke.target))
                .filter_map(|fact| {
                    Definition::decode_body(&fact.record.body)
                        .ok()
                        .map(|definition| (definition.service, PUBLISH_SERVICES))
                })
                .collect()
        };
        let Some((resource, mask)) = resources.first().copied() else {
            return Ok(None);
        };
        if mask != PUBLISH_SERVICES || resources.iter().any(|entry| *entry != (resource, mask)) {
            return Ok(None);
        }
        Ok(Some(Scope::Resource(resource.try_into()?)))
    }

    pub async fn publish_service_definition(
        &mut self,
        definition: Definition,
        expires: u64,
        wall: u64,
        now: u64,
    ) -> Result<[u8; 32]> {
        self.service_write(wall, now, |node| {
            node.submit_service_definition(definition, expires, wall, now)
        })
        .await
    }

    pub(crate) fn submit_service_definition(
        &mut self,
        definition: Definition,
        expires: u64,
        wall: u64,
        now: u64,
    ) -> Result<[u8; 32]> {
        self.check_member_lease(self.id(), now, false)?;
        let peers = self.service_peers(wall, now);
        let e = self
            .enrollment
            .as_ref()
            .ok_or(Error::Rpc(RpcFailure::ServiceRequiresEnrollment))?;
        let p = self
            .service_plane
            .as_mut()
            .ok_or(Error::Rpc(RpcFailure::ServiceNotEnabled))?;
        let r = p.publish_registry(
            &self.identity,
            &e.members,
            (Kind::ServiceDefinition, definition.encode_body()?),
            expires,
            wall,
            now,
        )?;
        let id = r.id()?;
        p.enqueue(id, &peers, None)?;
        Ok(id)
    }
    pub async fn publish_service_instance(&mut self, instance: Instance, wall: u64, now: u64) -> Result<[u8; 32]> {
        self.service_write(wall, now, |node| node.submit_service_instance(instance, wall, now))
            .await
    }

    pub(crate) fn submit_service_instance(&mut self, instance: Instance, wall: u64, now: u64) -> Result<[u8; 32]> {
        self.check_member_lease(self.id(), now, true)?;
        let peers = self.service_peers(wall, now);
        let e = self
            .enrollment
            .as_ref()
            .ok_or(Error::Rpc(RpcFailure::ServiceRequiresEnrollment))?;
        let p = self
            .service_plane
            .as_mut()
            .ok_or(Error::Rpc(RpcFailure::ServiceNotEnabled))?;
        if !p.local_instances.contains_key(&(instance.service, instance.id)) && p.local_instances.len() >= 16 {
            return Err(Error::Rpc(RpcFailure::LocalServiceBudget));
        }
        let r = p.publish_registry(
            &self.identity,
            &e.members,
            (Kind::ServiceInstance, instance.encode_body()?),
            wall.saturating_add(30),
            wall,
            now,
        )?;
        let id = r.id()?;
        p.local_instances.insert(
            (instance.service, instance.id),
            (instance.target_port, now.saturating_add(10_000)),
        );
        p.enqueue(id, &peers, None)?;
        Ok(id)
    }
    pub async fn withdraw_service_object(
        &mut self,
        target_kind: u8,
        target: [u8; 32],
        wall: u64,
        now: u64,
    ) -> Result<[u8; 32]> {
        self.service_write(wall, now, |node| {
            node.submit_service_withdrawal(target_kind, target, wall, now)
        })
        .await
    }

    pub(crate) fn submit_service_withdrawal(
        &mut self,
        target_kind: u8,
        target: [u8; 32],
        wall: u64,
        now: u64,
    ) -> Result<[u8; 32]> {
        if !matches!(target_kind, 5 | 6) {
            return Err(Error::Invalid("NOT_REGISTRY_REVOCATION"));
        }
        self.check_member_lease(self.id(), now, false)?;
        let peers = self.service_peers(wall, now);
        let e = self
            .enrollment
            .as_ref()
            .ok_or(Error::Rpc(RpcFailure::ServiceRequiresEnrollment))?;
        let p = self
            .service_plane
            .as_mut()
            .ok_or(Error::Rpc(RpcFailure::ServiceNotEnabled))?;
        let r = p.publish_registry(
            &self.identity,
            &e.members,
            (Kind::Revocation, Revocation { target_kind, target }.encode_body()?),
            u64::MAX,
            wall,
            now,
        )?;
        let id = r.id()?;
        p.enqueue(id, &peers, None)?;
        Ok(id)
    }
    /// Stops local renewals only; the last signed lease expires normally unless explicitly withdrawn.
    pub fn stop_service_publication(&mut self, service: [u8; 16], instance: [u8; 16]) -> Result<()> {
        let p = self
            .service_plane
            .as_mut()
            .ok_or(Error::Rpc(RpcFailure::ServiceNotEnabled))?;
        p.store.ensure_healthy()?;
        p.local_instances.remove(&(service, instance));
        Ok(())
    }
    /// Signed live declarations only. Caller must still authorize and locally health-check a connection.
    pub fn service_candidates(&mut self, service: [u8; 16], wall: u64, now: u64) -> Result<Vec<Candidate>> {
        self.check_member_lease(self.id(), now, false)?;
        let e = self
            .enrollment
            .as_ref()
            .ok_or(Error::Rpc(RpcFailure::ServiceRequiresEnrollment))?;
        let p = self
            .service_plane
            .as_mut()
            .ok_or(Error::Rpc(RpcFailure::ServiceNotEnabled))?;
        p.advance(wall, now)?;
        Ok(p.registry.candidates(&service, &e.members, wall, now))
    }
}
