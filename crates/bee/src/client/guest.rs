use super::*;

impl Client {
    /// 访客资源、绑定与授权声明查询接口。
    pub fn guest(&self) -> Guest<'_> {
        Guest { client: self }
    }
}

/// 访客资源与授权查询。
#[derive(Clone, Copy)]
pub struct Guest<'a> {
    client: &'a Client,
}

/// Guest 与 Service 共享的策略写入选择器。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PolicyScope {
    Service,
    GuestEpoch,
    GuestLocalService,
}

impl Guest<'_> {
    pub fn policy_put(
        &self,
        scope: PolicyScope,
        policy: ServicePolicyDto,
        key: Option<&str>,
    ) -> Result<ObjectCommit, ClientError> {
        let params = match scope {
            PolicyScope::Service => json!({"policy": policy}),
            PolicyScope::GuestEpoch => json!({"guest_epoch": policy}),
            PolicyScope::GuestLocalService => json!({"guest_local_service": policy}),
        };
        self.client.write_as(Method::ServicesPolicyPut, params, key)
    }

    pub fn grant(
        &self,
        grant: GuestGrantDto,
        key: Option<&str>,
    ) -> Result<ObjectCommit, ClientError> {
        self.client
            .write_as(Method::GuestGrant, json!({"grant": grant}), key)
    }

    pub fn revoke(
        &self,
        kind: GuestRevocationKind,
        target: &[u8; 32],
        key: Option<&str>,
    ) -> Result<ObjectCommit, ClientError> {
        self.client.write_as(
            Method::GuestRevoke,
            json!({"kind": kind, "target": hex(target)}),
            key,
        )
    }

    pub fn resource(
        &self,
        guest: &[u8; 32],
        local_service: &[u8; 16],
    ) -> Result<GuestResourceStatus, ClientError> {
        self.client.call_as(
            Method::GuestResource,
            json!({"guest": hex(guest), "local_service": hex(local_service)}),
        )
    }

    pub fn status(&self, resource: &[u8; 16]) -> Result<GuestStatus, ClientError> {
        self.client
            .call_as(Method::GuestStatus, json!({"resource": hex(resource)}))
    }

    pub fn grant_status(
        &self,
        resource: &[u8; 16],
    ) -> Result<Listing<GuestGrantStatusRecord, GovernanceView>, ClientError> {
        self.client.paged_typed(
            Method::GuestGrantStatus,
            json!({"resource": hex(resource)}),
            bee_core::service::guest::MAX_GRANTS,
        )
    }

    pub fn grant_status_page(
        &self,
        resource: &[u8; 16],
        cursor: Option<&str>,
        limit: Option<u8>,
    ) -> Result<Page<GuestGrantStatusRecord, GovernanceView>, ClientError> {
        let mut params = json!({"resource": hex(resource)});
        if let Some(limit) = limit {
            params["limit"] = json!(limit);
        }
        if let Some(cursor) = cursor {
            params["cursor"] = json!(cursor);
        }
        self.client.call_as(Method::GuestGrantStatus, params)
    }

    pub fn prepare_addresses(
        &self,
        grant: &[u8; 32],
        index: u8,
    ) -> Result<GuestAddressPreparation, ClientError> {
        self.client.call_as(
            Method::GuestPrepareAddresses,
            json!({"grant": hex(grant), "index": index}),
        )
    }

    pub fn bundle(&self, grant: &[u8; 32], index: u8) -> Result<GuestBundle, ClientError> {
        let GuestBundleResult { bundle } = self.client.call_as(
            Method::GuestBundle,
            json!({"grant": hex(grant), "index": index}),
        )?;
        Ok(bundle)
    }
}
