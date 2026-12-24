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
        let policy = wire(policy).map_err(ClientError::Transport)?;
        let kind = match scope {
            PolicyScope::Service => p::services_policy_put_request::Kind::Policy(policy),
            PolicyScope::GuestEpoch => p::services_policy_put_request::Kind::GuestEpoch(policy),
            PolicyScope::GuestLocalService => p::services_policy_put_request::Kind::GuestLocalService(policy),
        };
        self.client.typed_write(
            Operation::ServicesPolicyPut(p::ServicesPolicyPutRequest { kind: Some(kind) }),
            key,
            |outcome| match outcome {
                Outcome::ServicesPolicyPut(value) => Some(value),
                _ => None,
            },
        )
    }

    pub fn grant(&self, grant: GuestGrantDto, key: Option<&str>) -> Result<ObjectCommit, ClientError> {
        let params = p::GuestGrantRequest {
            grant: Some(wire(grant).map_err(ClientError::Transport)?),
        };
        self.client
            .typed_write(Operation::GuestGrant(params), key, |outcome| match outcome {
                Outcome::GuestGrant(value) => Some(value),
                _ => None,
            })
    }

    pub fn revoke(
        &self,
        kind: GuestRevocationKind,
        target: &[u8; 32],
        key: Option<&str>,
    ) -> Result<ObjectCommit, ClientError> {
        let params = p::GuestRevoke {
            kind: Some(wire(kind).map_err(ClientError::Transport)?),
            target: Some(target.to_vec()),
        };
        self.client
            .typed_write(Operation::GuestRevoke(params), key, |outcome| match outcome {
                Outcome::GuestRevoke(value) => Some(value),
                _ => None,
            })
    }

    pub fn resource(&self, guest: &[u8; 32], local_service: &[u8; 16]) -> Result<GuestResourceStatus, ClientError> {
        let params = p::GuestResourceRequest {
            guest: Some(guest.to_vec()),
            local_service: Some(local_service.to_vec()),
        };
        self.client
            .typed_call(Operation::GuestResource(params), |outcome| match outcome {
                Outcome::GuestResource(value) => Some(value),
                _ => None,
            })
    }

    pub fn status(&self, resource: &[u8; 16]) -> Result<GuestStatus, ClientError> {
        self.client.typed_call(
            Operation::GuestStatus(p::GuestStatusRequest {
                resource: Some(resource.to_vec()),
            }),
            |outcome| match outcome {
                Outcome::GuestStatus(value) => Some(value),
                _ => None,
            },
        )
    }

    pub fn grant_status(
        &self,
        resource: &[u8; 16],
    ) -> Result<Listing<GuestGrantStatusRecord, GovernanceView>, ClientError> {
        self.client
            .collect_typed(bee_core::service::guest::MAX_GRANTS, |cursor| {
                self.grant_status_page(resource, cursor, Some(PAGE_LIMIT as u8))
            })
    }

    pub fn grant_status_page(
        &self,
        resource: &[u8; 16],
        cursor: Option<&str>,
        limit: Option<u8>,
    ) -> Result<Page<GuestGrantStatusRecord, GovernanceView>, ClientError> {
        let params = p::GuestGrantStatusRequest {
            resource: Some(resource.to_vec()),
            cursor: cursor.map(str::to_owned),
            limit: limit.map(u32::from),
        };
        let outcome = self.client.exchange_typed(Operation::GuestGrantStatus(params), None)?;
        decode_page!(outcome, GuestGrantStatus, required)
    }

    pub fn address_status_page(
        &self,
        guest_public: Option<&[u8; 32]>,
        cursor: Option<&str>,
        limit: Option<u8>,
    ) -> Result<Page<GuestAddressStatusRecord, GovernanceView>, ClientError> {
        let params = p::GuestAddressStatusRequest {
            guest_public: guest_public.map(|guest| guest.to_vec()),
            cursor: cursor.map(str::to_owned),
            limit: limit.map(u32::from),
        };
        let outcome = self
            .client
            .exchange_typed(Operation::GuestAddressStatus(params), None)?;
        decode_page!(outcome, GuestAddressStatus, required)
    }

    pub fn address_status(
        &self,
        guest_public: Option<&[u8; 32]>,
    ) -> Result<Listing<GuestAddressStatusRecord, GovernanceView>, ClientError> {
        self.client
            .collect_typed(bee_core::management::MAX_GUEST_ADDRESSES, |cursor| {
                self.address_status_page(guest_public, cursor, Some(PAGE_LIMIT as u8))
            })
    }

    pub fn allocate_address(
        &self,
        guest_public: &[u8; 32],
        pool: &[u8; 16],
    ) -> Result<GuestAddressPreparation, ClientError> {
        let params = p::GuestAllocateAddressRequest {
            guest_public: Some(guest_public.to_vec()),
            pool: Some(pool.to_vec()),
        };
        self.client
            .typed_call(Operation::GuestAllocateAddress(params), |outcome| match outcome {
                Outcome::GuestAllocateAddress(value) => Some(value),
                _ => None,
            })
    }

    pub fn prepare_addresses(&self, grant: &[u8; 32], index: u8) -> Result<GuestAddressPreparation, ClientError> {
        let params = p::GuestBundleRequest {
            grant: Some(grant.to_vec()),
            index: Some(u32::from(index)),
        };
        self.client
            .typed_call(Operation::GuestPrepareAddresses(params), |outcome| match outcome {
                Outcome::GuestPrepareAddresses(value) => Some(value),
                _ => None,
            })
    }

    pub fn bundle(&self, grant: &[u8; 32], index: u8) -> Result<GuestBundle, ClientError> {
        let params = p::GuestBundleRequest {
            grant: Some(grant.to_vec()),
            index: Some(u32::from(index)),
        };
        let GuestBundleResult { bundle } =
            self.client
                .typed_call(Operation::GuestBundle(params), |outcome| match outcome {
                    Outcome::GuestBundle(value) => Some(value),
                    _ => None,
                })?;
        Ok(bundle)
    }
}
