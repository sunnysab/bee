use super::*;

impl Client {
    /// 节点级 Guest 地址查询与分配接口。
    pub fn guest(&self) -> Guest<'_> {
        Guest { client: self }
    }
}

/// 节点级 Guest 地址与 GuestEpoch 策略接口。
#[derive(Clone, Copy)]
pub struct Guest<'a> {
    client: &'a Client,
}

/// Guest 与 Service 共享的策略写入选择器。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PolicyScope {
    Service,
    GuestEpoch,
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
}
