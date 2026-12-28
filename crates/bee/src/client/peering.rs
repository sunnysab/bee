use super::*;

impl Client {
    pub fn peering(&self) -> Peering<'_> {
        Peering { client: self }
    }
}

#[derive(Clone, Copy)]
pub struct Peering<'a> {
    client: &'a Client,
}

impl Peering<'_> {
    /// 快照加入或压缩后，提交日志不一定包含创建操作。使用完整的当前声明和删除水位。
    pub fn policies_at(&self, head: &GovernanceHead) -> Result<bee_core::network_config::PolicySet, ClientError> {
        let export = self.client.network().export()?;
        let view = export.view;
        if view.network != head.network
            || view.epoch != head.epoch
            || view.head_seq != head.seq
            || view.head_id != head.commit_id
            || view.digest != head.digest
        {
            return Err(ClientError::ViewChanged);
        }
        let current = bee_local_config::network_config::parse(export.toml.as_bytes())
            .map_err(|_| ClientError::InvalidResponse)?;
        if current.network != head.network
            || current.epoch != head.epoch
            || current.policies.root != Some(head.governance_public)
        {
            return Err(ClientError::InvalidResponse);
        }
        Ok(current.policies)
    }

    /// 安装对端签发的原始 PAC1 访问凭据。
    pub fn install_access_credential(
        &self,
        credential: &[u8],
        key: Option<&str>,
    ) -> Result<PeeringMaterialAccepted, ClientError> {
        let params = p::PeeringInstallAccessCredentialRequest {
            credential: Some(credential.to_vec()),
        };
        self.client.typed_write_checked(
            Operation::PeeringInstallAccessCredential(params),
            key,
            |outcome| match outcome {
                Outcome::PeeringInstallAccessCredential(value) => Some(value),
                _ => None,
            },
            |value: &PeeringMaterialAccepted| value.accepted && value.changed.is_none(),
        )
    }

    /// 安装本网络治理根签发的原始 PID1 签发委托。
    pub fn install_issuer_delegation(
        &self,
        delegation: &[u8],
        key: Option<&str>,
    ) -> Result<PeeringMaterialAccepted, ClientError> {
        let params = p::PeeringInstallIssuerDelegationRequest {
            delegation: Some(delegation.to_vec()),
        };
        self.client.typed_write_checked(
            Operation::PeeringInstallIssuerDelegation(params),
            key,
            |outcome| match outcome {
                Outcome::PeeringInstallIssuerDelegation(value) => Some(value),
                _ => None,
            },
            |value: &PeeringMaterialAccepted| value.accepted && value.changed.is_none(),
        )
    }

    /// 登记隐私中继关系的会合服务端点和本网共享会合密钥。
    pub fn set_rendezvous_endpoint(
        &self,
        relation: [u8; 32],
        socket: u64,
        endpoint: std::net::SocketAddr,
        key: [u8; 32],
        key_idempotency: Option<&str>,
    ) -> Result<PeeringMaterialAccepted, ClientError> {
        let params = p::PeeringSetRendezvousEndpointRequest {
            relation: Some(relation.to_vec()),
            socket: Some(socket),
            endpoint: Some(endpoint.to_string()),
            key: Some(key.to_vec()),
        };
        self.client.typed_write_checked(
            Operation::PeeringSetRendezvousEndpoint(params),
            key_idempotency,
            |outcome| match outcome {
                Outcome::PeeringSetRendezvousEndpoint(value) => Some(value),
                _ => None,
            },
            |value: &PeeringMaterialAccepted| value.accepted && value.changed.is_none(),
        )
    }

    /// 登记跨网关系的发现入口。
    pub fn set_bootstrap_endpoint(
        &self,
        relation: [u8; 32],
        socket: u64,
        endpoint: std::net::SocketAddr,
        key: Option<&str>,
    ) -> Result<PeeringMaterialAccepted, ClientError> {
        let params = p::PeeringSetBootstrapEndpointRequest {
            relation: Some(relation.to_vec()),
            socket: Some(socket),
            endpoint: Some(endpoint.to_string()),
        };
        self.client.typed_write_checked(
            Operation::PeeringSetBootstrapEndpoint(params),
            key,
            |outcome| match outcome {
                Outcome::PeeringSetBootstrapEndpoint(value) => Some(value),
                _ => None,
            },
            |value: &PeeringMaterialAccepted| value.accepted && value.changed.is_none(),
        )
    }

    /// 移除跨网关系的固定发现入口。
    pub fn remove_bootstrap_endpoint(
        &self,
        relation: [u8; 32],
        socket: u64,
        endpoint: std::net::SocketAddr,
        key: Option<&str>,
    ) -> Result<PeeringMaterialAccepted, ClientError> {
        let params = p::PeeringRemoveBootstrapEndpointRequest {
            relation: Some(relation.to_vec()),
            socket: Some(socket),
            endpoint: Some(endpoint.to_string()),
        };
        self.client.typed_write_checked(
            Operation::PeeringRemoveBootstrapEndpoint(params),
            key,
            |outcome| match outcome {
                Outcome::PeeringRemoveBootstrapEndpoint(value) => Some(value),
                _ => None,
            },
            |value: &PeeringMaterialAccepted| value.accepted && value.changed.is_some(),
        )
    }

    /// 登记或更新跨网关系的本机 DHT 绑定。
    #[allow(clippy::too_many_arguments)]
    pub fn set_dht(
        &self,
        relation: [u8; 32],
        ipv4_socket: Option<u64>,
        ipv6_socket: Option<u64>,
        mode: DhtMode,
        key_file: Option<&std::path::Path>,
        key_generation: Option<u64>,
        bootstrap: &[String],
        key: Option<&str>,
    ) -> Result<PeeringMaterialAccepted, ClientError> {
        if ipv4_socket == ipv6_socket {
            return Err(ClientError::Transport(Error::Invalid("MANAGEMENT_BAD_ARGUMENTS")));
        }
        let key_file = match key_file {
            Some(path) => Some(
                path.to_str()
                    .ok_or(ClientError::Transport(Error::Invalid("MANAGEMENT_BAD_ARGUMENTS")))?
                    .to_owned(),
            ),
            None => None,
        };
        let params = p::PeeringSetDhtRequest {
            relation: Some(relation.to_vec()),
            ipv4_socket,
            ipv6_socket,
            mode: Some(wire(DhtModeName::from(mode)).map_err(ClientError::Transport)?),
            key_file,
            key_generation,
            bootstrap: bootstrap.to_vec(),
        };
        self.client.typed_write_checked(
            Operation::PeeringSetDht(params),
            key,
            |outcome| match outcome {
                Outcome::PeeringSetDht(value) => Some(value),
                _ => None,
            },
            |value: &PeeringMaterialAccepted| value.accepted && value.changed.is_some(),
        )
    }

    /// 安装对端根签发的原始 PRV1 撤销证明。
    pub fn install_revocation(
        &self,
        revocation: &[u8],
        key: Option<&str>,
    ) -> Result<PeeringMaterialAccepted, ClientError> {
        let params = p::PeeringInstallRevocationRequest {
            revocation: Some(revocation.to_vec()),
        };
        self.client.typed_write_checked(
            Operation::PeeringInstallRevocation(params),
            key,
            |outcome| match outcome {
                Outcome::PeeringInstallRevocation(value) => Some(value),
                _ => None,
            },
            |value: &PeeringMaterialAccepted| value.accepted && value.changed.is_some(),
        )
    }
}
