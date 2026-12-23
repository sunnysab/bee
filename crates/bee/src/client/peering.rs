use super::*;

impl Client {
    pub fn peering(&self) -> Peering<'_> {
        Peering { client: self }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TransitIssueRequest {
    pub holder: NodeId,
    pub audience: [u8; 32],
    pub declaration: [u8; 32],
    pub source: CidrPrefix,
    pub destination: CidrPrefix,
    pub revision: u64,
}

#[derive(Clone, Copy)]
pub struct Peering<'a> {
    client: &'a Client,
}

impl Peering<'_> {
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

    pub fn transit_issue(
        &self,
        request: &TransitIssueRequest,
        key: Option<&str>,
    ) -> Result<TransitGrantIssued, ClientError> {
        let params = p::PeeringTransitIssueRequest {
            holder: Some(request.holder.to_vec()),
            audience: Some(request.audience.to_vec()),
            declaration: Some(request.declaration.to_vec()),
            source: Some(request.source.to_string()),
            destination: Some(request.destination.to_string()),
            revision: Some(request.revision),
        };
        self.client
            .typed_write(Operation::PeeringTransitIssue(params), key, |outcome| match outcome {
                Outcome::PeeringTransitIssue(value) => Some(value),
                _ => None,
            })
    }
}
