//! 每次请求只提交一次。连接断开或结果未知时，由调用方决定如何查询结果。
use bee_core::{
    Error, NodeId, UncertainOperation,
    identity::Identity,
    management::{DhtMode, Op, OpId, ResourceId},
    membership::TicketClaims,
    network_config::NetworkConfig,
};
use bee_node::management_rpc::{
    AclEvaluation, AclRuleRecord, AddressClaimRecord, AddressRecord, CapabilityRecord, Collection,
    AuditRecord, AuditWindow, AUDIT_WINDOW_LIMIT,
    CommitRecord, ConfigReloadStatus, ConfigSnapshot, ConfigValidation,
    ConnectivityPolicyRecord, DhtModeName, ExposureStateChange, ExposureStatus,
    FirewallRuleRecord, GovernanceHead, GovernanceView, GuestAddressPreparation,
    GuestGrantStatusRecord, GuestResourceStatus, GuestStatus, ManagementSelf, MemberDetail,
    MemberRecord, Method, NetworkExportChunk, NodeDisconnectResponse, NodeStopped, OpDto,
    OperationStatus, PoolRecord, PrepareOp, PreparedOperation, ProxyStateChange,
    ProxyStatus, SecretRotation, ServiceCandidateRecord,
    ServiceDefinitionRecord, ServiceDefinitionTemplate, StunStarted, Submission, PAGE_LIMIT, hex,
    TicketAdmission, TicketInspection, TicketIssuance,
};
use bee_node::status::{ConnectivitySummary, NodeStatusResponse};
use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use std::path::{Path, PathBuf};

#[derive(Debug, thiserror::Error)]
pub enum ClientError {
    #[error("MANAGEMENT_REQUEST_TOO_LARGE")]
    TooLarge,
    #[error("MANAGEMENT_BAD_ARGUMENTS")]
    InvalidKey,
    #[error("MANAGEMENT_CONTROL_FAILED: {0}")]
    Transport(#[source] Error),
    #[error("CURSOR_EXPIRED")]
    ViewChanged,
    #[error("MANAGEMENT_BAD_RESPONSE")]
    InvalidResponse,
    #[error("MANAGEMENT_REJECTED: {code} {message}")]
    Rejected {
        code: String,
        reason: String,
        message: String,
    },
    #[error("MANAGEMENT_RESULT_UNKNOWN: {}", operation.code())]
    Unknown {
        operation: UncertainOperation,
        #[source]
        source: Option<Error>,
    },
    #[error("MANAGEMENT_RESULT_UNKNOWN: method={method}, key={key:?}, cause={source}")]
    WriteUnknown {
        method: String,
        key: String,
        #[source]
        source: Box<ClientError>,
    },
}

impl ClientError {
    /// 写入已发出但响应无效时，同样无法确认是否执行。
    pub fn uncertain_operation(&self) -> Option<UncertainOperation> {
        match self {
            Self::Unknown { operation, .. } => Some(*operation),
            Self::WriteUnknown { source, .. } => Some(
                source
                    .uncertain_operation()
                    .unwrap_or(UncertainOperation::Management),
            ),
            _ => None,
        }
    }
}

/// 同一治理视图内按服务端顺序合并的记录。未受管的本地查询可以没有治理视图。
pub struct Listing<T = Value, V = Value> {
    pub items: Vec<T>,
    pub view: V,
}

impl From<Listing<Value, Value>> for Value {
    fn from(list: Listing<Value, Value>) -> Value {
        Value::Object(
            [
                ("items".to_owned(), Value::Array(list.items)),
                ("view".to_owned(), list.view),
                ("next_cursor".to_owned(), Value::Null),
            ]
            .into_iter()
            .collect(),
        )
    }
}

/// 本地同步管理客户端。使用成员 socket 或管理 socket，Windows 使用命名管道。
pub struct Client {
    socket: PathBuf,
    admin: Option<Identity>,
}

impl Client {
    pub fn new(socket: impl Into<PathBuf>) -> Self {
        Self {
            socket: socket.into(),
            admin: None,
        }
    }

    pub fn with_admin(mut self, file: &Path) -> Result<Self, ClientError> {
        self.admin = Some(bee_local_config::identity::load(file).map_err(ClientError::Transport)?);
        Ok(self)
    }

    pub fn admin_public_key(&self) -> Option<[u8; 32]> {
        self.admin.as_ref().map(Identity::public)
    }

    pub fn status(&self) -> Result<NodeStatusResponse, ClientError> {
        serde_json::from_value(self.call(Method::NodeStatus, json!({}))?)
            .map_err(|_| ClientError::InvalidResponse)
    }

    /// 成员查询接口。读取和写入成员均要求管理员身份。
    pub fn members(&self) -> Members<'_> {
        Members { client: self }
    }

    /// 跨网防火墙规则查询接口。调用要求管理员身份。
    pub fn firewall(&self) -> Firewall<'_> {
        Firewall { client: self }
    }

    /// 治理头、提交历史和操作状态查询接口。
    pub fn governance(&self) -> Governance<'_> {
        Governance { client: self }
    }

    /// 节点与报文 ACL 查询和评估接口。
    pub fn acl(&self) -> Acl<'_> {
        Acl { client: self }
    }

    /// IPAM 地址池、声明与当前地址视图查询接口。
    pub fn ipam(&self) -> Ipam<'_> {
        Ipam { client: self }
    }

    /// 连通性策略查询接口。
    pub fn connectivity(&self) -> Connectivity<'_> {
        Connectivity { client: self }
    }

    /// 网络导出查询接口。
    pub fn network(&self) -> Network<'_> {
        Network { client: self }
    }

    /// 本机服务定义与候选查询接口。
    pub fn services(&self) -> Services<'_> {
        Services { client: self }
    }

    /// 本机代理运行状态与启停接口。
    pub fn proxy(&self) -> Proxy<'_> {
        Proxy { client: self }
    }

    /// Exposure 运行状态与启停接口。
    pub fn exposure(&self) -> Exposure<'_> {
        Exposure { client: self }
    }

    /// 访客资源、绑定与授权声明查询接口。
    pub fn guest(&self) -> Guest<'_> {
        Guest { client: self }
    }

    /// 成员配置快照、校验与重载接口。
    pub fn config(&self) -> Config<'_> {
        Config { client: self }
    }

    /// 本地管理审计摘要查询接口。
    pub fn audit(&self) -> Audit<'_> {
        Audit { client: self }
    }

    pub fn node(&self) -> NodeControl<'_> {
        NodeControl { client: self }
    }

    pub fn tickets(&self) -> Tickets<'_> {
        Tickets { client: self }
    }

    /// 调用不需要幂等键的管理方法。
    pub fn call(&self, method: Method, params: Value) -> Result<Value, ClientError> {
        self.exchange(method, params, None)
    }

    fn call_as<T: DeserializeOwned>(
        &self,
        method: Method,
        params: Value,
    ) -> Result<T, ClientError> {
        serde_json::from_value(self.call(method, params)?)
            .map_err(|_| ClientError::InvalidResponse)
    }

    /// 读取完整集合。视图变化时丢弃部分结果，由调用方决定是否重新查询。
    pub fn list(&self, collection: Collection) -> Result<Listing, ClientError> {
        self.list_pages(collection)
    }

    fn list_pages(&self, collection: Collection) -> Result<Listing, ClientError> {
        self.collect_pages(
            collection.method(),
            collection.max_items(),
            matches!(collection, Collection::Neighbors | Collection::Paths),
            |cursor, limit| json!({"cursor": cursor, "limit": limit}),
        )
    }

    fn collect_pages(
        &self,
        method: Method,
        max_items: usize,
        allow_null_view: bool,
        mut params: impl FnMut(Option<&str>, usize) -> Value,
    ) -> Result<Listing, ClientError> {
        let mut items = Vec::new();
        let mut view = None;
        let mut cursor = None;
        let mut seen = std::collections::BTreeSet::new();
        loop {
            let mut page = self
                .call(method, params(cursor.as_deref(), PAGE_LIMIT))
                .map_err(|error| match error {
                    ClientError::Rejected { code, .. } if code == "CURSOR_EXPIRED" => {
                        ClientError::ViewChanged
                    }
                    other => other,
                })?;
            let mut current = page
                .get_mut("view")
                .ok_or(ClientError::InvalidResponse)?
                .take();
            match &mut current {
                Value::Object(fields) => {
                    fields.remove("observed_at");
                }
                Value::Null if allow_null_view => {}
                _ => return Err(ClientError::InvalidResponse),
            }
            if view.get_or_insert_with(|| current.clone()) != &current {
                return Err(ClientError::ViewChanged);
            }
            let rows = page
                .get_mut("items")
                .and_then(Value::as_array_mut)
                .ok_or(ClientError::InvalidResponse)?;
            if rows.len() > PAGE_LIMIT || items.len() + rows.len() > max_items {
                return Err(ClientError::InvalidResponse);
            }
            let progressed = !rows.is_empty();
            items.append(rows);
            match page.get_mut("next_cursor").map(Value::take) {
                Some(Value::Null) => {
                    return Ok(Listing {
                        items,
                        view: current,
                    });
                }
                Some(Value::String(next))
                    if progressed && !next.is_empty() && seen.insert(next.clone()) =>
                {
                    cursor = Some(next);
                }
                _ => return Err(ClientError::InvalidResponse),
            }
        }
    }

    fn list_typed<T, V>(&self, collection: Collection) -> Result<Listing<T, V>, ClientError>
    where
        T: DeserializeOwned,
        V: DeserializeOwned,
    {
        let listing = self.list_pages(collection)?;
        Self::decode_listing(listing)
    }

    fn paged_typed<T, V>(
        &self,
        method: Method,
        base: Value,
        max_items: usize,
    ) -> Result<Listing<T, V>, ClientError>
    where
        T: DeserializeOwned,
        V: DeserializeOwned,
    {
        let listing = self.collect_pages(method, max_items, false, |cursor, limit| {
            let mut params = base.clone();
            params["cursor"] = json!(cursor);
            params["limit"] = json!(limit);
            params
        })?;
        Self::decode_listing(listing)
    }

    fn decode_listing<T, V>(listing: Listing) -> Result<Listing<T, V>, ClientError>
    where
        T: DeserializeOwned,
        V: DeserializeOwned,
    {
        let items = listing
            .items
            .into_iter()
            .map(|item| {
                serde_json::from_value(item).map_err(|_| ClientError::InvalidResponse)
            })
            .collect::<Result<Vec<_>, _>>()?;
        let view =
            serde_json::from_value(listing.view).map_err(|_| ClientError::InvalidResponse)?;
        Ok(Listing { items, view })
    }

    /// 写入操作可指定幂等键。提交后结果无法确认时，错误保留方法名和实际使用的键。
    pub fn write(
        &self,
        method: Method,
        params: Value,
        key: Option<&str>,
    ) -> Result<Value, ClientError> {
        self.write_value(method, params, key)
            .map(|(value, _)| value)
    }

    fn write_value(
        &self,
        method: Method,
        params: Value,
        key: Option<&str>,
    ) -> Result<(Value, String), ClientError> {
        let generated;
        let key = match key {
            Some(key) => Self::request_key(key)?.to_owned(),
            None => {
                generated = hex(&bee_core::random::<16>().map_err(ClientError::Transport)?);
                generated
            }
        };
        let value = self
            .exchange(method, params, Some(&key))
            .map_err(|error| match error {
                ClientError::Unknown { .. } | ClientError::InvalidResponse => {
                    ClientError::WriteUnknown {
                        method: method.as_str().to_owned(),
                        key: key.clone(),
                        source: Box::new(error),
                    }
                }
                other => other,
            })?;
        Ok((value, key))
    }

    fn write_as<T: DeserializeOwned>(
        &self,
        method: Method,
        params: Value,
        key: Option<&str>,
    ) -> Result<T, ClientError> {
        let (value, key) = self.write_value(method, params, key)?;
        serde_json::from_value(value).map_err(|_| ClientError::WriteUnknown {
            method: method.as_str().to_owned(),
            key,
            source: Box::new(ClientError::InvalidResponse),
        })
    }

    pub fn request_key(key: &str) -> Result<&str, ClientError> {
        if (16..=128).contains(&key.len()) && key.bytes().all(|byte| (0x20..=0x7e).contains(&byte))
        {
            Ok(key)
        } else {
            Err(ClientError::InvalidKey)
        }
    }

    fn exchange(
        &self,
        method: Method,
        params: Value,
        key: Option<&str>,
    ) -> Result<Value, ClientError> {
        // 每个连接只提交一个请求，响应必须回显同一 ID。
        const ID: &str = "bee-cli";
        let mut request = json!({"v":1,"id":ID,"method":method.as_str(),"params":params});
        if let Some(key) = key {
            request["idempotency_key"] = key.into();
        }
        let request = request.to_string();
        if request.len() >= bee_node::CONTROL_REQUEST_LIMIT {
            return Err(ClientError::TooLarge);
        }
        let mut response = match &self.admin {
            Some(admin) => bee_node::control_admin(&self.socket, &request, admin),
            None => bee_node::control(&self.socket, &request),
        }
        .map_err(|error| match error {
            Error::OutcomeUnknown { operation, .. } => ClientError::Unknown {
                operation,
                source: Some(error),
            },
            other => ClientError::Transport(other),
        })?;
        if response["v"] != 1 {
            return Err(ClientError::InvalidResponse);
        }
        // 管理认证在读取请求前完成，因此认证失败时尚无请求 ID。
        let unauthenticated = response.get("id") == Some(&Value::Null)
            && response.get("result").is_none()
            && response["error"]["code"] == "UNAUTHENTICATED";
        if response["id"] != ID && !unauthenticated {
            return Err(ClientError::InvalidResponse);
        }
        let response = response
            .as_object_mut()
            .ok_or(ClientError::InvalidResponse)?;
        match (response.remove("result"), response.remove("error")) {
            (Some(result @ Value::Object(_)), None) => Ok(result),
            (None, Some(error)) => {
                let code = error["code"].as_str().ok_or(ClientError::InvalidResponse)?;
                let reason = error["reason"].as_str().unwrap_or(code).to_owned();
                let message = error["message"].as_str().unwrap_or_default().to_owned();
                let operation = match code {
                    "RESULT_UNKNOWN" => UncertainOperation::Management,
                    "REJOIN_PUBLISH_UNCERTAIN" => UncertainOperation::RejoinPublish,
                    _ => {
                        return Err(ClientError::Rejected {
                            code: code.to_owned(),
                            reason,
                            message,
                        });
                    }
                };
                Err(ClientError::Unknown {
                    operation,
                    source: None,
                })
            }
            _ => Err(ClientError::InvalidResponse),
        }
    }
}

/// 成员查询。`members.get` 额外返回读取时的治理头。
#[derive(Clone, Copy)]
pub struct Members<'a> {
    client: &'a Client,
}

impl Members<'_> {
    pub fn list(&self) -> Result<Listing<MemberRecord, GovernanceView>, ClientError> {
        self.client.list_typed(Collection::Members)
    }

    pub fn get(&self, node: &NodeId) -> Result<MemberDetail, ClientError> {
        serde_json::from_value(
            self.client
                .call(Method::MembersGet, json!({"node": hex(node)}))?,
        )
        .map_err(|_| ClientError::InvalidResponse)
    }

    /// 提交已签名的新增成员操作；操作动作必须是 `AddMember`。
    pub fn add(&self, op: &Op, key: Option<&str>) -> Result<Submission, ClientError> {
        self.client.write_as(
            Method::MembersAdd,
            json!({"signed_op": OpDto::from(op.clone())}),
            key,
        )
    }

    /// 提交已签名的移除成员操作；操作动作必须是 `RemoveMember`。
    pub fn remove(&self, op: &Op, key: Option<&str>) -> Result<Submission, ClientError> {
        self.client.write_as(
            Method::MembersRemove,
            json!({"signed_op": OpDto::from(op.clone())}),
            key,
        )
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

/// 治理查询。写入仍需构造并签署治理操作。
#[derive(Clone, Copy)]
pub struct Governance<'a> {
    client: &'a Client,
}

impl Governance<'_> {
    pub fn commits(&self) -> Result<Listing<CommitRecord, GovernanceView>, ClientError> {
        self.client.list_typed(Collection::Commits)
    }

    pub fn head(&self) -> Result<GovernanceHead, ClientError> {
        self.client.call_as(Method::ManagementHead, json!({}))
    }

    pub fn author_head(
        &self,
        author_public: &[u8; 32],
        capability_proof: Option<OpId>,
    ) -> Result<GovernanceHead, ClientError> {
        let mut params = json!({"author_public": hex(author_public)});
        if let Some(proof) = capability_proof.filter(|proof| *proof != OpId::NONE) {
            params["capability_proof"] = json!(proof.to_string());
        }
        self.client.call_as(Method::ManagementHead, params)
    }

    pub fn self_status(&self) -> Result<ManagementSelf, ClientError> {
        self.client.call_as(Method::ManagementSelf, json!({}))
    }

    pub fn capabilities(&self) -> Result<Listing<CapabilityRecord, GovernanceView>, ClientError> {
        self.client.list_typed(Collection::Capabilities)
    }

    pub fn op_status(&self, op_id: &OpId) -> Result<OperationStatus, ClientError> {
        self.client.call_as(
            Method::ManagementOpStatus,
            json!({"op_id": op_id.to_string()}),
        )
    }

    pub fn wait_commit(
        &self,
        op_id: &OpId,
        timeout_ms: u32,
        require_materialized: bool,
    ) -> Result<OperationStatus, ClientError> {
        self.client.call_as(
            Method::ManagementWaitCommit,
            json!({
                "op_id": op_id.to_string(),
                "timeout_ms": timeout_ms,
                "require_materialized": require_materialized,
            }),
        )
    }

    /// 请求服务端准备治理提案签名输入和一次性 token。
    pub fn prepare(&self, op: &Op) -> Result<PreparedOperation, ClientError> {
        let dto = OpDto::from(op.clone());
        let prepare = PrepareOp {
            claims: dto.claims,
            author_public: dto.author_public,
            action: dto.action,
        };
        self.client
            .call_as(Method::ManagementPrepareOp, json!(prepare))
    }

    /// 提交已签名的治理操作。`prepare_token` 来自 `prepare`。
    pub fn submit(
        &self,
        op: &Op,
        prepare_token: Option<&str>,
        key: Option<&str>,
    ) -> Result<Submission, ClientError> {
        self.client.write_as(
            Method::ManagementSubmitOp,
            json!({"op": OpDto::from(op.clone()), "prepare_token": prepare_token}),
            key,
        )
    }
}

/// ACL 规则与权限评估。`acl.evaluate` 不需要管理员身份。
#[derive(Clone, Copy)]
pub struct Acl<'a> {
    client: &'a Client,
}

impl Acl<'_> {
    pub fn rules(&self) -> Result<Listing<AclRuleRecord, GovernanceView>, ClientError> {
        self.client.list_typed(Collection::AclRules)
    }

    pub fn evaluate(
        &self,
        subject: &NodeId,
        resource: &ResourceId,
        target_node: Option<&NodeId>,
    ) -> Result<AclEvaluation, ClientError> {
        let mut params = json!({
            "subject": hex(subject),
            "resource": resource.to_string(),
        });
        if let Some(node) = target_node {
            params["target_node"] = json!(hex(node));
        }
        self.client.call_as(Method::AclEvaluate, params)
    }
}

/// IPAM 查询接口。
#[derive(Clone, Copy)]
pub struct Ipam<'a> {
    client: &'a Client,
}

impl Ipam<'_> {
    pub fn pools(&self) -> Result<Listing<PoolRecord, GovernanceView>, ClientError> {
        self.client.list_typed(Collection::Pools)
    }

    pub fn claims(&self) -> Result<Listing<AddressClaimRecord, GovernanceView>, ClientError> {
        self.client.list_typed(Collection::Claims)
    }

    pub fn addresses(&self) -> Result<Listing<AddressRecord, GovernanceView>, ClientError> {
        self.client.list_typed(Collection::Addresses)
    }
}

/// 连通性策略查询接口。
#[derive(Clone, Copy)]
pub struct Connectivity<'a> {
    client: &'a Client,
}

impl Connectivity<'_> {
    pub fn policies(
        &self,
    ) -> Result<Listing<ConnectivityPolicyRecord, GovernanceView>, ClientError> {
        self.client.list_typed(Collection::ConnectivityPolicies)
    }

    pub fn set_mapping(
        &self,
        config: MappingConfig,
        base_generation: Option<u64>,
    ) -> Result<ConfigReloadStatus, ClientError> {
        let mut params = match config {
            MappingConfig::Disable => json!({"enabled": false}),
            MappingConfig::Enable {
                local_addr,
                gateway_addr,
                interface,
            } => json!({
                "enabled": true,
                "local_addr": local_addr,
                "gateway_addr": gateway_addr,
                "interface": interface,
            }),
        };
        if let Some(generation) = base_generation {
            params["base_generation"] = json!(generation.to_string());
        }
        self.client
            .write_as(Method::ConnectivityMappingSet, params, None)
    }

    pub fn set_dht(
        &self,
        mode: DhtMode,
        bootstrap: &[String],
        base_generation: Option<u64>,
    ) -> Result<ConfigReloadStatus, ClientError> {
        let mut params = json!({"mode": DhtModeName::from(mode), "bootstrap": bootstrap});
        if let Some(generation) = base_generation {
            params["base_generation"] = json!(generation.to_string());
        }
        self.client
            .write_as(Method::ConnectivityDhtSet, params, None)
    }

    pub fn replace_seeds(
        &self,
        seeds: &[[u8; 32]],
        base_generation: u64,
    ) -> Result<ConfigReloadStatus, ClientError> {
        let seeds: Vec<_> = seeds.iter().map(|seed| hex(seed)).collect();
        self.client.write_as(
            Method::ConnectivitySeedsReplace,
            json!({
                "seeds": seeds,
                "base_generation": base_generation.to_string(),
            }),
            None,
        )
    }

    pub fn rotate_dht_secret(&self, overlap_ms: u64) -> Result<SecretRotation, ClientError> {
        self.client.write_as(
            Method::ConnectivityDhtSecretRotate,
            json!({"overlap_ms": overlap_ms}),
            None,
        )
    }

    pub fn status(&self) -> Result<ConnectivitySummary, ClientError> {
        self.client.call_as(Method::ConnectivityStatus, json!({}))
    }

    pub fn stun(
        &self,
        socket: usize,
        server: std::net::SocketAddr,
    ) -> Result<StunStarted, ClientError> {
        self.client.write_as(
            Method::ConnectivityStun,
            json!({"socket": socket, "server": server.to_string()}),
            None,
        )
    }
}

/// 端口映射本机配置。启用时必须同时提供完整的三元组。
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MappingConfig {
    Disable,
    Enable {
        local_addr: std::net::IpAddr,
        gateway_addr: std::net::IpAddr,
        interface: String,
    },
}

/// 网络声明导出。
#[derive(Clone, Copy)]
pub struct Network<'a> {
    client: &'a Client,
}

/// 完整网络导出文档及其治理视图。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NetworkExport {
    pub toml: String,
    pub view: GovernanceView,
}

impl Network<'_> {
    pub fn export(&self) -> Result<NetworkExport, ClientError> {
        let listing: Listing<NetworkExportChunk, GovernanceView> =
            self.client.list_typed(Collection::NetworkExport)?;
        let mut toml = String::new();
        for chunk in listing.items {
            if toml.len().saturating_add(chunk.toml.len()) > NetworkConfig::MAX_BYTES {
                return Err(ClientError::InvalidResponse);
            }
            toml.push_str(&chunk.toml);
        }
        Ok(NetworkExport {
            toml,
            view: listing.view,
        })
    }
}

/// 本机服务查询。
#[derive(Clone, Copy)]
pub struct Services<'a> {
    client: &'a Client,
}

impl Services<'_> {
    pub fn template(&self) -> Result<ServiceDefinitionTemplate, ClientError> {
        self.client
            .call_as(Method::ServicesDefinitionTemplate, json!({}))
    }

    pub fn list(
        &self,
    ) -> Result<Listing<ServiceDefinitionRecord, GovernanceView>, ClientError> {
        self.client.paged_typed(
            Method::ServicesList,
            json!({}),
            bee_core::service::registry::MAX_DEFINITIONS,
        )
    }

    pub fn candidates(
        &self,
        service: &[u8; 16],
    ) -> Result<Listing<ServiceCandidateRecord, GovernanceView>, ClientError> {
        self.client.paged_typed(
            Method::ServicesCandidates,
            json!({"service": hex(service)}),
            bee_core::service::registry::MAX_ENDPOINT_BINDINGS,
        )
    }
}

/// 本机代理控制。启动和停止是带幂等键的写操作。
#[derive(Clone, Copy)]
pub struct Proxy<'a> {
    client: &'a Client,
}

impl Proxy<'_> {
    pub fn status(&self, service: &[u8; 16]) -> Result<ProxyStatus, ClientError> {
        self.client
            .call_as(Method::ProxyStatus, json!({"service": hex(service)}))
    }

    pub fn start(
        &self,
        service: &[u8; 16],
        ipv6: bool,
    ) -> Result<ProxyStateChange, ClientError> {
        self.client.write_as(
            Method::ProxyStart,
            json!({"service": hex(service), "ipv6": ipv6}),
            None,
        )
    }

    pub fn stop(&self, service: &[u8; 16]) -> Result<ProxyStateChange, ClientError> {
        self.client
            .write_as(Method::ProxyStop, json!({"service": hex(service)}), None)
    }
}

/// Exposure 运行控制。启动和停止是带幂等键的写操作。
#[derive(Clone, Copy)]
pub struct Exposure<'a> {
    client: &'a Client,
}

impl Exposure<'_> {
    pub fn status(&self, exposure: &[u8; 16]) -> Result<ExposureStatus, ClientError> {
        self.client
            .call_as(Method::ExposureStatus, json!({"exposure": hex(exposure)}))
    }

    pub fn start(&self, exposure: &[u8; 16]) -> Result<ExposureStateChange, ClientError> {
        self.client.write_as(
            Method::ExposureStart,
            json!({"exposure": hex(exposure)}),
            None,
        )
    }

    pub fn stop(&self, exposure: &[u8; 16]) -> Result<ExposureStateChange, ClientError> {
        self.client.write_as(
            Method::ExposureStop,
            json!({"exposure": hex(exposure)}),
            None,
        )
    }
}

/// 访客资源与授权查询。
#[derive(Clone, Copy)]
pub struct Guest<'a> {
    client: &'a Client,
}

impl Guest<'_> {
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
}

/// 成员配置读取、校验与热重载。重载使用幂等写路径。
#[derive(Clone, Copy)]
pub struct Config<'a> {
    client: &'a Client,
}

impl Config<'_> {
    pub fn get(&self) -> Result<ConfigSnapshot, ClientError> {
        self.client.call_as(Method::ConfigGet, json!({}))
    }

    pub fn validate(
        &self,
        base_generation: u64,
        patch: Value,
    ) -> Result<ConfigValidation, ClientError> {
        self.client.call_as(
            Method::ConfigValidate,
            json!({"base_generation": base_generation.to_string(), "patch": patch}),
        )
    }

    pub fn reload(
        &self,
        base_generation: u64,
        patch: Value,
        durable: bool,
    ) -> Result<ConfigReloadStatus, ClientError> {
        self.client.write_as(
            Method::ConfigReload,
            json!({
                "base_generation": base_generation.to_string(),
                "patch": patch,
                "durable": durable,
            }),
            None,
        )
    }

    pub fn reload_status(&self, reload_id: &str) -> Result<ConfigReloadStatus, ClientError> {
        self.client.call_as(
            Method::ConfigReloadStatus,
            json!({"reload_id": reload_id}),
        )
    }
}

/// 本地管理审计摘要。`after_seq` 只读取该序号之后的可见记录。
#[derive(Clone, Copy)]
pub struct Audit<'a> {
    client: &'a Client,
}

impl Audit<'_> {
    pub fn list(
        &self,
        after_seq: Option<u64>,
    ) -> Result<Listing<AuditRecord, AuditWindow>, ClientError> {
        let base = after_seq.map_or_else(
            || json!({}),
            |seq| json!({"after_seq": seq.to_string()}),
        );
        self.client
            .paged_typed(Method::AuditList, base, AUDIT_WINDOW_LIMIT)
    }
}

#[derive(Clone, Copy)]
pub struct NodeControl<'a> {
    client: &'a Client,
}

impl NodeControl<'_> {
    pub fn stop(&self) -> Result<NodeStopped, ClientError> {
        self.client.write_as(Method::NodeStop, json!({}), None)
    }

    pub fn disconnect(&self, peer: &NodeId) -> Result<NodeDisconnectResponse, ClientError> {
        self.client.write_as(Method::NodeDisconnect, json!({"peer": hex(peer)}), None)
    }
}

#[derive(Clone, Copy)]
pub struct Tickets<'a> {
    client: &'a Client,
}

impl Tickets<'_> {
    pub fn inspect(&self, ticket: &str) -> Result<TicketInspection, ClientError> {
        self.client
            .call_as(Method::TicketsInspect, json!({"ticket": ticket}))
    }

    pub fn admit(
        &self,
        ticket: &str,
        subject_proof: &[u8; 64],
    ) -> Result<TicketAdmission, ClientError> {
        self.client.write_as(
            Method::TicketsAdmit,
            json!({"ticket": ticket, "subject_proof": hex(subject_proof)}),
            None,
        )
    }

    pub fn issue(
        &self,
        authority_ref: &[u8; 32],
        claims: &TicketClaims,
        key: Option<&str>,
    ) -> Result<TicketIssuance, ClientError> {
        self.client.write_as(
            Method::TicketsIssue,
            json!({
                "authority_ref": hex(authority_ref),
                "claims": Self::claims_value(claims, true),
            }),
            key,
        )
    }

    pub fn revoke(
        &self,
        authority_ref: &[u8; 32],
        claims: &TicketClaims,
        key: Option<&str>,
    ) -> Result<TicketIssuance, ClientError> {
        self.client.write_as(
            Method::TicketsRevoke,
            json!({
                "authority_ref": hex(authority_ref),
                "claims": Self::claims_value(claims, false),
            }),
            key,
        )
    }

    fn claims_value(claims: &TicketClaims, include_flags: bool) -> Value {
        let mut value = json!({
            "network": hex(&claims.network),
            "subject": hex(&claims.subject),
            "revision": claims.revision.to_string(),
            "valid_from": claims.not_before.to_string(),
            "expires": claims.expires.to_string(),
        });
        if include_flags {
            value["relay"] = json!(claims.relay);
            value["data"] = json!(claims.data);
        }
        value
    }
}
