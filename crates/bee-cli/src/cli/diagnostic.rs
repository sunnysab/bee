//! 命令错误的中文恢复提示和退出码。管道或文件输出只保留稳定错误码行。
use bee_core::Error;
use std::{
    io::{IsTerminal, Write},
    process::ExitCode,
};

/// 失败对外的退出类别。数值是 CLI 契约，不随内部实现改变。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Exit {
    /// 本机或对端失败。
    Failure = 1,
    /// 参数或输入不符合约束，请求尚未发出。
    Usage = 2,
    /// 服务端或治理规则明确拒绝。
    Rejected = 3,
    /// 结果未知或无法交付；写入可能已经生效。
    Unknown = 4,
    /// 结果已交付但不完整，或命令要求的产物不可得。
    Incomplete = 5,
}

impl Exit {
    pub(crate) const fn code(self) -> u8 {
        self as u8
    }

    pub(crate) fn process(self) -> ExitCode {
        ExitCode::from(self.code())
    }
}

/// 从错误推导提示键。内部错误不再携带稳定短码：只有 `Invalid` 的静态串和 RPC 的
/// reason 仍是可用的提示键；其余领域错误依靠可读的 `Display` 与 RPC 分类提示。
pub(crate) fn hint_key(error: &Error) -> Option<&'static str> {
    match error {
        Error::Invalid(code) => Some(code),
        Error::Rpc(failure) => Some(failure.reason()),
        _ => None,
    }
}

pub(crate) fn hint(code: &str) -> Option<&'static str> {
    Some(match code {
        // 管理 RPC 归并后的统一机器码。
        "INVALID_ARGUMENT" => "请求参数无效，请核对字段、取值和格式。",
        "PERMISSION_DENIED" => "身份签名无效或权限不足，请核对管理员身份和治理授权。",
        "NOT_FOUND" => "目标不存在或已过期，请核对标识符和当前状态。",
        "CONFLICT" => "当前状态、版本或既有配置与请求冲突，请重新查询后再提交。",
        "MANAGEMENT_LEGACY_GROUP_FORBIDDEN" => "不再接受互通组，请使用节点 ACL 和网络默认策略。",
        "MANAGEMENT_LEGACY_GROUPS_REQUIRE_MIGRATION" => {
            "请先核对旧组授权，再用 bee admin acl set-default 设置网络默认策略。"
        }
        "MANAGEMENT_NODE_DEFAULT_CANNOT_REVERT" => "不能清除已生效的网络默认策略，请明确选择 allow 或 deny。",
        "RESOURCE_EXHAUSTED" => "资源、队列或容量已满，请稍后重试并核对当前占用。",
        "RESTART_REQUIRED" => "该配置不能在线生效，请修改配置文件后重启成员。",
        "SIGNER_UNAVAILABLE" => "没有可用的签名者或签发能力，请核对身份文件、成员授权和签发配置。",
        "INTERNAL" => "节点内部处理失败，请查看节点日志和运行状态。",
        "REQUEST_TOO_LARGE" => "请求超过管理帧或包的体积上限，请缩小参数或文件。",
        "RATE_LIMITED" => "操作触发限流，请稍后重试。",
        "UNSUPPORTED" => "当前方法、功能或运行环境不受支持，请核对版本、构建功能和平台。",
        "WAIT_TIMEOUT" => "在期限内未观察到提交或物化，请按操作 ID 查询当前状态，不要重复提交。",
        "IDEMPOTENCY_CONFLICT" => "同一幂等键对应了不同参数，请换用新键或按原请求查询结果。",
        "MISSING_DEPENDENCY" => "前置操作尚未同步，请等待治理同步完成后重试。",

        // 管理 RPC 的治理、容量和标识符错误。
        "MANAGEMENT_NOT_ENABLED" => "当前实例未启用治理，请核对实例和管理配置。",
        "MANAGEMENT_UNAVAILABLE" => "治理状态不可用，请查看节点状态中的停写原因。",
        "MANAGEMENT_VIEW_UNAVAILABLE" => "节点尚无可用的治理视图，请核对治理同步和路由状态。",
        "MANAGEMENT_MISSING_DEPS" => "前置操作尚未同步，请等待治理同步完成后重试。",
        "MANAGEMENT_STALE_RULE_EXPECTED"
        | "MANAGEMENT_RULE_EXPECTED_NOT_PARENT"
        | "MANAGEMENT_RULE_REMOVED"
        | "FIREWALL_RULE_VERSION_CONFLICT"
        | "PEERING_VERSION_CONFLICT"
        | "PATH_POLICY_VERSION_CONFLICT" => "规则或策略版本不匹配，请重新查询后再提交。",
        "MANAGEMENT_UNKNOWN_MEMBER" | "MANAGEMENT_MEMBER_REMOVED" => "成员不存在或已被移除，请核对节点 ID。",
        "MANAGEMENT_UNKNOWN_RULE" => "规则不存在，请核对规则 ID。",
        "MANAGEMENT_CLAIM_RELEASED" => "地址预留已释放，请查询当前地址声明。",
        "MANAGEMENT_CAPABILITY_REVOKED" => "委托授权已撤销。",
        "MANAGEMENT_NOT_ANCESTOR" => "只能撤销自身委托链中的授权。",
        "MANAGEMENT_PREVIOUS_MISMATCH" | "MANAGEMENT_SNAPSHOT_CONFLICT" | "MANAGEMENT_STALE_SNAPSHOT" => {
            "治理历史不一致，请核对当前链头和快照。"
        }
        "MANAGEMENT_AUTHOR_EQUIVOCATION" | "MANAGEMENT_ROOT_EQUIVOCATION" => {
            "检测到签名冲突，请停止写入并核对治理记录。"
        }
        "MANAGEMENT_OP_RESUBMITTED" => "操作已提交，请按操作 ID 查询结果。",
        "MANAGEMENT_MEMBER_DATA_DENIED" => "请检查双方的成员有效期和数据权限。",
        "MANAGEMENT_ACL_DENIED" => "请检查成员分组和显式访问规则。",
        "MANAGEMENT_BAD_PROOF"
        | "MANAGEMENT_PROOF_REQUIRED"
        | "MANAGEMENT_PROOF_SUBJECT"
        | "MANAGEMENT_PROOF_DEPTH" => "请核对签名者、委托证明及授权链。",
        "MANAGEMENT_EXPIRED_CAPABILITY" | "MANAGEMENT_REVOKED_CAPABILITY" => "授权已失效，请获取有效的委托证明。",
        "MANAGEMENT_AUTHOR_ISOLATED" => "签名者已被隔离，请检查治理冲突记录。",
        "MANAGEMENT_MISSING_PERMISSION"
        | "MANAGEMENT_SCOPE_FORBIDDEN"
        | "MANAGEMENT_SCOPE_ESCALATION"
        | "MANAGEMENT_MASK_ESCALATION"
        | "MANAGEMENT_TERM_ESCALATION"
        | "MANAGEMENT_DENIED" => "请核对签名者权限、资源范围和授权期限。",
        "MANAGEMENT_CAPACITY" => "治理或地址状态空间不足，请查看节点状态中的容量和停写原因。",
        "MANAGEMENT_STORE_CAPACITY" => "地址状态存储空间不足，请核对声明和保留的历史记录。",
        "MANAGEMENT_ACTIVE_CAPACITY" => "可用的地址持有人名额已满。",
        "MANAGEMENT_GUEST_CAPACITY" => "访客租约已满，请核对现有租约和有效期。",
        "NETWORK_CONFIG_CAPACITY" => "网络配置超过容量，请核对成员、地址预留和报文规则数量。",
        "MANAGEMENT_BAD_OP_ID" => "操作 ID 应为 64 位小写十六进制字符串",
        "MANAGEMENT_BAD_COMMIT_ID" => "提交 ID 应为 64 位小写十六进制字符串",
        "MANAGEMENT_BAD_CLAIM_ID" => "地址声明 ID 应为 64 位小写十六进制字符串",
        "MANAGEMENT_BAD_POOL_ID" => "地址池 ID 应为 32 位小写十六进制字符串",
        "MANAGEMENT_BAD_REALM_ID" => "地址域 ID 应为 32 位小写十六进制字符串",
        "MANAGEMENT_BAD_RESOURCE_ID" => "资源 ID 应为 32 位小写十六进制字符串",
        "MANAGEMENT_BAD_RULE_ID" => "规则 ID 应为 32 位小写十六进制字符串",
        "MANAGEMENT_ZERO_CLAIM" => "地址声明 ID 不能全为零",
        "MANAGEMENT_ZERO_POOL" => "地址池 ID 不能全为零",
        "MANAGEMENT_ZERO_RULE" => "规则 ID 不能全为零",
        "MANAGEMENT_ZERO_REALM" => "地址域 ID 不能全为零",
        "MANAGEMENT_ZERO_RESOURCE" => "资源 ID 不能全为零",

        // 成员运行配置与持久状态。
        "BAD_SERVICE_CONFIG_OR_COMMAND" => "请核对成员配置文件 node.toml 的字段、类型和取值范围。",
        "DISCOVERY_POLICY_DENIED" => "请核对成员资格、治理就绪状态和当前节点的 DHT 授权；本机配置不能替代网络授权。",
        "DHT_BOOTSTRAP_NOT_PERMITTED" => "请检查 DHT 引导端点是否为允许的单播地址和非零端口。",
        "BAD_CONNECTIVITY_CONFIG" => "请核对成员配置中的连通性、端口映射和 DHT 设置。",
        "BAD_AGGREGATE_CONFIG" => "path_mode 为 aggregate 时必须提供合法的 aggregate 配置，其他模式不应配置该项。",
        "BAD_RESOURCE_LIMITS" => "请核对成员配置中的资源限制、队列和容量取值。",
        "BAD_BIND_ADDRESSES" => "请核对 --bind 或配置中的监听地址、接口名和端口。",
        "BIND_AUTO_EMPTY" => "自动选择监听地址时没有可用地址，请显式配置 --bind 或检查本机接口。",
        "NO_SOCKET_FAMILY" => "本机缺少所需地址族的监听套接字，请核对 bind 配置和平台支持。",
        "SELF_TICKET_MISMATCH" => "成员票据主体与本机身份不一致，请重新申请匹配的成员票据。",
        "STATE_PAIR_MISMATCH" | "SERVICE_STATE_PAIR_MISMATCH" => {
            "序号日志与状态文件不配对。请保留现场并从同一份完整副本恢复，不要重新初始化。"
        }
        "SEQUENCE_EXHAUSTED" => "成员序号已耗尽，请重新入网以建立新的序号空间。",
        "AUTHORIZATION_STORE_REQUIRED" | "MANAGEMENT_STATE_REQUIRED" | "SERVICE_STATE_REQUIRED" => {
            "恢复启动缺少所需的持久状态文件，请核对状态目录或重新入网。"
        }
        "MEMBER_RESTORE_REQUIRED" => "恢复启动所需的首次启动标记或状态不可用，请核对状态目录权限和内容。",
        "UNSAFE_FIRST_START_MARKER" => "首次启动标记不是受保护的普通文件，请核对服务状态目录。",
        "UNSAFE_SERVICE_DIRECTORY" => "服务状态目录必须属于当前用户且仅本人可访问。",
        "UNSAFE_ADMIN_SOCKET" | "UNSAFE_CONTROL_SOCKET" => "控制入口路径必须属于当前用户、权限符合要求且不是符号链接。",
        "PEERING_STALE_GRANT" => "跨网授权版本已过期，请重新签发并部署最新授权。",
        "PEERING_GRANT_SYNC_FAILED" => {
            "跨网授权文件已替换，但目录同步失败，尚不能确认已持久化。请先核对磁盘上的授权版本。"
        }
        "SERVICE_PROXY_VIP_UNAVAILABLE" => "请先确认宿主已配置该服务对应的 VIP，Bee 不自动分配代理地址。",
        "EXPOSURE_DISABLED" => "当前成员配置未启用 Exposure，请核对 exposure_enabled。",
        "EXPOSURE_REQUIRES_HOST_MODE" | "GUEST_HOST_REQUIRES_HOST_MODE" | "PROXY_REQUIRES_HOST_MODE" => {
            "该功能需要 host 模式，请使用 --mode host 或调整成员配置。"
        }
        "EXPOSURE_LISTEN_CONFLICT" => "Exposure 监听地址与现有服务冲突，请改用其他地址或端口。",

        // 结果未确认时先核对现状，避免重放已经生效的写入。
        "CONTROL_RESULT_UNKNOWN" | "RESULT_UNKNOWN" => "操作结果未确认；请先查询当前状态，不要更换幂等键重放。",
        "PROVISION_PUBLISH_UNCERTAIN" => "目标文件可能已经写入；请先核验实际文件，不要重新初始化或盲目覆盖。",
        "REJOIN_PUBLISH_UNCERTAIN" => "身份文件可能已发布；请按原绝对路径核对现有状态，不要重新初始化。",

        // 离线建网、签发和入网。
        "BAD_PROVISION_ARGUMENTS" => "请核对命令参数和取值范围，查看对应命令的 --help。",
        "BAD_PEERING_ARGUMENTS"
        | "BAD_PEERING_NETWORKS"
        | "BAD_PEERING_AUTHORITY"
        | "BAD_PEERING_CONTROL"
        | "BAD_PEERING_IDENTITIES" => "请核对命令参数、网络标识和密钥材料，查看对应命令的 --help。",
        "BAD_ARGUMENTS" | "DOCTOR_BAD_ARGUMENTS" | "BENCH_BAD_ARGUMENTS" | "MANAGEMENT_BAD_ARGUMENTS" => {
            "请核对命令参数和取值范围，查看对应命令的 --help。"
        }
        "BENCH_BAD_CHANNEL" => "通道名须为 udp4、udp6、tcp4 或 tcp6。",
        "BAD_PROVISION_CONFIG" => "请核对受保护的 TOML 配置文件字段、权限和格式。",
        "BAD_NETWORK_PROFILE"
        | "BAD_NETWORK_PROFILE_ALIAS"
        | "BAD_NETWORK_PROFILE_AUTHORITIES"
        | "BAD_NETWORK_PROFILE_BIND"
        | "BAD_NETWORK_PROFILE_BOOTSTRAP"
        | "BAD_NETWORK_PROFILE_DHT"
        | "BAD_NETWORK_PROFILE_ENDPOINTS"
        | "BAD_NETWORK_PROFILE_FIELD"
        | "BAD_NETWORK_PROFILE_NETWORK"
        | "BAD_NETWORK_PROFILE_SCOPE" => "请核对可信网络配置的字段、地址、公钥、引导节点和文件路径。",
        "NETWORK_AUTHORITY_MISMATCH" => "请核对网络配置中的 Authority 公钥与该身份的签发身份。",
        "NETWORK_CIDR_INVALID" => "请提供无主机位、合法的 IPv4 或 IPv6 CIDR。",
        "NETWORK_UNSUPPORTED_FILE" => "网络配置引用了不支持的设备或材料文件，请核对路径和文件类型。",
        "HOST_CONFIG_EXISTS" => "目标宿主策略文件已存在；不会覆盖，请先核对现有内容和权限。",
        "HOST_CONFIG_REQUIRES_ROOT" => "写入宿主 TUN 策略需要 root 权限。",
        "HOST_TUN_NAME" | "HOST_PREFIX_HOST_BITS" | "HOST_PREFIX_OVERLAP" => {
            "请核对宿主 TUN 名称，以及互不重叠且没有主机位的允许网段。"
        }
        "UNSAFE_PROVISION_CONFIG_FILE"
        | "UNSAFE_SERVICE_CONFIG_FILE"
        | "UNSAFE_NETWORK_PROFILE_FILE"
        | "UNSAFE_GOVERNANCE_SNAPSHOT"
        | "UNSAFE_MEMBER_CONFIG"
        | "UNSAFE_IDENTITY_FILE"
        | "UNSAFE_TICKET_FILE"
        | "UNSAFE_STATE_DIRECTORY"
        | "UNSAFE_CONFIG_OUTPUT_DIRECTORY"
        | "UNSAFE_CONFIG_OUTPUT_FILE" => "请确认文件属于当前用户、权限符合要求且不是符号链接。",
        "BAD_ONBOARDING_PATH" | "BAD_CONFIG_OUTPUT_PATH" => "请使用绝对路径，并确认父目录存在且属于当前用户。",
        "BAD_ONBOARDING_ARGUMENTS" => "请核对入网参数，使用离线成员包时查看 bee join --help。",
        "JOIN_BIND_ADDRESS" => "最多指定四个不同的 --bind IP:PORT 或 --bind IFACE:PORT，地址须符合网络范围。",
        "JOIN_BOOTSTRAP_ADDRESS" => "请核对引导地址是否为合法的单播地址。",
        "JOIN_BOOTSTRAP_IDENTITY_MISMATCH" => "请核对引导票据与网络配置中的公钥和签发机构。",
        "BOOTSTRAP_TICKET_REVOKED" => "引导成员的票据已撤销，请换用有效的引导票据。",
        "BOOTSTRAP_SUBJECT_CONFLICT" => "多份引导票据指向同一成员，请用同一份票据指定该成员的多个地址。",
        "JOIN_DISCOVERY_REQUIRED" => {
            "请检查本机的 discovery.secret 和 discovery.seeds；可在 Linux 上查看 bee member discovery --help。"
        }
        "JOIN_BOOTSTRAP_LIMIT" => "最多指定四张引导票据，每张票据最多四个地址。",
        "SELF_ENDPOINT_HINT" | "SELF_BOOTSTRAP_TICKET" => "请用其他成员的票据和地址作为引导信息。",
        "JOIN_CONTROL_SOCKET" => "请确认成员控制套接字未被占用且路径长度符合限制，也可以使用服务默认入口。",
        "JOIN_CONFIG_EXISTS" => "请核对配置、票据和状态目录是否已存在；安装成员包请查看 bee join --help。",
        "JOIN_IDENTITY_REQUIRED" => "请选择包含本机原始 identity 文件的状态目录。",
        "JOIN_CERTIFICATE_REQUIRED" | "JOIN_CERTIFICATE_MISMATCH" => {
            "请使用 invite.tckt 与 member.tckt 匹配的完整成员包，必要时请管理员在 Linux 上运行 bee network member refresh。"
        }
        "JOIN_TICKET_MISMATCH" => "请核对设备公钥和网络密钥。若票据已撤销或身份不符，请管理员为本机重新签发票据。",
        "UNKNOWN_AUTHORITY" => "票据签发者不是该网络的受信 Authority，请核对网络配置中的 authorities。",
        "JOIN_STATIC_ADDRESS_REQUIRED"
        | "JOIN_STATIC_POOL_REQUIRED"
        | "JOIN_MEMBER_PERMISSION"
        | "JOIN_REALM_MISMATCH"
        | "JOIN_GOVERNANCE_ROOT_MISMATCH"
        | "JOIN_MEMBER_REQUIRED"
        | "JOIN_CONFIG_INVALID"
        | "NETWORK_REALM_REQUIRED"
        | "BAD_NETWORK_CONFIG_TOML" => "请核对成员包、可信网络配置和治理快照是否一致。",
        "NETWORK_NAME_INVALID" => "网络名称须为 1 至 64 个 ASCII 字母、数字或 ._-，且不能以连字符开头。",
        "NETWORK_CREATE_PATH_INVALID" => "网络目录须使用不存在的绝对路径，且不能包含 . 或 .. 片段。",
        "NETWORK_CREATE_PATH_EXISTS" | "NETWORK_PROFILE_EXISTS" => {
            "目标路径已存在；不会覆盖已有网络或配置，请更换输出路径。"
        }
        "NETWORK_PROFILE_INVALID" => "请检查网络配置中的地址、引导票据、公钥和输出路径；--bind 最多四项且不能重复。",
        "NETWORK_BAD_ADDRESS" => "请提供有效的单播 IP 地址。",
        "NETWORK_MEMBER_EXISTS" => "该成员已在网络配置中；如需更新，请使用 refresh 或管理命令。",
        "NETWORK_MEMBER_NOT_FOUND" => "请使用网络配置中已登记的成员公钥。",
        "NETWORK_MEMBER_NO_ADDRESS" => "该成员尚未分配地址，请先生成或刷新成员包。",
        "NETWORK_MEMBER_PACKAGE_PATH" => "成员包输出目录不能是只含 . 或 .. 的名称。",
        "NETWORK_BAD_REVISION" | "NETWORK_REVISION_EXHAUSTED" => "请核对网络成员修订号文件；修订号必须递增且不能耗尽。",
        "BAD_PUBLIC_KEY" | "BAD_SIGNATURE" => "请核对公钥和签名材料是否为匹配的小写十六进制。",
        "REVOKED_WITH_RIGHTS" => "撤销票据不能同时授予中继或数据权限。",
        "BAD_TICKET_LENGTH"
        | "BAD_TICKET_MAGIC"
        | "BAD_TICKET_NETWORK"
        | "BAD_TICKET_FLAGS"
        | "BAD_TICKET_VALIDITY"
        | "TICKET_TTL_TOO_LONG"
        | "TICKET_NOT_VALID_NOW"
        | "ZERO_NETWORK"
        | "ZERO_SUBJECT"
        | "ZERO_REVISION" => "请核对成员票据的网络、主体、修订号、有效期和权限组合。",
        "IDENTITY_FILE_LOCKED" => "身份文件被其他进程占用，请等待当前操作结束后重试。",
        "BAD_IDENTITY_LENGTH"
        | "BAD_IDENTITY_MAGIC"
        | "CORRUPT_IDENTITY"
        | "IDENTITY_DH_MISMATCH"
        | "IDENTITY_MISMATCH" => "身份文件格式无效或已损坏，请核对路径及备份。",
        "INIT_IDENTITY_EXISTS" => "目标身份文件已存在；不会覆盖已有身份，请更换路径或保留现有文件。",
        "DISCOVERY_PROFILE_REQUIRED"
        | "DISCOVERY_IDENTITY_REQUIRED"
        | "DISCOVERY_BOOTSTRAP_IDENTITY_MISMATCH"
        | "DISCOVERY_SECRET_EXISTS"
        | "DISCOVERY_SEEDS_EXISTS" => {
            "请先核对网络配置的 DHT 引导节点、设备身份和已有发现材料，再运行 bee member discovery。"
        }
        "CLOCK" => "系统时钟早于 Unix 纪元或不可靠，请检查系统时间。",
        "MEMBERSHIP_FULL" => "成员表已满；请移除过期成员或调整容量后再试。",
        "NETWORK_NO_ADDRESS" => "网络中还没有可用成员地址，请先入网或刷新成员包。",
        "CONNECTIVITY_FEATURE_DISABLED" => "当前构建未包含连通性功能，请使用启用 connectivity 的版本。",
        "BENCH_CONTROL_REJECTED" => "成员拒绝了测量请求；请核对目标、通道和节点状态后重试。",
        "BENCH_INCOMPLETE" => "部分通道缺少完整测量样本；请查看失败通道和节点状态。",
        "BENCH_STATUS_TIMEOUT" => "等待测量结果超时；请稍后按原 run_id 查询状态，不要重复提交。",
        "BENCH_BAD_STATUS" => "测量状态响应格式无效；请核对两端版本和节点状态。",
        "BENCH_OUTPUT_FAILED" => "测量结果无法输出；请检查输出管道或重定向目标。",
        "REJOIN_BAD_PROOF" | "INVALID_REJOIN_RECOVERY_PROTOCOL" | "INVALID_REJOIN_RECOVERY_FACTS" => {
            "重新入网证明格式或签名无效；请确认两行交换使用同一会话的原始十六进制材料。"
        }
        "REJOIN_SESSION_EXPIRED" | "REJOIN_RECOVERY_DEADLINE" => "重新入网交换已超时；请重新运行 begin 和 issue。",
        "REJOIN_CONTEXT_MISMATCH" => "申请、票据、治理状态与配置的网络、纪元或旧节点身份不一致。",
        "REJOIN_IDENTITY_REUSED" => "该新身份已经用于重新入网；请重新运行 begin 生成新的身份和申请。",
        "REJOIN_TARGET_EXISTS" => "目标身份文件或状态已存在；不会覆盖，请核对目标目录。",
        "REJOIN_BUSY" => "已有重新入网操作在进行；请等待完成或稍后重试。",
        "REJOIN_RECOVERY_WALL_ROLLBACK" => "检测到系统时钟回拨；请校正时钟后再继续恢复。",
        "CURSOR_EXPIRED" => "列表查询期间视图已变化，请重新执行查询。",
        "SHOW_BAD_STATUS" | "STATS_BAD_STATUS" => "节点返回的状态字段不完整或格式无效；请核对两端版本。",
        "STATS_SCHEMA_MISMATCH" => "统计响应的字段名与数值数量不一致；请核对两端版本。",
        "STATS_STATISTICS_UNAVAILABLE" => "统计快照暂不可用；已保留状态部分，请稍后重试。",
        "CONTROL_FAILED" | "SHOW_CONTROL_FAILED" | "STATS_CONTROL_FAILED" | "IO_ERROR" => {
            "请确认本地节点正在运行，控制入口路径和权限正确。"
        }
        "CONTROL_RESULT_UNDELIVERED" | "MANAGEMENT_RESULT_UNDELIVERED" => {
            "操作可能已生效但结果未能交付；请先查询当前状态，不要重放。"
        }
        "SHOW_CONTROL_REJECTED" | "STATS_CONTROL_REJECTED" => "节点拒绝了查询；请核对目标节点状态和权限。",
        "STALE_VERSION" | "PEERING_REVISION_CONFLICT" | "PEERING_STALE_REVISION" => {
            "版本已变化，请重新查询当前状态后再提交。"
        }
        "PEERING_BAD_DECLARATION"
        | "PEERING_BAD_EXPECTATION"
        | "PEERING_BAD_GRANT"
        | "PEERING_BAD_GRANT_ADDRESS"
        | "PEERING_BAD_GRANT_LENGTH"
        | "PEERING_BAD_GRANT_PURPOSE"
        | "PEERING_BAD_SCOPE"
        | "PEERING_BAD_LINK"
        | "PEERING_BAD_TRANSIT_GRANT"
        | "PEERING_BAD_TRANSIT_LENGTH" => "请核对跨网声明的角色、范围、地址段、版本号和输出材料。",
        "PEERING_CERT_EXPIRED" | "PEERING_GRANT_EXPIRED" => "跨网材料已过期；请重新签发并部署。",
        "PEERING_CONTEXT_COLLISION" | "PEERING_PAIR_COLLISION" => {
            "跨网会话标识与已有配置冲突；请核对两端声明和地址范围。"
        }
        "PEERING_GRANT_UNTRUSTED" | "PEERING_SUBJECT_MISMATCH" => {
            "授权主体或签发者不受信；请核对声明、预期文件和签发者公钥。"
        }
        "PEERING_SCOPE_CAPACITY" => "跨网授权范围超过容量；请缩小声明范围或拆分为多个声明。",
        "PEERING_TICKET_DENIED" | "PEERING_TICKET_REQUIRED" => "请核对成员票据、有效期、角色和跨网权限。",
        _ => return None,
    })
}

/// 离线命令和本地控制失败的退出类别：只有结果未知单独区分，其余按本机失败处理。
pub(crate) fn exit(error: &Error) -> Exit {
    match error {
        Error::OutcomeUnknown { .. } => Exit::Unknown,
        _ => Exit::Failure,
    }
}

#[derive(Clone, Copy)]
pub(crate) enum Context {
    Join(JoinMode),
}

#[derive(Clone, Copy)]
pub(crate) enum JoinMode {
    Package,
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    Ticket,
}

fn hint_with(code: &str, context: Option<Context>) -> Option<&'static str> {
    match (code, context) {
        ("JOIN_BOOTSTRAP_ADDRESS", Some(Context::Join(JoinMode::Package))) => {
            Some("请为每个 --bootstrap TICKET IP:PORT 指定不同的单播地址，IPv6 地址用方括号括起。")
        }
        #[cfg(target_os = "linux")]
        ("BAD_ONBOARDING_ARGUMENTS", Some(Context::Join(JoinMode::Ticket))) => {
            Some("请查看 bee member join --help，指定可信网络配置和成员票据。")
        }
        #[cfg(target_os = "linux")]
        ("JOIN_CONFIG_EXISTS", Some(Context::Join(JoinMode::Ticket))) => {
            Some("请核对配置、票据和状态目录是否已存在；替换前请查看 bee member join --help。")
        }
        ("JOIN_BOOTSTRAP_ADDRESS", Some(Context::Join(JoinMode::Ticket))) => Some(
            "请为 --bootstrap-endpoint 指定一个单播 HOST:PORT，IPv6 地址用方括号括起；省略时使用网络配置中的引导地址。",
        ),
        _ => hint(code),
    }
}

pub(crate) fn print_hint(code: &str) {
    print_hint_with(code, None);
}

fn print_hint_with(code: &str, context: Option<Context>) {
    if !std::io::stderr().is_terminal() {
        return;
    }
    if let Some(hint) = hint_with(code, context) {
        let _ = writeln!(std::io::stderr(), "提示：{hint}");
    }
}

pub(crate) fn fail(prefix: &str, error: &Error) -> ExitCode {
    fail_with(prefix, error, None)
}

pub(crate) fn fail_with(prefix: &str, error: &Error, context: Option<Context>) -> ExitCode {
    match error {
        Error::Rpc(failure) if prefix == "ONBOARDING_FAILED" => {
            eprintln!("{prefix}: {}: {error}", failure.reason())
        }
        Error::Host(bee_core::HostError::RouteConflict) => eprintln!("{prefix}: HOST_ROUTE_CONFLICT: {error}"),
        _ => eprintln!("{prefix}: {error}"),
    }
    if let Some(key) = hint_key(error) {
        print_hint_with(key, context);
    }
    exit(error).process()
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) fn fail_display(prefix: &str, code: &str, message: impl std::fmt::Display, exit: Exit) -> ExitCode {
    eprintln!("{prefix}: {message}");
    print_hint(code);
    exit.process()
}
