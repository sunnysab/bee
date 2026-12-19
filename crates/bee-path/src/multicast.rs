//! 有限图上的组播多树规划与独立计划检查。
//!
//! 本模块只做纯计算：调用者传入已认证的邻接、授权、预算、流量开销和时钟快照，
//! 它不接触 socket、密钥、Label 或运行期会话。计划输出若干棵有根有向树及各自承担的
//! 载荷速率（bps）；[`validate_multicast_plan`] 会从输入重新推导所有结构、授权、
//! 资源、时效和延迟约束，不信任规划算法留下的任何不变量。
//!
//! 速率和预算单位：
//! - `rate_bps`、`demand_bps` 是载荷速率（bps）。
//! - `MulticastNode` 的出口、中继、入口预算及 `MulticastEdge::capacity_bps` 是外层线速
//!   （bps）。实际扣减按 [`MulticastTraffic`] 给出的逐包开销向上取整。
//! - 时间输入是单调毫秒，输出估算使用整数纳秒，避免浮点数比较。

use bee_core::multicast::is_link_local_multicast;
use bee_core::transport::TransportKind;
use bee_core::{NetworkId, NodeId};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt;
use std::net::IpAddr;

/// 一个图快照允许的节点数上限，与拓扑模块保持一致。
pub const MAX_MULTICAST_NODES: usize = 128;
/// 一个图快照允许的邻接记录数上限。
pub const MAX_MULTICAST_EDGES: usize = 2048;
/// 一次计划最多生成的树数。
pub const MAX_MULTICAST_TREES: usize = 16;
/// 单棵树单个节点的最大扇出。
pub const MAX_TREE_FANOUT: usize = 16;
/// 单棵树从根到叶的最大边数。
pub const MAX_TREE_DEPTH: usize = 8;
/// 单次规划的候选树尝试总数上限。
pub const MAX_CANDIDATE_TREES: usize = 64;
const MAX_SEARCH_ROUNDS: usize = 6;
const MAX_FIRST_HOPS_PER_SLOT: usize = 4;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Family {
    V4,
    V6,
}

fn transport_family(kind: TransportKind) -> Family {
    match kind {
        TransportKind::Udp4 | TransportKind::Tcp4 => Family::V4,
        TransportKind::Udp6 | TransportKind::Tcp6 => Family::V6,
    }
}

fn transport_order(kind: TransportKind) -> u8 {
    kind.index() as u8
}

/// 组播流身份。短流编号只在已认证上下文内有效，不代替网络、发布者和地址。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MulticastFlow {
    pub network: NetworkId,
    /// 调用者定义的虚拟域编号。
    pub domain: u32,
    /// 原始发布者的 Bee 身份。
    pub publisher: NodeId,
    /// 发布者启动实例。
    pub publisher_instance: [u8; 16],
    /// 已验证的原始源 IP。
    pub source: IpAddr,
    /// 目的组地址。
    pub group: IpAddr,
    /// IP 协议号，例如 UDP 为 17。
    pub protocol: u8,
    /// 业务流区分信息，不参与 IP 成员关系判断。
    pub flow_tag: u32,
}

/// 发布、订阅、转发的独立授权快照。本机配置只能收窄它。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MulticastAuthorization {
    pub publish: bool,
    pub receivers: BTreeSet<NodeId>,
    pub relays: BTreeSet<NodeId>,
    /// 授权快照有效截止时刻（本机单调毫秒）；到时不等于有效。
    pub expires_at_ms: u64,
}

/// 规划输入中的节点资源快照，单位均为外层线速 bps。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MulticastNode {
    pub id: NodeId,
    pub egress_bps: u64,
    pub relay_bps: u64,
    pub ingress_bps: u64,
    pub expires_at_ms: u64,
}

/// 按 `(peer, transport)` 计数的邻接记录键；两个端点按升序规范化。
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct AdjacencyKey {
    pub a: NodeId,
    pub b: NodeId,
    pub transport: TransportKind,
}

impl AdjacencyKey {
    pub fn new(a: NodeId, b: NodeId, transport: TransportKind) -> Self {
        if a <= b {
            Self { a, b, transport }
        } else {
            Self {
                a: b,
                b: a,
                transport,
            }
        }
    }

    fn canonical(&self) -> bool {
        self.a != self.b && self.a < self.b
    }
}

/// 一条双向互认、已验证的邻接记录。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MulticastEdge {
    pub a: NodeId,
    pub b: NodeId,
    pub transport: TransportKind,
    /// 排序用成本，不表示时延。
    pub cost: u32,
    /// 单向传播估计，毫秒。
    pub latency_ms: u32,
    /// 该邻接可供本计划使用的剩余外层线速。
    pub capacity_bps: u64,
    /// 该邻接实际可承载的 Bee 帧长上限。
    pub max_frame_bytes: u16,
    /// 邻接新鲜度截止时刻（本机单调毫秒）。
    pub expires_at_ms: u64,
}

/// 业务流逐包开销。`wire_bytes` 是外层数据报字节数，可含 Bee 帧头、组播扩展和外层 IP/UDP。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MulticastTraffic {
    pub payload_bytes: u32,
    pub wire_bytes: u32,
    /// 不允许分片时，树内每条边都必须能承载的最小 Bee 帧长。
    pub required_frame_bytes: u16,
}

/// 规划的硬限制和可选时限。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MulticastLimits {
    pub max_trees: u8,
    pub max_fanout: u8,
    pub max_depth: u8,
    /// 所有树共用、包含已有占用的不同邻接记录数上限。
    pub max_distinct_adjacencies: usize,
    pub deadline_ms: Option<u64>,
    pub max_spread_ms: Option<u64>,
}

/// 一次组播规划的全部只读输入。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MulticastInput {
    pub flow: MulticastFlow,
    pub authorization: MulticastAuthorization,
    /// 有效接收集合；发布者自身若在集合内只表示本地消费。
    pub receivers: BTreeSet<NodeId>,
    pub nodes: BTreeMap<NodeId, MulticastNode>,
    pub edges: Vec<MulticastEdge>,
    /// 已有其他用途占用的邻接记录；同一记录不重复占位。
    pub occupied_adjacencies: BTreeSet<AdjacencyKey>,
    /// 业务有效载荷总需求，bps。
    pub demand_bps: u64,
    pub traffic: MulticastTraffic,
    pub limits: MulticastLimits,
    pub now_ms: u64,
    /// 调用者在提交前用于复查输入是否变化。
    pub input_revision: u64,
}

/// 树中的一条父到子分支。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MulticastChild {
    pub node: NodeId,
    pub transport: TransportKind,
}

/// 一棵覆盖全部远端接收者的有根树。`branches` 的键只包含有子节点的节点，
/// 每个父节点的子节点顺序就是估算和发送时的优先顺序。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MulticastTree {
    /// 该树承担的有效载荷速率，bps。
    pub rate_bps: u64,
    /// 树内所有边可承载的最小 Bee 帧长。
    pub frame_limit_bytes: u16,
    pub branches: BTreeMap<NodeId, Vec<MulticastChild>>,
}

/// 规划输出。调用者提交前还必须复查 `input_revision`、授权和运行态资源。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MulticastPlan {
    pub flow: MulticastFlow,
    pub input_revision: u64,
    pub trees: Vec<MulticastTree>,
}

/// 单个远端接收者的交付时间估计。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReceiverTiming {
    pub node: NodeId,
    pub earliest_ns: u64,
    pub latest_ns: u64,
    pub spread_ns: u64,
}

/// 独立校验通过后的计划度量。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlanMetrics {
    pub receivers: Vec<ReceiverTiming>,
    pub worst_delivery_ns: u64,
    pub worst_spread_ns: u64,
    /// 各已用资源中最大的占用比例，按百万分比向上取整。
    pub max_utilization_ppm: u32,
    pub adjacency_count: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum InputViolation {
    BadNetwork,
    BadPublisher,
    BadFlowGroup,
    LinkLocalGroup,
    BadFlowSource,
    AddressFamilyMismatch,
    ZeroDemand,
    ZeroPayloadBytes,
    WireSmallerThanPayload,
    ZeroRequiredFrame,
    ZeroMaxTrees,
    MaxTreesTooLarge,
    ZeroMaxFanout,
    MaxFanoutTooLarge,
    ZeroMaxDepth,
    MaxDepthTooLarge,
    TooManyNodes,
    TooManyEdges,
    EmptyNodeId,
    NodeKeyMismatch,
    EmptyAdjacencyEndpoint,
    SelfLoop,
    DuplicateAdjacency,
    BadOccupiedAdjacency,
    UnknownAdjacencyEndpoint,
}

impl InputViolation {
    pub fn code(self) -> &'static str {
        match self {
            Self::BadNetwork => "MULTICAST_BAD_NETWORK",
            Self::BadPublisher => "MULTICAST_BAD_PUBLISHER",
            Self::BadFlowGroup => "MULTICAST_BAD_GROUP",
            Self::LinkLocalGroup => "MULTICAST_LINK_LOCAL_GROUP",
            Self::BadFlowSource => "MULTICAST_BAD_SOURCE",
            Self::AddressFamilyMismatch => "MULTICAST_ADDRESS_FAMILY_MISMATCH",
            Self::ZeroDemand => "MULTICAST_ZERO_DEMAND",
            Self::ZeroPayloadBytes => "MULTICAST_ZERO_PAYLOAD_BYTES",
            Self::WireSmallerThanPayload => "MULTICAST_WIRE_SMALLER_THAN_PAYLOAD",
            Self::ZeroRequiredFrame => "MULTICAST_ZERO_REQUIRED_FRAME",
            Self::ZeroMaxTrees => "MULTICAST_ZERO_MAX_TREES",
            Self::MaxTreesTooLarge => "MULTICAST_MAX_TREES_TOO_LARGE",
            Self::ZeroMaxFanout => "MULTICAST_ZERO_MAX_FANOUT",
            Self::MaxFanoutTooLarge => "MULTICAST_MAX_FANOUT_TOO_LARGE",
            Self::ZeroMaxDepth => "MULTICAST_ZERO_MAX_DEPTH",
            Self::MaxDepthTooLarge => "MULTICAST_MAX_DEPTH_TOO_LARGE",
            Self::TooManyNodes => "MULTICAST_TOO_MANY_NODES",
            Self::TooManyEdges => "MULTICAST_TOO_MANY_EDGES",
            Self::EmptyNodeId => "MULTICAST_EMPTY_NODE_ID",
            Self::NodeKeyMismatch => "MULTICAST_NODE_KEY_MISMATCH",
            Self::EmptyAdjacencyEndpoint => "MULTICAST_EMPTY_ADJACENCY_ENDPOINT",
            Self::SelfLoop => "MULTICAST_SELF_LOOP",
            Self::DuplicateAdjacency => "MULTICAST_DUPLICATE_ADJACENCY",
            Self::BadOccupiedAdjacency => "MULTICAST_BAD_OCCUPIED_ADJACENCY",
            Self::UnknownAdjacencyEndpoint => "MULTICAST_UNKNOWN_ADJACENCY_ENDPOINT",
        }
    }
}

impl fmt::Display for InputViolation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.code())
    }
}

/// 规划拒绝原因。区分授权、拓扑、预算、时限和有界搜索未找到。
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PlanError {
    InvalidInput(InputViolation),
    PublisherUnavailable,
    PublisherUnauthorized,
    ReceiverUnauthorized {
        node: NodeId,
    },
    ReceiverUnavailable {
        node: NodeId,
    },
    AuthorizationExpired,
    NoReceivers,
    TopologyDisconnected {
        unreachable: Vec<NodeId>,
    },
    DepthLimitExceeded {
        receiver: NodeId,
        depth: usize,
        limit: usize,
    },
    AdjacencyLimitExceeded {
        used: usize,
        limit: usize,
    },
    SourceCapacityInsufficient,
    ReceiverCapacityInsufficient {
        node: NodeId,
    },
    AggregateCapacityInsufficient,
    CapacityOverflow,
    DeadlineExceeded {
        receiver: NodeId,
        actual_ns: u64,
        limit_ns: u64,
    },
    SpreadExceeded {
        receiver: NodeId,
        actual_ns: u64,
        limit_ns: u64,
    },
    SearchExhausted,
}

impl PlanError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::InvalidInput(v) => v.code(),
            Self::PublisherUnavailable => "MULTICAST_PUBLISHER_UNAVAILABLE",
            Self::PublisherUnauthorized => "MULTICAST_PUBLISHER_UNAUTHORIZED",
            Self::ReceiverUnauthorized { .. } => "MULTICAST_RECEIVER_UNAUTHORIZED",
            Self::ReceiverUnavailable { .. } => "MULTICAST_RECEIVER_UNAVAILABLE",
            Self::AuthorizationExpired => "MULTICAST_AUTHORIZATION_EXPIRED",
            Self::NoReceivers => "MULTICAST_NO_RECEIVERS",
            Self::TopologyDisconnected { .. } => "MULTICAST_TOPOLOGY_DISCONNECTED",
            Self::DepthLimitExceeded { .. } => "MULTICAST_DEPTH_LIMIT_EXCEEDED",
            Self::AdjacencyLimitExceeded { .. } => "MULTICAST_ADJACENCY_LIMIT_EXCEEDED",
            Self::SourceCapacityInsufficient => "MULTICAST_SOURCE_CAPACITY_INSUFFICIENT",
            Self::ReceiverCapacityInsufficient { .. } => "MULTICAST_RECEIVER_CAPACITY_INSUFFICIENT",
            Self::AggregateCapacityInsufficient => "MULTICAST_AGGREGATE_CAPACITY_INSUFFICIENT",
            Self::CapacityOverflow => "MULTICAST_CAPACITY_OVERFLOW",
            Self::DeadlineExceeded { .. } => "MULTICAST_DEADLINE_EXCEEDED",
            Self::SpreadExceeded { .. } => "MULTICAST_SPREAD_EXCEEDED",
            Self::SearchExhausted => "MULTICAST_SEARCH_EXHAUSTED",
        }
    }
}

impl fmt::Display for PlanError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.code())?;
        match self {
            Self::InvalidInput(v) => write!(f, ": {v}"),
            Self::ReceiverUnauthorized { node } | Self::ReceiverUnavailable { node } => {
                write!(f, ": {node:?}")
            }
            Self::TopologyDisconnected { unreachable } => {
                write!(f, ": {} receivers", unreachable.len())
            }
            Self::DepthLimitExceeded {
                receiver,
                depth,
                limit,
            } => write!(f, ": {receiver:?} depth {depth} > {limit}"),
            Self::AdjacencyLimitExceeded { used, limit } => {
                write!(f, ": {used} > {limit}")
            }
            Self::ReceiverCapacityInsufficient { node } => write!(f, ": {node:?}"),
            Self::DeadlineExceeded {
                actual_ns,
                limit_ns,
                ..
            }
            | Self::SpreadExceeded {
                actual_ns,
                limit_ns,
                ..
            } => write!(f, ": {actual_ns}ns > {limit_ns}ns"),
            _ => Ok(()),
        }
    }
}

impl std::error::Error for PlanError {}

/// 独立计划检查发现的违规。
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PlanViolation {
    InvalidInput(InputViolation),
    Requirement(Box<PlanError>),
    FlowMismatch,
    InputRevisionMismatch,
    UnexpectedTrees,
    NoTrees,
    TooManyTrees {
        count: usize,
        limit: usize,
    },
    ZeroRate {
        tree: usize,
    },
    RateSumMismatch {
        expected: u64,
        actual: u128,
    },
    EmptyBranch {
        tree: usize,
        parent: NodeId,
    },
    UnknownNode {
        tree: usize,
        node: NodeId,
    },
    SelfParent {
        tree: usize,
        node: NodeId,
    },
    RootHasParent {
        tree: usize,
    },
    DuplicateParent {
        tree: usize,
        node: NodeId,
    },
    DuplicateTreeEdge {
        tree: usize,
        parent: NodeId,
        child: NodeId,
    },
    MissingEdge {
        tree: usize,
        parent: NodeId,
        child: NodeId,
        transport: TransportKind,
    },
    EdgeUnavailable {
        tree: usize,
        parent: NodeId,
        child: NodeId,
        transport: TransportKind,
    },
    EdgeFrameTooSmall {
        tree: usize,
        parent: NodeId,
        child: NodeId,
        transport: TransportKind,
        frame_bytes: u16,
        required: u16,
    },
    CycleOrDisconnected {
        tree: usize,
        node: NodeId,
    },
    FanoutExceeded {
        tree: usize,
        node: NodeId,
        count: usize,
        limit: usize,
    },
    DepthExceeded {
        tree: usize,
        node: NodeId,
        depth: usize,
        limit: usize,
    },
    NodeUnavailable {
        tree: usize,
        node: NodeId,
    },
    ParticipantUnauthorized {
        tree: usize,
        node: NodeId,
    },
    RelayUnauthorized {
        tree: usize,
        node: NodeId,
    },
    NonReceiverLeaf {
        tree: usize,
        node: NodeId,
    },
    MissingReceiver {
        tree: usize,
        node: NodeId,
    },
    FrameLimitMismatch {
        tree: usize,
        expected: u16,
        actual: u16,
    },
    FrameTooSmall {
        tree: usize,
        frame_limit: u16,
        required: u16,
    },
    NodeEgressExceeded {
        node: NodeId,
        used: u128,
        capacity: u64,
    },
    NodeRelayExceeded {
        node: NodeId,
        used: u128,
        capacity: u64,
    },
    NodeIngressExceeded {
        node: NodeId,
        used: u128,
        capacity: u64,
    },
    EdgeCapacityExceeded {
        key: AdjacencyKey,
        used: u128,
        capacity: u64,
    },
    AdjacencyLimitExceeded {
        used: usize,
        limit: usize,
    },
    DeadlineExceeded {
        receiver: NodeId,
        actual_ns: u64,
        limit_ns: u64,
    },
    SpreadExceeded {
        receiver: NodeId,
        actual_ns: u64,
        limit_ns: u64,
    },
    ArithmeticOverflow,
}

impl PlanViolation {
    pub fn code(&self) -> &'static str {
        match self {
            Self::InvalidInput(v) => v.code(),
            Self::Requirement(error) => error.code(),
            Self::FlowMismatch => "MULTICAST_PLAN_FLOW_MISMATCH",
            Self::InputRevisionMismatch => "MULTICAST_PLAN_INPUT_REVISION_MISMATCH",
            Self::UnexpectedTrees => "MULTICAST_PLAN_UNEXPECTED_TREES",
            Self::NoTrees => "MULTICAST_PLAN_NO_TREES",
            Self::TooManyTrees { .. } => "MULTICAST_PLAN_TOO_MANY_TREES",
            Self::ZeroRate { .. } => "MULTICAST_PLAN_ZERO_RATE",
            Self::RateSumMismatch { .. } => "MULTICAST_PLAN_RATE_SUM_MISMATCH",
            Self::EmptyBranch { .. } => "MULTICAST_PLAN_EMPTY_BRANCH",
            Self::UnknownNode { .. } => "MULTICAST_PLAN_UNKNOWN_NODE",
            Self::SelfParent { .. } => "MULTICAST_PLAN_SELF_PARENT",
            Self::RootHasParent { .. } => "MULTICAST_PLAN_ROOT_HAS_PARENT",
            Self::DuplicateParent { .. } => "MULTICAST_PLAN_DUPLICATE_PARENT",
            Self::DuplicateTreeEdge { .. } => "MULTICAST_PLAN_DUPLICATE_TREE_EDGE",
            Self::MissingEdge { .. } => "MULTICAST_PLAN_MISSING_EDGE",
            Self::EdgeUnavailable { .. } => "MULTICAST_PLAN_EDGE_UNAVAILABLE",
            Self::EdgeFrameTooSmall { .. } => "MULTICAST_PLAN_EDGE_FRAME_TOO_SMALL",
            Self::CycleOrDisconnected { .. } => "MULTICAST_PLAN_CYCLE_OR_DISCONNECTED",
            Self::FanoutExceeded { .. } => "MULTICAST_PLAN_FANOUT_EXCEEDED",
            Self::DepthExceeded { .. } => "MULTICAST_PLAN_DEPTH_EXCEEDED",
            Self::NodeUnavailable { .. } => "MULTICAST_PLAN_NODE_UNAVAILABLE",
            Self::ParticipantUnauthorized { .. } => "MULTICAST_PLAN_PARTICIPANT_UNAUTHORIZED",
            Self::RelayUnauthorized { .. } => "MULTICAST_PLAN_RELAY_UNAUTHORIZED",
            Self::NonReceiverLeaf { .. } => "MULTICAST_PLAN_NON_RECEIVER_LEAF",
            Self::MissingReceiver { .. } => "MULTICAST_PLAN_MISSING_RECEIVER",
            Self::FrameLimitMismatch { .. } => "MULTICAST_PLAN_FRAME_LIMIT_MISMATCH",
            Self::FrameTooSmall { .. } => "MULTICAST_PLAN_FRAME_TOO_SMALL",
            Self::NodeEgressExceeded { .. } => "MULTICAST_PLAN_NODE_EGRESS_EXCEEDED",
            Self::NodeRelayExceeded { .. } => "MULTICAST_PLAN_NODE_RELAY_EXCEEDED",
            Self::NodeIngressExceeded { .. } => "MULTICAST_PLAN_NODE_INGRESS_EXCEEDED",
            Self::EdgeCapacityExceeded { .. } => "MULTICAST_PLAN_EDGE_CAPACITY_EXCEEDED",
            Self::AdjacencyLimitExceeded { .. } => "MULTICAST_PLAN_ADJACENCY_LIMIT_EXCEEDED",
            Self::DeadlineExceeded { .. } => "MULTICAST_PLAN_DEADLINE_EXCEEDED",
            Self::SpreadExceeded { .. } => "MULTICAST_PLAN_SPREAD_EXCEEDED",
            Self::ArithmeticOverflow => "MULTICAST_PLAN_ARITHMETIC_OVERFLOW",
        }
    }
}

impl fmt::Display for PlanViolation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.code())
    }
}

impl std::error::Error for PlanViolation {}

struct PreparedNode<'a> {
    input: &'a MulticastNode,
    live: bool,
    is_remote_receiver: bool,
    receiver_bit: Option<u8>,
}

struct PreparedEdge {
    a: usize,
    b: usize,
    key: AdjacencyKey,
    transport: TransportKind,
    cost: u32,
    latency_ms: u32,
    latency_ns: u64,
    capacity_bps: u64,
    max_frame_bytes: u16,
    expires_at_ms: u64,
    family_ok: bool,
    base_usable: bool,
}

struct PreparedInput<'a> {
    input: &'a MulticastInput,
    nodes: Vec<PreparedNode<'a>>,
    node_index: BTreeMap<NodeId, usize>,
    root: usize,
    edges: Vec<PreparedEdge>,
    edge_lookup: BTreeMap<AdjacencyKey, usize>,
    adjacency: Vec<Vec<usize>>,
    remote_receivers: BTreeSet<NodeId>,
    remote_mask: u128,
    remote_count: usize,
    min_wire_per_payload: u64,
}

fn is_bad_v4_source(source: std::net::Ipv4Addr) -> bool {
    source.is_unspecified() || source.is_multicast() || source.is_broadcast()
}

fn is_bad_v6_source(source: std::net::Ipv6Addr) -> bool {
    source.is_unspecified() || source.is_multicast()
}

fn validate_shape(input: &MulticastInput) -> Result<Family, InputViolation> {
    if input.flow.network == [0; 6] {
        return Err(InputViolation::BadNetwork);
    }
    if input.flow.publisher == [0; 32] {
        return Err(InputViolation::BadPublisher);
    }
    let source_family = match input.flow.source {
        IpAddr::V4(_) => Family::V4,
        IpAddr::V6(_) => Family::V6,
    };
    let group_family = match input.flow.group {
        IpAddr::V4(_) => Family::V4,
        IpAddr::V6(_) => Family::V6,
    };
    if source_family != group_family {
        return Err(InputViolation::AddressFamilyMismatch);
    }
    if !input.flow.group.is_multicast() {
        return Err(InputViolation::BadFlowGroup);
    }
    if is_link_local_multicast(input.flow.group) {
        return Err(InputViolation::LinkLocalGroup);
    }
    let source_bad = match input.flow.source {
        IpAddr::V4(ip) => is_bad_v4_source(ip),
        IpAddr::V6(ip) => is_bad_v6_source(ip),
    };
    if source_bad {
        return Err(InputViolation::BadFlowSource);
    }
    if input.demand_bps == 0 {
        return Err(InputViolation::ZeroDemand);
    }
    if input.traffic.payload_bytes == 0 {
        return Err(InputViolation::ZeroPayloadBytes);
    }
    if input.traffic.wire_bytes < input.traffic.payload_bytes {
        return Err(InputViolation::WireSmallerThanPayload);
    }
    if input.traffic.required_frame_bytes == 0 {
        return Err(InputViolation::ZeroRequiredFrame);
    }
    if input.limits.max_trees == 0 {
        return Err(InputViolation::ZeroMaxTrees);
    }
    if usize::from(input.limits.max_trees) > MAX_MULTICAST_TREES {
        return Err(InputViolation::MaxTreesTooLarge);
    }
    if input.limits.max_fanout == 0 {
        return Err(InputViolation::ZeroMaxFanout);
    }
    if usize::from(input.limits.max_fanout) > MAX_TREE_FANOUT {
        return Err(InputViolation::MaxFanoutTooLarge);
    }
    if input.limits.max_depth == 0 {
        return Err(InputViolation::ZeroMaxDepth);
    }
    if usize::from(input.limits.max_depth) > MAX_TREE_DEPTH {
        return Err(InputViolation::MaxDepthTooLarge);
    }
    if input.nodes.len() > MAX_MULTICAST_NODES {
        return Err(InputViolation::TooManyNodes);
    }
    if input.edges.len() > MAX_MULTICAST_EDGES {
        return Err(InputViolation::TooManyEdges);
    }
    for (key, node) in &input.nodes {
        if *key == [0; 32] || node.id == [0; 32] {
            return Err(InputViolation::EmptyNodeId);
        }
        if node.id != *key {
            return Err(InputViolation::NodeKeyMismatch);
        }
    }
    let mut seen = BTreeSet::new();
    for edge in &input.edges {
        if edge.a == [0; 32] || edge.b == [0; 32] {
            return Err(InputViolation::EmptyAdjacencyEndpoint);
        }
        if edge.a == edge.b {
            return Err(InputViolation::SelfLoop);
        }
        if !input.nodes.contains_key(&edge.a) || !input.nodes.contains_key(&edge.b) {
            return Err(InputViolation::UnknownAdjacencyEndpoint);
        }
        let key = AdjacencyKey::new(edge.a, edge.b, edge.transport);
        if !seen.insert(key) {
            return Err(InputViolation::DuplicateAdjacency);
        }
    }
    for key in &input.occupied_adjacencies {
        if !key.canonical() || key.a == [0; 32] || key.b == [0; 32] {
            return Err(InputViolation::BadOccupiedAdjacency);
        }
    }
    Ok(group_family)
}

fn min_wire_per_payload(traffic: &MulticastTraffic) -> u64 {
    let numerator = u128::from(traffic.wire_bytes);
    let denominator = u128::from(traffic.payload_bytes);
    u64::try_from(numerator.div_ceil(denominator)).unwrap_or(u64::MAX)
}

fn wire_rate(payload_bps: u64, traffic: &MulticastTraffic) -> Result<u64, PlanError> {
    let numerator = u128::from(payload_bps) * u128::from(traffic.wire_bytes);
    let denominator = u128::from(traffic.payload_bytes);
    let wire = numerator.div_ceil(denominator);
    u64::try_from(wire).map_err(|_| PlanError::CapacityOverflow)
}

fn max_payload_for_wire_cap(wire_cap: u64, traffic: &MulticastTraffic) -> u64 {
    let numerator = u128::from(wire_cap) * u128::from(traffic.payload_bytes);
    let denominator = u128::from(traffic.wire_bytes);
    let payload = numerator / denominator;
    u64::try_from(payload).unwrap_or(u64::MAX)
}

fn node_service_ns(node: &MulticastNode, traffic: &MulticastTraffic) -> Option<u64> {
    if node.egress_bps == 0 {
        return None;
    }
    let numerator = u128::from(traffic.wire_bytes) * 8 * 1_000_000_000;
    let service = numerator.div_ceil(u128::from(node.egress_bps));
    u64::try_from(service).ok()
}

fn prepare_input(
    input: &MulticastInput,
    udp_overlay: bool,
) -> Result<PreparedInput<'_>, PlanError> {
    let family = validate_shape(input).map_err(PlanError::InvalidInput)?;
    if input.now_ms >= input.authorization.expires_at_ms {
        return Err(PlanError::AuthorizationExpired);
    }
    if !input.authorization.publish {
        return Err(PlanError::PublisherUnauthorized);
    }
    let Some(publisher) = input.nodes.get(&input.flow.publisher) else {
        return Err(PlanError::PublisherUnavailable);
    };
    if input.now_ms >= publisher.expires_at_ms {
        return Err(PlanError::PublisherUnavailable);
    }
    let mut remote_receivers = BTreeSet::new();
    for receiver in &input.receivers {
        if *receiver == input.flow.publisher {
            continue;
        }
        let Some(node) = input.nodes.get(receiver) else {
            return Err(PlanError::ReceiverUnavailable { node: *receiver });
        };
        if input.now_ms >= node.expires_at_ms {
            return Err(PlanError::ReceiverUnavailable { node: *receiver });
        }
        if !input.authorization.receivers.contains(receiver) {
            return Err(PlanError::ReceiverUnauthorized { node: *receiver });
        }
        remote_receivers.insert(*receiver);
    }
    if remote_receivers.is_empty() {
        return Err(PlanError::NoReceivers);
    }
    if input.occupied_adjacencies.len() > input.limits.max_distinct_adjacencies {
        return Err(PlanError::AdjacencyLimitExceeded {
            used: input.occupied_adjacencies.len(),
            limit: input.limits.max_distinct_adjacencies,
        });
    }
    let min_wire = min_wire_per_payload(&input.traffic);
    if min_wire == 0 {
        return Err(PlanError::CapacityOverflow);
    }
    let node_index: BTreeMap<NodeId, usize> = input
        .nodes
        .keys()
        .enumerate()
        .map(|(index, id)| (*id, index))
        .collect();
    let root = node_index[&input.flow.publisher];
    let mut receiver_bits = BTreeMap::new();
    for (bit, node) in remote_receivers.iter().enumerate() {
        receiver_bits.insert(
            *node,
            u8::try_from(bit).map_err(|_| PlanError::InvalidInput(InputViolation::TooManyNodes))?,
        );
    }
    let mut remote_mask = 0u128;
    for bit in 0..remote_receivers.len() {
        remote_mask |= 1u128 << bit;
    }
    let mut nodes = Vec::with_capacity(input.nodes.len());
    for node in input.nodes.values() {
        let live = input.now_ms < node.expires_at_ms;
        let is_remote_receiver = remote_receivers.contains(&node.id);
        nodes.push(PreparedNode {
            input: node,
            live,
            is_remote_receiver,
            receiver_bit: receiver_bits.get(&node.id).copied(),
        });
    }
    let mut edges = Vec::with_capacity(input.edges.len());
    let mut edge_lookup = BTreeMap::new();
    let mut adjacency = vec![Vec::new(); nodes.len()];
    for edge in &input.edges {
        let a = node_index[&edge.a];
        let b = node_index[&edge.b];
        let key = AdjacencyKey::new(edge.a, edge.b, edge.transport);
        // 隧道内层 IP 族与外层 UDP 族独立；节点已按实际邻接核对承载策略。
        let family_ok = if udp_overlay {
            matches!(edge.transport, TransportKind::Udp4 | TransportKind::Udp6)
        } else {
            transport_family(edge.transport) == family
        };
        let endpoints_live = nodes[a].live && nodes[b].live;
        let base_usable = family_ok
            && endpoints_live
            && edge.expires_at_ms > input.now_ms
            && edge.capacity_bps > 0
            && edge.max_frame_bytes >= input.traffic.required_frame_bytes;
        let latency_ns = u64::from(edge.latency_ms).saturating_mul(1_000_000);
        let index = edges.len();
        edges.push(PreparedEdge {
            a,
            b,
            key,
            transport: edge.transport,
            cost: edge.cost,
            latency_ms: edge.latency_ms,
            latency_ns,
            capacity_bps: edge.capacity_bps,
            max_frame_bytes: edge.max_frame_bytes,
            expires_at_ms: edge.expires_at_ms,
            family_ok,
            base_usable,
        });
        edge_lookup.insert(key, index);
        adjacency[a].push(index);
        adjacency[b].push(index);
    }
    let remote_count = remote_receivers.len();
    let prepared = PreparedInput {
        input,
        nodes,
        node_index,
        root,
        edges,
        edge_lookup,
        adjacency,
        remote_receivers,
        remote_mask,
        remote_count,
        min_wire_per_payload: min_wire,
    };
    Ok(prepared)
}

fn other_endpoint(edge: &PreparedEdge, node: usize) -> usize {
    if edge.a == node { edge.b } else { edge.a }
}

fn check_reachability(prepared: &PreparedInput<'_>) -> Result<(), PlanError> {
    let input = prepared.input;
    let relay_set = &input.authorization.relays;
    let receiver_set = &prepared.remote_receivers;
    let mut can_forward = vec![false; prepared.nodes.len()];
    for (index, node) in prepared.nodes.iter().enumerate() {
        if !node.live {
            continue;
        }
        if index == prepared.root || relay_set.contains(&node.input.id) {
            can_forward[index] = true;
        }
    }
    let mut distance = vec![usize::MAX; prepared.nodes.len()];
    let mut queue = VecDeque::new();
    distance[prepared.root] = 0;
    queue.push_back(prepared.root);
    while let Some(node) = queue.pop_front() {
        let next_distance = distance[node].saturating_add(1);
        for &edge_index in &prepared.adjacency[node] {
            let edge = &prepared.edges[edge_index];
            if !edge.base_usable {
                continue;
            }
            let next = other_endpoint(edge, node);
            if !prepared.nodes[next].live {
                continue;
            }
            let allowed = next == prepared.root
                || receiver_set.contains(&prepared.nodes[next].input.id)
                || (relay_set.contains(&prepared.nodes[next].input.id)
                    && prepared.nodes[next].live);
            if !allowed || !can_forward[next] {
                continue;
            }
            if distance[next] == usize::MAX {
                distance[next] = next_distance;
                queue.push_back(next);
            }
        }
    }
    let mut unreachable = Vec::new();
    for receiver in receiver_set {
        let index = prepared.node_index[receiver];
        let can_reach = distance[index] != usize::MAX
            || prepared.adjacency[index].iter().any(|&edge_index| {
                let edge = &prepared.edges[edge_index];
                if !edge.base_usable {
                    return false;
                }
                let other = other_endpoint(edge, index);
                distance[other] != usize::MAX && can_forward[other]
            });
        if !can_reach {
            unreachable.push(*receiver);
        }
    }
    if !unreachable.is_empty() {
        return Err(PlanError::TopologyDisconnected { unreachable });
    }
    let depth_limit = usize::from(input.limits.max_depth);
    for receiver in receiver_set {
        let index = prepared.node_index[receiver];
        let mut best = distance[index];
        if best == usize::MAX {
            for &edge_index in &prepared.adjacency[index] {
                let edge = &prepared.edges[edge_index];
                if !edge.base_usable {
                    continue;
                }
                let other = other_endpoint(edge, index);
                if can_forward[other] && distance[other] != usize::MAX {
                    best = best.min(distance[other].saturating_add(1));
                }
            }
        }
        if best > depth_limit {
            return Err(PlanError::DepthLimitExceeded {
                receiver: *receiver,
                depth: best,
                limit: depth_limit,
            });
        }
    }
    Ok(())
}

fn check_capacity_prerequisites(
    input: &MulticastInput,
    prepared: &PreparedInput<'_>,
) -> Result<(), PlanError> {
    if input.limits.max_distinct_adjacencies < prepared.remote_count {
        return Err(PlanError::AdjacencyLimitExceeded {
            used: prepared.remote_count,
            limit: input.limits.max_distinct_adjacencies,
        });
    }
    let demand_wire = wire_rate(input.demand_bps, &input.traffic)?;
    let publisher = prepared.nodes[prepared.root].input;
    if publisher.egress_bps < demand_wire {
        return Err(PlanError::SourceCapacityInsufficient);
    }
    for receiver in &prepared.remote_receivers {
        let node = prepared.nodes[prepared.node_index[receiver]].input;
        if node.ingress_bps < demand_wire {
            return Err(PlanError::ReceiverCapacityInsufficient { node: node.id });
        }
    }
    let mut total_upload = u128::from(publisher.egress_bps);
    for (index, node) in prepared.nodes.iter().enumerate() {
        if index == prepared.root || !node.live {
            continue;
        }
        if input.authorization.relays.contains(&node.input.id) {
            total_upload += u128::from(node.input.egress_bps.min(node.input.relay_bps));
        }
    }
    let needed = u128::from(demand_wire) * prepared.remote_count as u128;
    if total_upload < needed {
        return Err(PlanError::AggregateCapacityInsufficient);
    }
    Ok(())
}

struct ResourceState {
    egress_used: Vec<u64>,
    relay_used: Vec<u64>,
    ingress_used: Vec<u64>,
    edge_used: BTreeMap<AdjacencyKey, u64>,
    used_keys: BTreeSet<AdjacencyKey>,
    remaining_demand: u64,
    trees_used: usize,
    minimum_wire: u64,
}

impl ResourceState {
    fn new(input: &MulticastInput, prepared: &PreparedInput<'_>) -> Self {
        Self {
            egress_used: vec![0; prepared.nodes.len()],
            relay_used: vec![0; prepared.nodes.len()],
            ingress_used: vec![0; prepared.nodes.len()],
            edge_used: BTreeMap::new(),
            used_keys: input.occupied_adjacencies.clone(),
            remaining_demand: input.demand_bps,
            trees_used: 0,
            minimum_wire: prepared.min_wire_per_payload,
        }
    }

    fn node_live(&self, prepared: &PreparedInput<'_>, idx: usize) -> bool {
        prepared.nodes[idx].live
    }

    fn remaining_egress(&self, prepared: &PreparedInput<'_>, idx: usize) -> u64 {
        prepared.nodes[idx]
            .input
            .egress_bps
            .saturating_sub(self.egress_used[idx])
    }

    fn remaining_relay(&self, prepared: &PreparedInput<'_>, idx: usize) -> u64 {
        prepared.nodes[idx]
            .input
            .relay_bps
            .saturating_sub(self.relay_used[idx])
    }

    fn remaining_ingress(&self, prepared: &PreparedInput<'_>, idx: usize) -> u64 {
        prepared.nodes[idx]
            .input
            .ingress_bps
            .saturating_sub(self.ingress_used[idx])
    }

    fn remaining_effective_egress(&self, prepared: &PreparedInput<'_>, idx: usize) -> u64 {
        if idx == prepared.root {
            self.remaining_egress(prepared, idx)
        } else {
            self.remaining_egress(prepared, idx)
                .min(self.remaining_relay(prepared, idx))
        }
    }

    fn edge_remaining(&self, edge: &PreparedEdge) -> u64 {
        edge.capacity_bps
            .saturating_sub(self.edge_used.get(&edge.key).copied().unwrap_or(0))
    }

    fn remaining_children(&self, prepared: &PreparedInput<'_>, idx: usize) -> usize {
        let remaining = self.remaining_effective_egress(prepared, idx);
        let by_capacity = remaining / self.minimum_wire;
        usize::try_from(by_capacity).unwrap_or(usize::MAX)
    }
}

struct Coverage {
    masks: Vec<Vec<u128>>,
    base_bit: Vec<u128>,
}

fn node_is_forwardable(
    input: &MulticastInput,
    prepared: &PreparedInput<'_>,
    state: &ResourceState,
    idx: usize,
) -> bool {
    let node = &prepared.nodes[idx];
    if !state.node_live(prepared, idx) {
        return false;
    }
    if idx != prepared.root && !input.authorization.relays.contains(&node.input.id) {
        return false;
    }
    state.remaining_effective_egress(prepared, idx) >= state.minimum_wire
}

fn node_can_receive(state: &ResourceState, prepared: &PreparedInput<'_>, idx: usize) -> bool {
    idx != prepared.root
        && prepared.nodes[idx].live
        && state.remaining_ingress(prepared, idx) >= state.minimum_wire
}

fn compute_coverage(
    input: &MulticastInput,
    prepared: &PreparedInput<'_>,
    state: &ResourceState,
) -> Coverage {
    let count = prepared.nodes.len();
    let depth = usize::from(input.limits.max_depth);
    let base_bit: Vec<u128> = prepared
        .nodes
        .iter()
        .map(|node| node.receiver_bit.map(|bit| 1u128 << bit).unwrap_or(0))
        .collect();
    let forwardable: Vec<bool> = (0..count)
        .map(|idx| node_is_forwardable(input, prepared, state, idx))
        .collect();
    let receivable: Vec<bool> = (0..count)
        .map(|idx| {
            if idx == prepared.root {
                return false;
            }
            let node = &prepared.nodes[idx];
            if !state.node_live(prepared, idx) || !node_can_receive(state, prepared, idx) {
                return false;
            }
            node.is_remote_receiver
                || (input.authorization.relays.contains(&node.input.id) && node.live)
        })
        .collect();
    let mut masks = vec![vec![0u128; depth + 1]; count];
    for idx in 0..count {
        masks[idx][0] = base_bit[idx];
    }
    for radius in 1..=depth {
        for idx in 0..count {
            let mut mask = base_bit[idx];
            if forwardable[idx] {
                for &edge_index in &prepared.adjacency[idx] {
                    let edge = &prepared.edges[edge_index];
                    if !edge.base_usable || state.edge_remaining(edge) < state.minimum_wire {
                        continue;
                    }
                    let next = other_endpoint(edge, idx);
                    if !receivable[next] {
                        continue;
                    }
                    mask |= masks[next][radius - 1];
                }
            }
            masks[idx][radius] = mask;
        }
    }
    Coverage { masks, base_bit }
}

fn candidate_usable_edge(
    prepared: &PreparedInput<'_>,
    state: &ResourceState,
    edge_index: usize,
) -> bool {
    let edge = &prepared.edges[edge_index];
    edge.base_usable && state.edge_remaining(edge) >= state.minimum_wire
}

fn can_parent(
    input: &MulticastInput,
    prepared: &PreparedInput<'_>,
    state: &ResourceState,
    children: &BTreeMap<usize, Vec<(usize, TransportKind)>>,
    idx: usize,
    fanout_limit: usize,
) -> bool {
    if !node_is_forwardable(input, prepared, state, idx) {
        return false;
    }
    let used_children = children.get(&idx).map_or(0, Vec::len);
    if used_children >= fanout_limit {
        return false;
    }
    used_children < state.remaining_children(prepared, idx)
}

fn child_allowed(
    input: &MulticastInput,
    prepared: &PreparedInput<'_>,
    state: &ResourceState,
    idx: usize,
) -> bool {
    if idx == prepared.root || !state.node_live(prepared, idx) {
        return false;
    }
    if !node_can_receive(state, prepared, idx) {
        return false;
    }
    let node = &prepared.nodes[idx];
    node.is_remote_receiver || (input.authorization.relays.contains(&node.input.id) && node.live)
}

fn child_effective_mask(
    input: &MulticastInput,
    prepared: &PreparedInput<'_>,
    state: &ResourceState,
    coverage: &Coverage,
    child: usize,
    remaining_depth: usize,
) -> u128 {
    if node_is_forwardable(input, prepared, state, child) {
        coverage.masks[child][remaining_depth]
    } else {
        coverage.base_bit[child]
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ScoreField {
    Depth,
    Gain,
    Receiver,
    Remaining,
    Cost,
    Latency,
    Reuse,
}

#[derive(Clone, Copy, Debug)]
struct Strategy {
    allow_root_multi: bool,
    order: &'static [ScoreField],
    reverse_ties: bool,
}

const ORDER_DEPTH_GAIN_REMAINING_COST_LATENCY: &[ScoreField] = &[
    ScoreField::Depth,
    ScoreField::Gain,
    ScoreField::Receiver,
    ScoreField::Remaining,
    ScoreField::Cost,
    ScoreField::Latency,
    ScoreField::Reuse,
];
const ORDER_DEPTH_GAIN_REMAINING_LATENCY_COST: &[ScoreField] = &[
    ScoreField::Depth,
    ScoreField::Gain,
    ScoreField::Receiver,
    ScoreField::Remaining,
    ScoreField::Latency,
    ScoreField::Cost,
    ScoreField::Reuse,
];
const ORDER_DEPTH_GAIN_REUSE_REMAINING_COST: &[ScoreField] = &[
    ScoreField::Depth,
    ScoreField::Gain,
    ScoreField::Receiver,
    ScoreField::Reuse,
    ScoreField::Remaining,
    ScoreField::Cost,
    ScoreField::Latency,
];
const ORDER_GAIN_DEPTH_REMAINING_COST: &[ScoreField] = &[
    ScoreField::Gain,
    ScoreField::Depth,
    ScoreField::Receiver,
    ScoreField::Remaining,
    ScoreField::Cost,
    ScoreField::Latency,
    ScoreField::Reuse,
];
const ORDER_DEPTH_GAIN_COST_LATENCY_REMAINING: &[ScoreField] = &[
    ScoreField::Depth,
    ScoreField::Gain,
    ScoreField::Receiver,
    ScoreField::Cost,
    ScoreField::Latency,
    ScoreField::Remaining,
    ScoreField::Reuse,
];

fn strategy_for_round(round: usize) -> Strategy {
    match round {
        0 => Strategy {
            allow_root_multi: false,
            order: ORDER_DEPTH_GAIN_REMAINING_COST_LATENCY,
            reverse_ties: false,
        },
        1 => Strategy {
            allow_root_multi: false,
            order: ORDER_DEPTH_GAIN_REMAINING_LATENCY_COST,
            reverse_ties: false,
        },
        2 => Strategy {
            allow_root_multi: false,
            order: ORDER_DEPTH_GAIN_REUSE_REMAINING_COST,
            reverse_ties: false,
        },
        3 => Strategy {
            allow_root_multi: false,
            order: ORDER_GAIN_DEPTH_REMAINING_COST,
            reverse_ties: false,
        },
        4 => Strategy {
            allow_root_multi: false,
            order: ORDER_DEPTH_GAIN_COST_LATENCY_REMAINING,
            reverse_ties: true,
        },
        5 => Strategy {
            allow_root_multi: true,
            order: ORDER_DEPTH_GAIN_REMAINING_COST_LATENCY,
            reverse_ties: false,
        },
        _ => Strategy {
            allow_root_multi: true,
            order: ORDER_DEPTH_GAIN_REMAINING_LATENCY_COST,
            reverse_ties: true,
        },
    }
}

struct FrontierScore {
    depth: usize,
    gain: u32,
    receiver: bool,
    remaining: u64,
    cost: u32,
    latency: u32,
    reuse: bool,
    parent_id: NodeId,
    child_id: NodeId,
    transport: TransportKind,
}

fn score_cmp(field: ScoreField, a: &FrontierScore, b: &FrontierScore) -> std::cmp::Ordering {
    match field {
        ScoreField::Depth => a.depth.cmp(&b.depth),
        ScoreField::Gain => b.gain.cmp(&a.gain),
        ScoreField::Receiver => b.receiver.cmp(&a.receiver),
        ScoreField::Remaining => b.remaining.cmp(&a.remaining),
        ScoreField::Cost => a.cost.cmp(&b.cost),
        ScoreField::Latency => a.latency.cmp(&b.latency),
        ScoreField::Reuse => b.reuse.cmp(&a.reuse),
    }
}

fn compare_scores(strategy: &Strategy, a: &FrontierScore, b: &FrontierScore) -> std::cmp::Ordering {
    use std::cmp::Ordering;
    for &field in strategy.order {
        match score_cmp(field, a, b) {
            Ordering::Equal => {}
            other => return other,
        }
    }
    let tie = a
        .parent_id
        .cmp(&b.parent_id)
        .then_with(|| a.child_id.cmp(&b.child_id))
        .then_with(|| transport_order(a.transport).cmp(&transport_order(b.transport)));
    if strategy.reverse_ties {
        tie.reverse()
    } else {
        tie
    }
}

type TreeShape = BTreeMap<usize, Vec<(usize, TransportKind)>>;

fn first_hop_candidates(
    input: &MulticastInput,
    prepared: &PreparedInput<'_>,
    state: &ResourceState,
    uses: &BTreeMap<usize, usize>,
    fanout_limit: usize,
) -> Vec<(usize, usize)> {
    let root = prepared.root;
    if !node_is_forwardable(input, prepared, state, root)
        || !can_parent(input, prepared, state, &BTreeMap::new(), root, fanout_limit)
    {
        return Vec::new();
    }
    let mut result = Vec::new();
    for &edge_index in &prepared.adjacency[root] {
        if !candidate_usable_edge(prepared, state, edge_index) {
            continue;
        }
        let edge = &prepared.edges[edge_index];
        let child = other_endpoint(edge, root);
        if !child_allowed(input, prepared, state, child) {
            continue;
        }
        let child_id = prepared.nodes[child].input.id;
        let used = uses.get(&child).copied().unwrap_or(0);
        let transport_rank = transport_order(edge.transport);
        result.push((
            (used, edge.cost, edge.latency_ms, child_id, transport_rank),
            child,
            edge_index,
        ));
    }
    result.sort_by_key(|a| a.0);
    let mut dedup = BTreeSet::new();
    let mut ordered = Vec::new();
    for (_, child, edge_index) in result {
        if dedup.insert(child) {
            ordered.push((child, edge_index));
        }
    }
    ordered
}

fn build_tree(
    input: &MulticastInput,
    prepared: &PreparedInput<'_>,
    state: &ResourceState,
    coverage: &Coverage,
    preferred: (usize, usize),
    strategy: &Strategy,
) -> Option<TreeShape> {
    let (first_child, first_edge_index) = preferred;
    let fanout_limit = usize::from(input.limits.max_fanout);
    let max_depth = usize::from(input.limits.max_depth);
    if max_depth == 0 || !candidate_usable_edge(prepared, state, first_edge_index) {
        return None;
    }
    let first_edge = &prepared.edges[first_edge_index];
    if first_edge.a != prepared.root && first_edge.b != prepared.root {
        return None;
    }
    if !child_allowed(input, prepared, state, first_child)
        || !can_parent(
            input,
            prepared,
            state,
            &BTreeMap::new(),
            prepared.root,
            fanout_limit,
        )
    {
        return None;
    }
    let root = prepared.root;
    let mut children: TreeShape = BTreeMap::new();
    children.insert(root, vec![(first_child, first_edge.transport)]);
    let mut connected = BTreeSet::new();
    connected.insert(root);
    connected.insert(first_child);
    let mut depth = BTreeMap::new();
    depth.insert(root, 0usize);
    depth.insert(first_child, 1usize);
    let mut connected_mask = coverage.base_bit[first_child];
    let mut claimed_by_depth = vec![0u128; max_depth + 1];
    let first_remaining = max_depth - 1;
    let first_mask = child_effective_mask(
        input,
        prepared,
        state,
        coverage,
        first_child,
        first_remaining,
    );
    claimed_by_depth[1] |= first_mask;
    while connected_mask != prepared.remote_mask {
        let mut best: Option<(FrontierScore, usize, usize, TransportKind, usize, u128)> = None;
        for (edge_index, edge) in prepared.edges.iter().enumerate() {
            if !candidate_usable_edge(prepared, state, edge_index) {
                continue;
            }
            for (parent, child) in [(edge.a, edge.b), (edge.b, edge.a)] {
                if !connected.contains(&parent) || connected.contains(&child) {
                    continue;
                }
                if parent == root && !strategy.allow_root_multi {
                    continue;
                }
                let parent_depth = *depth.get(&parent)?;
                if parent_depth >= max_depth {
                    continue;
                }
                let child_depth = parent_depth + 1;
                if !child_allowed(input, prepared, state, child) {
                    continue;
                }
                if !can_parent(input, prepared, state, &children, parent, fanout_limit) {
                    continue;
                }
                let remaining_depth = max_depth - child_depth;
                let mask =
                    child_effective_mask(input, prepared, state, coverage, child, remaining_depth);
                if mask == 0 {
                    continue;
                }
                let child_node = &prepared.nodes[child];
                let gain_mask = mask & !connected_mask & !claimed_by_depth[child_depth];
                let gain = gain_mask.count_ones();
                if !child_node.is_remote_receiver && gain == 0 {
                    continue;
                }
                if parent == root && gain == 0 {
                    continue;
                }
                let parent_node = &prepared.nodes[parent];
                let score = FrontierScore {
                    depth: child_depth,
                    gain,
                    receiver: child_node.is_remote_receiver,
                    remaining: state
                        .remaining_effective_egress(prepared, parent)
                        .saturating_sub(
                            (children.get(&parent).map_or(0, Vec::len) as u64)
                                .saturating_mul(state.minimum_wire),
                        ),
                    cost: edge.cost,
                    latency: edge.latency_ms,
                    reuse: state.used_keys.contains(&edge.key),
                    parent_id: parent_node.input.id,
                    child_id: child_node.input.id,
                    transport: edge.transport,
                };
                let replace = match &best {
                    None => true,
                    Some((current, ..)) => compare_scores(strategy, &score, current).is_lt(),
                };
                if replace {
                    best = Some((score, parent, child, edge.transport, edge_index, mask));
                }
            }
        }
        let (_, parent, child, transport, _edge_index, mask) = best?;
        let child_depth = depth.get(&parent).copied()? + 1;
        children.entry(parent).or_default().push((child, transport));
        depth.insert(child, child_depth);
        connected.insert(child);
        connected_mask |= coverage.base_bit[child];
        claimed_by_depth[child_depth] |= mask;
    }
    prune_relay_leaves(prepared, &mut children);
    Some(children)
}

fn prune_relay_leaves(prepared: &PreparedInput<'_>, children: &mut TreeShape) {
    loop {
        let mut changed = false;
        let active_parents: BTreeSet<usize> = children.keys().copied().collect();
        let parents: Vec<usize> = children.keys().copied().collect();
        for parent in parents {
            if let Some(list) = children.get_mut(&parent) {
                let before = list.len();
                list.retain(|(child, _)| {
                    prepared.nodes[*child].is_remote_receiver || active_parents.contains(child)
                });
                if list.len() != before {
                    changed = true;
                }
            }
        }
        let empty: Vec<usize> = children
            .iter()
            .filter(|(_, list)| list.is_empty())
            .map(|(parent, _)| *parent)
            .collect();
        for parent in empty {
            children.remove(&parent);
            changed = true;
        }
        if !changed {
            break;
        }
    }
}

fn order_children(
    input: &MulticastInput,
    prepared: &PreparedInput<'_>,
    children: &mut TreeShape,
) -> Option<()> {
    let mut cache = BTreeMap::new();
    let root = prepared.root;
    order_subtree(input, prepared, root, children, &mut cache)?;
    Some(())
}

fn order_subtree(
    input: &MulticastInput,
    prepared: &PreparedInput<'_>,
    node: usize,
    children: &mut TreeShape,
    cache: &mut BTreeMap<usize, u64>,
) -> Option<u64> {
    let mut list = children.get(&node).cloned().unwrap_or_default();
    if list.is_empty() {
        cache.insert(node, 0);
        return Some(0);
    }
    let service = node_service_ns(prepared.nodes[node].input, &input.traffic)?;
    let mut with_tail = Vec::with_capacity(list.len());
    for (child, transport) in list.drain(..) {
        let tail = if let Some(value) = cache.get(&child).copied() {
            value
        } else {
            order_subtree(input, prepared, child, children, cache)?
        };
        let edge = prepared.edge_lookup.get(&AdjacencyKey::new(
            prepared.nodes[node].input.id,
            prepared.nodes[child].input.id,
            transport,
        ))?;
        let latency = prepared.edges[*edge].latency_ns;
        let child_id = prepared.nodes[child].input.id;
        with_tail.push((transport, child, latency.saturating_add(tail), child_id));
    }
    with_tail.sort_by(|a, b| {
        b.2.cmp(&a.2)
            .then_with(|| a.3.cmp(&b.3))
            .then_with(|| transport_order(a.0).cmp(&transport_order(b.0)))
    });
    let mut total_tail = 0u64;
    let mut next_free = 0u64;
    let mut ordered = Vec::with_capacity(with_tail.len());
    for (transport, child, q, _) in with_tail {
        next_free = next_free.checked_add(service)?;
        let completion = next_free.checked_add(q)?;
        total_tail = total_tail.max(completion);
        ordered.push((child, transport));
    }
    children.insert(node, ordered);
    cache.insert(node, total_tail);
    Some(total_tail)
}

fn allocate_tree_rate(
    input: &MulticastInput,
    prepared: &PreparedInput<'_>,
    state: &mut ResourceState,
    children: &TreeShape,
    target_rate: Option<u64>,
) -> Option<u64> {
    if children.is_empty() {
        return None;
    }
    let mut keys = BTreeSet::new();
    for &parent in children.keys() {
        let parent_id = prepared.nodes[parent].input.id;
        for &(child, transport) in &children[&parent] {
            let child_id = prepared.nodes[child].input.id;
            let edge_index = *prepared
                .edge_lookup
                .get(&AdjacencyKey::new(parent_id, child_id, transport))?;
            if !candidate_usable_edge(prepared, state, edge_index) {
                return None;
            }
            keys.insert(prepared.edges[edge_index].key);
        }
    }
    let new_keys = keys
        .iter()
        .filter(|key| !state.used_keys.contains(*key))
        .count();
    if state.used_keys.len() + new_keys > input.limits.max_distinct_adjacencies {
        return None;
    }
    let mut max_payload = state.remaining_demand;
    if max_payload == 0 {
        return None;
    }
    for (&parent, list) in children {
        if list.is_empty() {
            continue;
        }
        let out_degree = u64::try_from(list.len()).ok()?;
        let rem_egress = state.remaining_egress(prepared, parent);
        let mut per_copy_cap = rem_egress / out_degree;
        if parent != prepared.root {
            let rem_relay = state.remaining_relay(prepared, parent);
            per_copy_cap = per_copy_cap.min(rem_relay / out_degree);
        }
        if per_copy_cap == 0 {
            return None;
        }
        let bound = max_payload_for_wire_cap(per_copy_cap, &input.traffic);
        max_payload = max_payload.min(bound);
    }
    let mut participants = BTreeSet::new();
    for list in children.values() {
        for &(child, _) in list {
            participants.insert(child);
        }
    }
    for &participant in &participants {
        if participant == prepared.root {
            return None;
        }
        let rem_ingress = state.remaining_ingress(prepared, participant);
        let bound = max_payload_for_wire_cap(rem_ingress, &input.traffic);
        max_payload = max_payload.min(bound);
    }
    for key in &keys {
        let edge_index = *prepared.edge_lookup.get(key)?;
        let rem_edge = state.edge_remaining(&prepared.edges[edge_index]);
        let bound = max_payload_for_wire_cap(rem_edge, &input.traffic);
        max_payload = max_payload.min(bound);
    }
    if max_payload == 0 {
        return None;
    }
    let rate = target_rate.unwrap_or(max_payload).min(max_payload);
    if target_rate.is_some_and(|target| rate < target) {
        return None;
    }
    if rate == 0 {
        return None;
    }
    let wire = u64::try_from(
        (u128::from(rate) * u128::from(input.traffic.wire_bytes))
            .div_ceil(u128::from(input.traffic.payload_bytes)),
    )
    .ok()?;
    let wire128 = u128::from(wire);
    for (&parent, list) in children {
        let out_degree = u128::try_from(list.len()).ok()?;
        let egress_cost = wire128.checked_mul(out_degree)?;
        if egress_cost > u128::from(state.remaining_egress(prepared, parent)) {
            return None;
        }
        if parent != prepared.root
            && egress_cost > u128::from(state.remaining_relay(prepared, parent))
        {
            return None;
        }
    }
    for &participant in &participants {
        if wire > state.remaining_ingress(prepared, participant) {
            return None;
        }
    }
    for key in &keys {
        let edge_index = *prepared.edge_lookup.get(key)?;
        if wire > state.edge_remaining(&prepared.edges[edge_index]) {
            return None;
        }
    }
    for (&parent, list) in children {
        let out_degree = list.len() as u64;
        let egress_cost = wire.saturating_mul(out_degree);
        state.egress_used[parent] = state.egress_used[parent].saturating_add(egress_cost);
        if parent != prepared.root {
            state.relay_used[parent] = state.relay_used[parent].saturating_add(egress_cost);
        }
    }
    for &participant in &participants {
        state.ingress_used[participant] = state.ingress_used[participant].saturating_add(wire);
    }
    for key in &keys {
        let entry = state.edge_used.entry(*key).or_insert(0);
        *entry = entry.saturating_add(wire);
        state.used_keys.insert(*key);
    }
    state.remaining_demand = state.remaining_demand.saturating_sub(rate);
    state.trees_used += 1;
    Some(rate)
}

fn build_plan_tree(
    input: &MulticastInput,
    prepared: &PreparedInput<'_>,
    children: &TreeShape,
    rate_bps: u64,
) -> Option<MulticastTree> {
    let mut frame_limit = u16::MAX;
    let mut branches = BTreeMap::new();
    for (&parent, list) in children {
        if list.is_empty() {
            continue;
        }
        let parent_id = prepared.nodes[parent].input.id;
        let mut output = Vec::with_capacity(list.len());
        for &(child, transport) in list {
            let child_id = prepared.nodes[child].input.id;
            let edge_index = *prepared
                .edge_lookup
                .get(&AdjacencyKey::new(parent_id, child_id, transport))?;
            let edge = &prepared.edges[edge_index];
            frame_limit = frame_limit.min(edge.max_frame_bytes);
            output.push(MulticastChild {
                node: child_id,
                transport,
            });
        }
        branches.insert(parent_id, output);
    }
    if frame_limit == u16::MAX || frame_limit < input.traffic.required_frame_bytes {
        return None;
    }
    Some(MulticastTree {
        rate_bps,
        frame_limit_bytes: frame_limit,
        branches,
    })
}

type SelectionKey = (u64, u64, u32, usize, usize);

fn selection_key(metrics: &PlanMetrics, tree_count: usize) -> SelectionKey {
    (
        metrics.worst_delivery_ns,
        metrics.worst_spread_ns,
        metrics.max_utilization_ppm,
        metrics.adjacency_count,
        tree_count,
    )
}

fn build_candidate_plan(
    input: &MulticastInput,
    prepared: &PreparedInput<'_>,
    strategy: &Strategy,
    attempts: &mut usize,
    balanced_trees: Option<usize>,
) -> Result<MulticastPlan, PlanError> {
    let fanout_limit = usize::from(input.limits.max_fanout);
    let max_trees = balanced_trees.unwrap_or(usize::from(input.limits.max_trees));
    let mut state = ResourceState::new(input, prepared);
    let mut first_hop_uses: BTreeMap<usize, usize> = BTreeMap::new();
    let mut trees = Vec::new();
    while state.remaining_demand > 0
        && state.trees_used < max_trees
        && *attempts < MAX_CANDIDATE_TREES
    {
        let target_rate = balanced_trees.map(|_| {
            state
                .remaining_demand
                .div_ceil((max_trees - state.trees_used) as u64)
        });
        state.minimum_wire = match target_rate {
            Some(rate) => wire_rate(rate, &input.traffic)?,
            None => prepared.min_wire_per_payload,
        };
        let first_hops =
            first_hop_candidates(input, prepared, &state, &first_hop_uses, fanout_limit);
        if first_hops.is_empty() {
            return Err(PlanError::SearchExhausted);
        }
        let mut allocated = false;
        let coverage = compute_coverage(input, prepared, &state);
        for &(first_child, first_edge) in first_hops.iter().take(MAX_FIRST_HOPS_PER_SLOT) {
            if *attempts >= MAX_CANDIDATE_TREES {
                break;
            }
            *attempts += 1;
            let Some(mut shape) = build_tree(
                input,
                prepared,
                &state,
                &coverage,
                (first_child, first_edge),
                strategy,
            ) else {
                continue;
            };
            if order_children(input, prepared, &mut shape).is_none() {
                continue;
            }
            let Some(rate) = allocate_tree_rate(input, prepared, &mut state, &shape, target_rate)
            else {
                continue;
            };
            let Some(tree) = build_plan_tree(input, prepared, &shape, rate) else {
                // allocate_tree_rate already committed; this path only protects
                // against malformed frame metadata and must not leave partial state.
                return Err(PlanError::SearchExhausted);
            };
            trees.push(tree);
            *first_hop_uses.entry(first_child).or_insert(0) += 1;
            allocated = true;
            break;
        }
        if !allocated {
            return Err(PlanError::SearchExhausted);
        }
    }
    if state.remaining_demand != 0 {
        return Err(PlanError::SearchExhausted);
    }
    Ok(MulticastPlan {
        flow: input.flow.clone(),
        input_revision: input.input_revision,
        trees,
    })
}

/// 对一次只读快照生成有界、确定性的多树计划。
pub fn plan_multicast(input: &MulticastInput) -> Result<MulticastPlan, PlanError> {
    search(input, prepare_input(input, false)?)
}

/// 仅用于已按端点策略筛选的 UDP 隧道邻接。允许 IPv6 内层经 IPv4 传输，反之亦然。
/// 所有候选仍由同一独立校验器复核，流的源和组必须同族。
pub fn plan_udp_multicast(input: &MulticastInput) -> Result<MulticastPlan, PlanError> {
    search(input, prepare_input(input, true)?)
}

fn search(input: &MulticastInput, prepared: PreparedInput<'_>) -> Result<MulticastPlan, PlanError> {
    check_reachability(&prepared)?;
    check_capacity_prerequisites(input, &prepared)?;
    let mut best: Option<(SelectionKey, MulticastPlan)> = None;
    let mut deadline_failure: Option<(u64, NodeId, u64, u64)> = None;
    let mut spread_failure: Option<(u64, NodeId, u64, u64)> = None;
    let mut attempts = 0usize;
    let max_trees = usize::from(input.limits.max_trees);
    // Preserve the greedy strategies while trying an even split early. Remaining
    // tree counts and strategies share the same global candidate budget.
    let candidates = std::iter::once((0, None))
        .chain(std::iter::once((0, Some(max_trees))))
        .chain((1..MAX_SEARCH_ROUNDS).map(|round| (round, None)))
        .chain((1..max_trees).rev().map(|count| (0, Some(count))))
        .chain(
            (1..=max_trees)
                .rev()
                .flat_map(|count| (1..MAX_SEARCH_ROUNDS).map(move |round| (round, Some(count)))),
        );
    for (round, balanced_trees) in candidates {
        if attempts >= MAX_CANDIDATE_TREES {
            break;
        }
        let strategy = strategy_for_round(round);
        let plan = match build_candidate_plan(
            input,
            &prepared,
            &strategy,
            &mut attempts,
            balanced_trees,
        ) {
            Ok(plan) => plan,
            Err(_) => continue,
        };
        match validate_prepared_plan(&prepared, &plan) {
            Ok(metrics) => {
                let key = selection_key(&metrics, plan.trees.len());
                let better = best.as_ref().is_none_or(|(current, _)| key < *current);
                if better {
                    best = Some((key, plan));
                }
            }
            Err(PlanViolation::DeadlineExceeded {
                receiver,
                actual_ns,
                limit_ns,
            }) => {
                let entry = (actual_ns, receiver, actual_ns, limit_ns);
                if deadline_failure
                    .as_ref()
                    .is_none_or(|current| entry.0 < current.0)
                {
                    deadline_failure = Some(entry);
                }
            }
            Err(PlanViolation::SpreadExceeded {
                receiver,
                actual_ns,
                limit_ns,
            }) => {
                let entry = (actual_ns, receiver, actual_ns, limit_ns);
                if spread_failure
                    .as_ref()
                    .is_none_or(|current| entry.0 < current.0)
                {
                    spread_failure = Some(entry);
                }
            }
            Err(_) => {}
        }
    }
    if let Some((_, plan)) = best {
        return Ok(plan);
    }
    if let Some((_, receiver, actual_ns, limit_ns)) = deadline_failure {
        return Err(PlanError::DeadlineExceeded {
            receiver,
            actual_ns,
            limit_ns,
        });
    }
    if let Some((_, receiver, actual_ns, limit_ns)) = spread_failure {
        return Err(PlanError::SpreadExceeded {
            receiver,
            actual_ns,
            limit_ns,
        });
    }
    Err(PlanError::SearchExhausted)
}

/// 独立检查一份候选计划；不依赖规划算法产生的任何中间状态。
pub fn validate_multicast_plan(
    input: &MulticastInput,
    plan: &MulticastPlan,
) -> Result<PlanMetrics, PlanViolation> {
    let prepared = match prepare_input(input, false) {
        Ok(prepared) => prepared,
        Err(PlanError::InvalidInput(violation)) => {
            return Err(PlanViolation::InvalidInput(violation));
        }
        Err(error) => return Err(PlanViolation::Requirement(Box::new(error))),
    };
    validate_prepared_plan(&prepared, plan)
}

struct ParsedTree {
    rate_bps: u64,
    children: BTreeMap<NodeId, Vec<(NodeId, TransportKind)>>,
    keys: BTreeSet<AdjacencyKey>,
    arrivals: BTreeMap<NodeId, u64>,
}

fn parse_tree(
    prepared: &PreparedInput<'_>,
    tree_index: usize,
    tree: &MulticastTree,
) -> Result<ParsedTree, PlanViolation> {
    let input = prepared.input;
    if tree.rate_bps == 0 {
        return Err(PlanViolation::ZeroRate { tree: tree_index });
    }
    let root = input.flow.publisher;
    let fanout_limit = usize::from(input.limits.max_fanout);
    let depth_limit = usize::from(input.limits.max_depth);
    let mut children: BTreeMap<NodeId, Vec<(NodeId, TransportKind)>> = BTreeMap::new();
    let mut parents: BTreeMap<NodeId, NodeId> = BTreeMap::new();
    let mut keys = BTreeSet::new();
    let mut participants = BTreeSet::new();
    participants.insert(root);
    let mut frame_limit = u16::MAX;
    for (&parent, list) in &tree.branches {
        let Some(&parent_index) = prepared.node_index.get(&parent) else {
            return Err(PlanViolation::UnknownNode {
                tree: tree_index,
                node: parent,
            });
        };
        if list.is_empty() {
            return Err(PlanViolation::EmptyBranch {
                tree: tree_index,
                parent,
            });
        }
        if list.len() > fanout_limit {
            return Err(PlanViolation::FanoutExceeded {
                tree: tree_index,
                node: parent,
                count: list.len(),
                limit: fanout_limit,
            });
        }
        for child in list {
            let Some(&child_index) = prepared.node_index.get(&child.node) else {
                return Err(PlanViolation::UnknownNode {
                    tree: tree_index,
                    node: child.node,
                });
            };
            if child.node == root {
                return Err(PlanViolation::RootHasParent { tree: tree_index });
            }
            if child.node == parent {
                return Err(PlanViolation::SelfParent {
                    tree: tree_index,
                    node: parent,
                });
            }
            if parents.contains_key(&child.node) {
                return Err(PlanViolation::DuplicateParent {
                    tree: tree_index,
                    node: child.node,
                });
            }
            let key = AdjacencyKey::new(parent, child.node, child.transport);
            let Some(&edge_index) = prepared.edge_lookup.get(&key) else {
                return Err(PlanViolation::MissingEdge {
                    tree: tree_index,
                    parent,
                    child: child.node,
                    transport: child.transport,
                });
            };
            let edge = &prepared.edges[edge_index];
            if !edge.family_ok
                || edge.expires_at_ms <= input.now_ms
                || edge.capacity_bps == 0
                || !prepared.nodes[parent_index].live
                || !prepared.nodes[child_index].live
            {
                return Err(PlanViolation::EdgeUnavailable {
                    tree: tree_index,
                    parent,
                    child: child.node,
                    transport: child.transport,
                });
            }
            if edge.max_frame_bytes < input.traffic.required_frame_bytes {
                return Err(PlanViolation::EdgeFrameTooSmall {
                    tree: tree_index,
                    parent,
                    child: child.node,
                    transport: child.transport,
                    frame_bytes: edge.max_frame_bytes,
                    required: input.traffic.required_frame_bytes,
                });
            }
            if !keys.insert(key) {
                return Err(PlanViolation::DuplicateTreeEdge {
                    tree: tree_index,
                    parent,
                    child: child.node,
                });
            }
            frame_limit = frame_limit.min(edge.max_frame_bytes);
            parents.insert(child.node, parent);
            participants.insert(child.node);
            children
                .entry(parent)
                .or_default()
                .push((child.node, child.transport));
        }
    }
    if children.is_empty() {
        let missing = prepared
            .remote_receivers
            .iter()
            .next()
            .copied()
            .unwrap_or(root);
        return Err(PlanViolation::MissingReceiver {
            tree: tree_index,
            node: missing,
        });
    }
    if tree.frame_limit_bytes != frame_limit {
        return Err(PlanViolation::FrameLimitMismatch {
            tree: tree_index,
            expected: frame_limit,
            actual: tree.frame_limit_bytes,
        });
    }
    if frame_limit < input.traffic.required_frame_bytes {
        return Err(PlanViolation::FrameTooSmall {
            tree: tree_index,
            frame_limit,
            required: input.traffic.required_frame_bytes,
        });
    }
    // 从根遍历，检查连通性、唯一父节点、深度、叶子和角色。
    let mut arrivals = BTreeMap::new();
    let mut depths = BTreeMap::new();
    let mut visited = BTreeSet::new();
    arrivals.insert(root, 0u64);
    depths.insert(root, 0usize);
    visited.insert(root);
    let mut queue = VecDeque::from([root]);
    while let Some(parent) = queue.pop_front() {
        let parent_depth = *depths.get(&parent).unwrap_or(&0);
        if let Some(list) = children.get(&parent) {
            for &(child, _) in list {
                if visited.contains(&child) {
                    return Err(PlanViolation::CycleOrDisconnected {
                        tree: tree_index,
                        node: child,
                    });
                }
                let child_depth = parent_depth + 1;
                if child_depth > depth_limit {
                    return Err(PlanViolation::DepthExceeded {
                        tree: tree_index,
                        node: child,
                        depth: child_depth,
                        limit: depth_limit,
                    });
                }
                depths.insert(child, child_depth);
                visited.insert(child);
                queue.push_back(child);
            }
        }
    }
    for node in &participants {
        if !visited.contains(node) {
            return Err(PlanViolation::CycleOrDisconnected {
                tree: tree_index,
                node: *node,
            });
        }
    }
    for receiver in &prepared.remote_receivers {
        if !visited.contains(receiver) {
            return Err(PlanViolation::MissingReceiver {
                tree: tree_index,
                node: *receiver,
            });
        }
    }
    for &node in &visited {
        let index = prepared.node_index[&node];
        let prepared_node = &prepared.nodes[index];
        if !prepared_node.live {
            return Err(PlanViolation::NodeUnavailable {
                tree: tree_index,
                node,
            });
        }
        let has_children = children.get(&node).is_some_and(|list| !list.is_empty());
        if node != root {
            let is_receiver = prepared_node.is_remote_receiver;
            let is_relay = input.authorization.relays.contains(&node);
            if !is_receiver && !is_relay {
                return Err(PlanViolation::ParticipantUnauthorized {
                    tree: tree_index,
                    node,
                });
            }
            if has_children && !is_relay {
                return Err(PlanViolation::RelayUnauthorized {
                    tree: tree_index,
                    node,
                });
            }
            if !has_children && !is_receiver {
                return Err(PlanViolation::NonReceiverLeaf {
                    tree: tree_index,
                    node,
                });
            }
        }
    }
    // 按父节点子列表顺序估算单数据报在本树内的到达时间。
    let mut arrival_queue = VecDeque::from([root]);
    while let Some(parent) = arrival_queue.pop_front() {
        let Some(list) = children.get(&parent) else {
            continue;
        };
        let parent_arrival = *arrivals.get(&parent).unwrap_or(&0);
        let parent_node = prepared.nodes[prepared.node_index[&parent]].input;
        let service = node_service_ns(parent_node, &input.traffic).ok_or(
            PlanViolation::NodeEgressExceeded {
                node: parent,
                used: u128::from(tree.rate_bps),
                capacity: 0,
            },
        )?;
        let mut next_free = parent_arrival;
        for &(child, transport) in list {
            next_free = next_free
                .checked_add(service)
                .ok_or(PlanViolation::ArithmeticOverflow)?;
            let key = AdjacencyKey::new(parent, child, transport);
            let edge_index = *prepared
                .edge_lookup
                .get(&key)
                .ok_or(PlanViolation::MissingEdge {
                    tree: tree_index,
                    parent,
                    child,
                    transport,
                })?;
            let arrival = next_free
                .checked_add(prepared.edges[edge_index].latency_ns)
                .ok_or(PlanViolation::ArithmeticOverflow)?;
            arrivals.insert(child, arrival);
            arrival_queue.push_back(child);
        }
    }
    Ok(ParsedTree {
        rate_bps: tree.rate_bps,
        children,
        keys,
        arrivals,
    })
}

fn validate_prepared_plan(
    prepared: &PreparedInput<'_>,
    plan: &MulticastPlan,
) -> Result<PlanMetrics, PlanViolation> {
    let input = prepared.input;
    if plan.flow != input.flow {
        return Err(PlanViolation::FlowMismatch);
    }
    if plan.input_revision != input.input_revision {
        return Err(PlanViolation::InputRevisionMismatch);
    }
    let max_trees = usize::from(input.limits.max_trees);
    if plan.trees.len() > max_trees {
        return Err(PlanViolation::TooManyTrees {
            count: plan.trees.len(),
            limit: max_trees,
        });
    }
    if plan.trees.is_empty() {
        return Err(PlanViolation::NoTrees);
    }
    let mut parsed = Vec::with_capacity(plan.trees.len());
    for (index, tree) in plan.trees.iter().enumerate() {
        parsed.push(parse_tree(prepared, index, tree)?);
    }
    let mut rate_sum = 0u128;
    let mut tree_wire = Vec::with_capacity(parsed.len());
    for tree in &parsed {
        rate_sum += u128::from(tree.rate_bps);
        let wire = wire_rate(tree.rate_bps, &input.traffic)
            .map_err(|_| PlanViolation::ArithmeticOverflow)?;
        tree_wire.push(u128::from(wire));
    }
    if rate_sum != u128::from(input.demand_bps) {
        return Err(PlanViolation::RateSumMismatch {
            expected: input.demand_bps,
            actual: rate_sum,
        });
    }
    let root = prepared.root;
    let mut egress_used = vec![0u128; prepared.nodes.len()];
    let mut relay_used = vec![0u128; prepared.nodes.len()];
    let mut ingress_used = vec![0u128; prepared.nodes.len()];
    let mut edge_used: BTreeMap<AdjacencyKey, u128> = BTreeMap::new();
    let mut used_keys = input.occupied_adjacencies.clone();
    for (tree_index, tree) in parsed.iter().enumerate() {
        let wire = tree_wire[tree_index];
        for (&parent_id, list) in &tree.children {
            let parent = prepared.node_index[&parent_id];
            let copies = wire
                .checked_mul(list.len() as u128)
                .ok_or(PlanViolation::ArithmeticOverflow)?;
            egress_used[parent] = egress_used[parent]
                .checked_add(copies)
                .ok_or(PlanViolation::ArithmeticOverflow)?;
            if parent != root {
                relay_used[parent] = relay_used[parent]
                    .checked_add(copies)
                    .ok_or(PlanViolation::ArithmeticOverflow)?;
            }
        }
        let mut seen_children = BTreeSet::new();
        for list in tree.children.values() {
            for &(child, _) in list {
                if !seen_children.insert(child) {
                    return Err(PlanViolation::DuplicateParent {
                        tree: tree_index,
                        node: child,
                    });
                }
                let index = prepared.node_index[&child];
                ingress_used[index] = ingress_used[index]
                    .checked_add(wire)
                    .ok_or(PlanViolation::ArithmeticOverflow)?;
            }
        }
        for &key in &tree.keys {
            let entry = edge_used.entry(key).or_insert(0);
            *entry = entry
                .checked_add(wire)
                .ok_or(PlanViolation::ArithmeticOverflow)?;
            used_keys.insert(key);
        }
    }
    if used_keys.len() > input.limits.max_distinct_adjacencies {
        return Err(PlanViolation::AdjacencyLimitExceeded {
            used: used_keys.len(),
            limit: input.limits.max_distinct_adjacencies,
        });
    }
    let mut max_utilization_ppm = 0u128;
    let consider_utilization =
        |used: u128, capacity: u64, out: &mut u128| -> Result<(), PlanViolation> {
            if used == 0 {
                return Ok(());
            }
            if capacity == 0 {
                return Err(PlanViolation::ArithmeticOverflow);
            }
            let ppm = used
                .checked_mul(1_000_000)
                .ok_or(PlanViolation::ArithmeticOverflow)?
                .div_ceil(u128::from(capacity));
            *out = (*out).max(ppm);
            Ok(())
        };
    for (index, node) in prepared.nodes.iter().enumerate() {
        let id = node.input.id;
        if egress_used[index] > u128::from(node.input.egress_bps) {
            return Err(PlanViolation::NodeEgressExceeded {
                node: id,
                used: egress_used[index],
                capacity: node.input.egress_bps,
            });
        }
        if relay_used[index] > u128::from(node.input.relay_bps) {
            return Err(PlanViolation::NodeRelayExceeded {
                node: id,
                used: relay_used[index],
                capacity: node.input.relay_bps,
            });
        }
        if ingress_used[index] > u128::from(node.input.ingress_bps) {
            return Err(PlanViolation::NodeIngressExceeded {
                node: id,
                used: ingress_used[index],
                capacity: node.input.ingress_bps,
            });
        }
        consider_utilization(
            egress_used[index],
            node.input.egress_bps,
            &mut max_utilization_ppm,
        )?;
        if index != root {
            consider_utilization(
                relay_used[index],
                node.input.relay_bps,
                &mut max_utilization_ppm,
            )?;
            consider_utilization(
                ingress_used[index],
                node.input.ingress_bps,
                &mut max_utilization_ppm,
            )?;
        }
        if egress_used[index] > 0 && index != root && node.input.relay_bps == 0 {
            return Err(PlanViolation::NodeRelayExceeded {
                node: id,
                used: relay_used[index],
                capacity: node.input.relay_bps,
            });
        }
    }
    for (&key, &used) in &edge_used {
        let edge_index = *prepared
            .edge_lookup
            .get(&key)
            .ok_or(PlanViolation::MissingEdge {
                tree: 0,
                parent: key.a,
                child: key.b,
                transport: key.transport,
            })?;
        let edge = &prepared.edges[edge_index];
        if used > u128::from(edge.capacity_bps) {
            return Err(PlanViolation::EdgeCapacityExceeded {
                key,
                used,
                capacity: edge.capacity_bps,
            });
        }
        consider_utilization(used, edge.capacity_bps, &mut max_utilization_ppm)?;
    }
    if !used_keys.is_empty() && input.limits.max_distinct_adjacencies > 0 {
        let ppm = (u128::try_from(used_keys.len()).unwrap_or(u128::MAX) * 1_000_000)
            .div_ceil(u128::try_from(input.limits.max_distinct_adjacencies).unwrap_or(1));
        max_utilization_ppm = max_utilization_ppm.max(ppm);
    }
    let mut receivers = Vec::with_capacity(prepared.remote_count);
    let mut worst_delivery_ns = 0u64;
    let mut worst_spread_ns = 0u64;
    for receiver in &prepared.remote_receivers {
        let mut earliest = u64::MAX;
        let mut latest = 0u64;
        for tree in &parsed {
            let arrival = *tree
                .arrivals
                .get(receiver)
                .ok_or(PlanViolation::MissingReceiver {
                    tree: 0,
                    node: *receiver,
                })?;
            earliest = earliest.min(arrival);
            latest = latest.max(arrival);
        }
        let spread = latest.saturating_sub(earliest);
        if let Some(deadline_ms) = input.limits.deadline_ms {
            let limit_ns = deadline_ms
                .checked_mul(1_000_000)
                .ok_or(PlanViolation::ArithmeticOverflow)?;
            if latest > limit_ns {
                return Err(PlanViolation::DeadlineExceeded {
                    receiver: *receiver,
                    actual_ns: latest,
                    limit_ns,
                });
            }
        }
        if let Some(spread_ms) = input.limits.max_spread_ms {
            let limit_ns = spread_ms
                .checked_mul(1_000_000)
                .ok_or(PlanViolation::ArithmeticOverflow)?;
            if spread > limit_ns {
                return Err(PlanViolation::SpreadExceeded {
                    receiver: *receiver,
                    actual_ns: spread,
                    limit_ns,
                });
            }
        }
        worst_delivery_ns = worst_delivery_ns.max(latest);
        worst_spread_ns = worst_spread_ns.max(spread);
        receivers.push(ReceiverTiming {
            node: *receiver,
            earliest_ns: earliest,
            latest_ns: latest,
            spread_ns: spread,
        });
    }
    let max_utilization_ppm = u32::try_from(max_utilization_ppm).unwrap_or(u32::MAX);
    Ok(PlanMetrics {
        receivers,
        worst_delivery_ns,
        worst_spread_ns,
        max_utilization_ppm,
        adjacency_count: used_keys.len(),
    })
}
