/**
 * 管理 RPC 返回值的 TS 形状，字段名与 docs/management-api.md 中的 JSON 一致。
 * 所有十六进制标识符都是小写十六进制字符串；秒与序号是规范十进制字符串。
 */

export type Hex32 = string
export type Hex16 = string
export type Hex6 = string
export type Decimal = string

export interface Head {
  seq: Decimal
  commit_id: Hex32
}

export interface PageView {
  network: Hex6
  epoch: Decimal
  head_seq: Decimal
  head_id: Hex32
  digest: Hex32
  observed_at?: Decimal
  /** 仅 `management.commits`：本机保留的第一条 seq。`> 1` 表示日志已被压缩。 */
  retained_from?: Decimal
}

export interface Page<T> {
  items: T[]
  next_cursor: string | null
  view: PageView | null
}
export interface ServiceDefinitionRecord {
  object_id: Hex32
  service: Hex16
  namespace: Hex16
  virtual_port: number
  delegates: Array<{ node: Hex32; port: number }>
}
export interface ServiceDefinitionInput {
  namespace: Hex16
  virtual_port: number
  delegates: Array<{ node: Hex32; port: number }>
  expires: Decimal
}
export interface ServiceInstanceInput {
  service: Hex16
  id: Hex16
  definition: Hex32
  target: Hex32
  target_port: number
  weight: 1
}
export interface ServiceCandidate { node: Hex32; port: number; definition: Hex32; instance: Hex32 }
export interface ServiceReceipt { object_id: Hex32; state: 'committed' }


export interface ConnectivitySummary {
  [field: string]: unknown
}

/**
 * `node.status.management.capacity`：与写入闸门 `State::admits` 同源的四个字节数。
 * `material_used` 是闸门用的估算值（每条 op 恒记一行 fact，替换主体后会高估、不会低估），
 * `image_used` 精确。`ops` 是已提交 op 数。
 */
export interface ManagementCapacity {
  ops: number
  material_used: number
  material_limit: number
  image_used: number
  image_limit: number
}

/**
 * `node.status.management`：本机管理面的容量与终态。
 *
 * 这块不走 `authorized()`，所以管理面冻结后仍能读到——横幅正是靠它在
 * `management.head` 已拒绝时判断原因。
 */
export interface ManagementStatus {
  enabled: boolean
  ready: boolean
  /** `ok` 正常；`busy` 瞬时；其余都是终态，见 [`REASON_TEXT`](../lib/capacity.ts)。 */
  unavailable_reason: 'ok' | 'busy' | 'capacity' | 'fork' | 'corrupt' | 'disabled'
  /** 未启用管理面时为 null。 */
  capacity: ManagementCapacity | null
}

interface KernelRole {
  requested?: 'auto' | 'kernel' | 'userspace' | null
  fallback_reason?: string | null
  enabled: boolean
  active: boolean
}

export interface PeeringPurposeStatus {
  approved: boolean
  state: string
  reason?: string | null
  version: Decimal
  expires: Decimal
  rules: number
}

export interface PeeringDhtFamilyStatus {
  socket?: number | null
  source?: string | null
  local?: string | null
  state: string
  effective_mode: string
  blocked_reason?: string | null
  bootstrap_ready: boolean
  has_announce_proof: boolean
  retry_in_ms?: number | null
  last_lookup_error?: string | null
  last_lookup_age_ms?: number | null
  lookup_results: number
  last_announce_error?: string | null
  last_announce_age_ms?: number | null
  announced_external?: string | null
  announce_renewals: number
}

export interface PeeringDhtStatus {
  configured_mode: string
  local_mode: string
  effective_mode: string
  blocked_reason?: string | null
  ipv4: PeeringDhtFamilyStatus
  ipv6: PeeringDhtFamilyStatus
  partial: boolean
  fixed_endpoints: number
  dht_candidates: number
  service_candidates: number
  confirmed_candidates: number
}

export interface PeeringRelationStatus {
  relation: Hex32
  remote_network: Hex6
  remote_root: Hex32
  generation: Decimal
  active: boolean
  expires: Decimal
  discovery: PeeringPurposeStatus
  access: PeeringPurposeStatus
  relay: PeeringPurposeStatus
  resources: PeeringPurposeStatus
  dht: PeeringDhtStatus
  member_sessions: number
  relation_sessions?: number
  privacy_member_sessions?: number
  forward_routes?: number
  ready_paths?: number
  active_flows?: number
  remote_members?: number
  peer_candidates?: number
  has_directory?: boolean
  local_member_credential?: boolean
  peer_access_credentials?: number
  selected_path: boolean
  forwarded_frames: number
  forwarded_bytes: number
  target_delivered?: Decimal | null
  missing: string[]
}

export interface NodeStatus {
  kernel_endpoint?: KernelRole
  kernel_relay?: KernelRole
  kernel_dataplane?: {
    mode?: string
    active?: boolean
    active_endpoints?: number
    error?: string
    counters?: Record<string, number>
  } | null
  peering?: { configured: boolean; relations?: PeeringRelationStatus[] }
  node_id: Hex32
  network_id: Hex6
  alias: string | null
  ready: boolean
  management_ready: boolean
  business_materialized: boolean
  /** 本机管理面的容量与终态；旧节点没有这个字段，按缺失处理。 */
  management?: ManagementStatus
  head: Head | null
  node_ipv4: string | null
  node_ipv6: string | null
  bind: string[]
  connectivity_summary: ConnectivitySummary
}

export interface DhtFamilyStatus {
  source: string | null
  local: string | null
  generation: number
  state: string
  retry_ms: number | null
  sequence: number
  hints_count: number
  error: string | null
  announce_error: string | null
  last_attempt: string | null
  last_published: string | null
  querying: boolean
  announce_retry_ms: number | null
  permit_ms: number | null
}

export interface DiscoveryView {
  enabled: boolean
  feature_available?: boolean
  read_only?: boolean | null
  cleanup_pending?: boolean
  ipv4?: DhtFamilyStatus | null
  ipv6?: DhtFamilyStatus | null
  partial?: boolean
  announce_enabled?: boolean
  sequence?: number | null
  generation?: number | null
  hints_count?: number | null
  last_error?: string | null
  last_announce_error?: string | null
}

export interface MappingFact {
  socket: number
  local: string
  external: string
  generation: number
  observed_at: number
  expires_at: number
  public_reachability_proven: boolean
}

/** `connectivity.status.mapping_samples[]`，一条 STUN 或 bootstrap 反射样本。 */
export interface MappingSample {
  socket: number
  generation: number
  local: string
  state: string
  distinct_target_ips: number
  distinct_target_endpoints: number
  samples: Array<{
    source: string
    observer: Hex32 | null
    target: string
    external: string
    observed_at: number
    expires_at: number
  }>
}

export interface PunchCandidate {
  address: string
  socket: number
  generation: number
  proved: boolean
}

export interface PunchStatus {
  peer: Hex32
  generation: number
  transaction: string
  announcement: number | null
  candidates: PunchCandidate[]
  state: string
  reason: string
  sent: number
  received: number
  deadline_ms: number
}

export interface StunObservation {
  socket: number
  generation: number
  local: string
  server: string
  external: string
  observed_at: number
  expires_at: number
}

export interface ConnectivityStatus {
  dht: DiscoveryView
  mapping: MappingFact | null
  mapping_samples: MappingSample[]
  punch: PunchStatus[]
  punch_announcement_rejections: number
  direct_probe_events: DirectProbeEvent[]
  stun: StunObservation[]
}

/**
 * `connectivity.status.direct_probe_events[]`，与 `autonomy::DirectProbeEvent` 一致。
 * `at_ms` 是节点自己的单调毫秒，不是墙上时钟；`verified` 只表示信封校验通过。
 */
export interface DirectProbeEvent {
  peer: Hex32
  message_id: string
  phase: number
  socket: number
  at_ms: number
  stage: string
  verified: boolean
  error: string | null
}

export interface HistogramSnapshot {
  buckets: number[]
  count: number
  sum_us: number
}

export interface TransportSnapshot {
  tx_packets: number
  tx_bytes: number
  rx_packets: number
  rx_bytes: number
}

export interface StatisticsSnapshot {
  enabled: boolean
  event_time: number
  monotonic_ms: number
  counters: number[]
  gauges: number[]
  drops: number[]
  mapping_failures: number[]
  lookup_results: number[]
  claims: number[]
  histograms: HistogramSnapshot[]
  transports: TransportSnapshot[]
}

export interface StatisticsView {
  mode: string
  snapshot: StatisticsSnapshot
  counter_names: string[]
  gauge_names: string[]
  histogram_bounds_us: number[]
  transport_order: string[]
}

export type PathKind = 'direct' | 'relay'

export interface PathRecord {
  path: Hex32
  peer: Hex32
  next_hop: Hex32
  kind: PathKind
  transport: string
  scheduler_mode: string | null
  local: string
  remote: string
  rule_origin: string | null
  route_constraint: string | null
  family_constraint: string
  outer_family: string
  fallback_reason: string | null
  generation: number
  expires_at_ms: number
  rtt_us: number | null
}

export interface NeighborRecord {
  node: Hex32
  alias: string | null
  node_ipv4: string | null
  node_ipv6: string | null
  endpoints: string[]
  neighbor: boolean
  active_paths: PathRecord[]
}

export interface ObservabilityNode {
  node_id: Hex32
  network: Hex6
  epoch: Decimal | null
  head_seq: Decimal | null
  head_id: Hex32 | null
  digest: Hex32 | null
  ready: boolean | null
  business_materialized: boolean | null
  source: 'local' | 'local_governance'
  member?: MemberRecord
}

export interface TopologyNodeItem {
  kind: 'node'
  node: Hex32
  relay: boolean
}

export interface TopologyLinkItem {
  kind: 'link'
  a: Hex32
  b: Hex32
  transport: string
}

export interface TopologyRouteItem {
  kind: 'route'
  peer: Hex32
  next: Hex32
}

export type TopologyItem = TopologyNodeItem | TopologyLinkItem | TopologyRouteItem

export interface MemberRecord {
  node: Hex32
  /** `node_resource(node)`，ACL 规则的 `resource` 就用它。 */
  resource: Hex16
  /**
   * 恒为 `null`：成员声明只存 NodeID，而 NodeID 是公钥的单向散列，
   * 从它推不出 `principal_id(公钥)`。字段存在是为形状稳定。
   */
  principal: Hex32 | null
  expires: Decimal
  relay: boolean
  data: boolean
  op: Hex32
}

export interface AclRule {
  kind: 'node' | 'packet'
  rule: Hex16
  subject: Hex32
  resource: Hex16
  effect: string
  valid_until: Decimal
  op: Hex32
}

export type AclVerdict = 'allow' | 'deny' | 'absent'

export interface AclEvaluateResult {
  head: Head
  verdict: AclVerdict
}

export interface IpamPool {
  pool: Hex16
  realm: Hex16
  address: string
  prefix_len: number
  kind: string
  lease_secs: number
  op: Hex32
}

export interface IpamClaim {
  claim: Hex32
  realm: Hex16
  pool: Hex16
  node: Hex32
  address: string
  kind: string
  generation: Decimal
  valid_until: Decimal
  op: Hex32
}

export interface IpamAddress {
  claim: Hex32
  node: Hex32
  pool: Hex16
  address: string
  kind: string
  phase: string
  valid_until: Decimal
  proof: Hex32
}

/** 节点级访客地址声明与本机 IPAM 阶段；仅 ALLOCATE_ADDRESSES 管理员可读。 */
export interface GuestAddressStatusRecord {
  claim: Hex32
  realm: Hex16
  pool: Hex16
  guest_public: Hex32
  guest_address: string | null
  generation: Decimal
  valid_until: Decimal
  op: Hex32
  phase: string | null
  effective_address: string | null
  expired: boolean
}

export interface GuestAddressPreparation {
  state: 'active' | 'pending'
}

export interface ActionDto {
  type: string
  [field: string]: unknown
}

export interface CommitOp {
  claims: {
    network: Hex6
    epoch: Decimal
    parents: Hex32[]
  }
  author_public: Hex32
  action: ActionDto
  signature: string
}

export interface ManagementCommit {
  op: CommitOp
  seq: Decimal
  previous: Hex32
  committed_at: Decimal
  signature: string
  commit_id: Hex32
}

export interface CapabilityGrant {
  grant: Hex32
  subject: Hex32
  mask: number
  scope: { kind: 'network' } | { kind: 'resource'; resource_id: Hex16 }
  not_before: Decimal
  expires: Decimal
  revoked_by: Hex32 | null
  active: boolean
}

/** `management.self`：调用方自己的身份与授权，不含其他主体。 */
export interface ManagementSelfGrant {
  grant: Hex32
  mask: number
  scope: { kind: 'network' } | { kind: 'resource'; resource_id: Hex16 }
  not_before: Decimal
  expires: Decimal
  revoked_by: Hex32 | null
  active: boolean
}

export interface ManagementSelf {
  public: Hex32
  /** BLAKE3("mesh-principal-v1\0" ‖ public)，管理授权的真正主体。 */
  principal: Hex32
  /** 该密钥是否就是管理根。 */
  root: boolean
  /** 本机节点是否持有根签名密钥；与 `root` 是两件事。 */
  local_root: boolean
  next_author_seq: Decimal
  grants: ManagementSelfGrant[]
}

export interface AuditRecord {
  seq: Decimal
  wall: Decimal
  principal: Hex32
  method: string
  outcome: string
  attempt: Decimal | null
  reason: string | null
}

export interface ConfigEffective {
  durable: boolean
  source_changed: boolean
  state: 'active' | 'applying' | 'degraded'
}

export interface ConfigView {
  generation: Decimal
  source_format: 'toml'
  config: Record<string, unknown>
  effective: ConfigEffective
  head: Head | null
}

export interface ConfigValidateResult {
  valid: boolean
  changes: string[]
  warnings: string[]
}

export interface ConfigReloadResult {
  reload_id: string
  generation: Decimal
  changes: string[]
  durable: boolean
  state: string
  effective?: ConfigEffective
  error?: string
}

/**
 * `observability.routing` 的 `items[0].routing`，字段与 `runtime::routing_view` 一致。
 * 全部可选：后端版本不同或缺字段时前端显示 `—`，不推导默认值。
 */
export interface RoutingCandidate {
  prefix?: string
  group?: string
  advertiser?: Hex32
  mode?: string
  metric?: number
  masquerade?: boolean
  sequence?: number
  status?: string
  standbys?: string[]
}

export interface RoutingConflict {
  prefix?: string
  groups?: string[]
}

export interface RoutingExpiry {
  prefix?: string
  group?: string
  advertiser?: Hex32
  expires?: number
}

export interface RoutingObservation {
  version?: number
  materialized?: number
  now_ms?: number
  exit_node?: Hex32 | null
  exit_allow_lan?: boolean
  blocked_prefixes?: string[]
  candidates?: RoutingCandidate[]
  routes?: RoutingCandidate[]
  conflicts?: RoutingConflict[]
  expiries?: RoutingExpiry[]
  withdrawn?: number
  refused?: Record<string, number>
}

export interface TicketInspect {
  subject: Hex32
  network: Hex6
  revision: Decimal
  valid_from: Decimal
  expires: Decimal
  revoked: boolean
  verified: boolean
}

export interface PrepareOpParams {
  claims: {
    network: Hex6
    epoch: Decimal
    author_seq: Decimal
    issued: Decimal
    expires: Decimal
    capability_proof: Hex32
    parents: Hex32[]
  }
  author_public: Hex32
  action: ActionDto
}

export interface PrepareOpResult {
  signing_input_base64: string
  prepare_token: string
  expires_at: Decimal
}

/** `apiary.sign_op`：用 apiary 组可读的 admin 私钥签管理 op 的签名输入。 */
export interface SignOpResult {
  signature: string
  public: Hex32
}

/** 一个已签名的完整 op；`management.submit_op` 的 `op` 字段就是它。 */
export interface SignedOp {
  claims: PrepareOpParams['claims']
  author_public: Hex32
  action: ActionDto
  signature: string
}

/** `management.op_status` 的结果；`commit` 在排队时为空。 */
export interface OpStatus {
  op_id: Hex32
  state: 'queued' | 'committed' | 'unknown'
  committed: boolean
  commit: { seq: Decimal; commit_id: Hex32 } | null
  materialized: boolean
  business_materialized: boolean
  head: Head
}

/** `members.add` / `members.remove` / `management.submit_op` 的受理回执。 */
export interface SubmitReceipt {
  op_id: Hex32
  state: string
  committed: boolean
}

export interface TicketClaims {
  network: Hex6
  subject: Hex32
  revision: Decimal
  valid_from: Decimal
  expires: Decimal
  relay?: boolean
  data?: boolean
}

export interface TicketIssueResult {
  ticket: string
  ticket_sha256: string
  revision: Decimal
  state: string
}
