import { invoke } from './bridge'
import type {
  AclEvaluateResult,
  AclRule,
  AuditRecord,
  CapabilityGrant,
  ConfigReloadResult,
  ConfigValidateResult,
  ConfigView,
  ConnectivityStatus,
  Head,
  IpamAddress,
  IpamClaim,
  IpamPool,
  ManagementCommit,
  MemberRecord,
  NeighborRecord,
  NodeStatus,
  ObservabilityNode,
  ManagementSelf,
  Page,
  PathRecord,
  PrepareOpParams,
  PrepareOpResult,
  RoutingObservation,
  StatisticsView,
  TicketClaims,
  TicketInspect,
  TicketIssueResult,
  TopologyItem,
  UnitStartResult,
  UnitState,
} from './types'

/**
 * 幂等键：16–128 个可打印 ASCII 字节，与服务端 `valid_request_key` 同一规则。
 * 随机 UUID 是 36 个十六进制与连字符，恒在区间内。
 */
export function newIdempotencyKey(): string {
  if (typeof crypto.randomUUID === 'function') {
    return crypto.randomUUID()
  }
  // 浏览器兜底：16 字节随机数转 hex，得到一个 32 字符的可打印键。
  const bytes = new Uint8Array(16)
  crypto.getRandomValues(bytes)
  return Array.from(bytes, (byte) => byte.toString(16).padStart(2, '0')).join('')
}

function paged<T>(method: string, limit = 100) {
  return async (cursor?: string | null): Promise<Page<T>> =>
    invoke<Page<T>>(method, cursor ? { limit, cursor } : { limit })
}

/**
 * 管理 RPC 的薄封装。方法名与 docs/management-api.md 一致，返回未包装的 result。
 * 写操作不在这里内置签名：桥的实现负责带上管理员身份。
 */
export const api = {
  nodeStatus: () => invoke<NodeStatus>('node.status'),
  managementHead: () => invoke<Head & { network: string; epoch: string }>('management.head'),
  connectivityStatus: () => invoke<ConnectivityStatus>('connectivity.status'),
  statistics: () => invoke<StatisticsView>('observability.statistics'),
  paths: paged<PathRecord>('observability.paths'),
  neighbors: paged<NeighborRecord>('observability.neighbors'),
  observabilityNodes: paged<ObservabilityNode>('observability.nodes'),
  topology: paged<TopologyItem>('observability.topology'),
  members: paged<MemberRecord>('members.list'),
  memberGet: (node: string) =>
    invoke<{ head: Head; member: MemberRecord }>('members.get', { node }),
  aclRules: paged<AclRule>('acl.rules'),
  aclEvaluate: (subject: string, resource: string) =>
    invoke<AclEvaluateResult>('acl.evaluate', { subject, resource }),
  ipamPools: paged<IpamPool>('ipam.pools'),
  ipamClaims: paged<IpamClaim>('ipam.claims'),
  ipamAddresses: paged<IpamAddress>('ipam.addresses'),
  commits: paged<ManagementCommit>('management.commits'),
  capabilities: paged<CapabilityGrant>('management.capabilities'),
  audit: async (cursor?: string | null): Promise<Page<AuditRecord>> =>
    invoke<Page<AuditRecord>>('audit.list', cursor ? { limit: 100, cursor } : { limit: 100 }),
  configGet: () => invoke<ConfigView>('config.get'),
  addMember: (signedOp: unknown, idempotencyKey = newIdempotencyKey()) =>
    invoke<{ op_id: string; state: string; committed: boolean }>(
      'members.add',
      { signed_op: signedOp },
      idempotencyKey,
    ),
  configValidate: (baseGeneration: string, patch: Record<string, unknown>) =>
    invoke<ConfigValidateResult>('config.validate', { base_generation: baseGeneration, patch }),
  configReload: (baseGeneration: string, patch: Record<string, unknown>, durable: boolean) =>
    invoke<ConfigReloadResult>('config.reload', {
      base_generation: baseGeneration,
      patch,
      durable,
    }),
  disconnectPeer: (peer: string) => invoke<{ peer: string; state: string }>('node.disconnect', { peer }),
  prepareOp: (params: PrepareOpParams) =>
    invoke<PrepareOpResult>('management.prepare_op', params),
  /** 本机管理员身份与自身授权；不需要参数，服务端只回调用方自己的数据。 */
  managementSelf: () => invoke<ManagementSelf>('management.self'),
  /** 提交一个已签名治理 op；服务端强制要求幂等键。 */
  submitOp: (op: unknown, prepareToken?: string, idempotencyKey = newIdempotencyKey()) =>
    invoke<{ op_id: string; state: string; committed: boolean }>(
      'management.submit_op',
      prepareToken ? { op, prepare_token: prepareToken } : { op },
      idempotencyKey,
    ),
  rotateDhtSecret: () => invoke<{ state: string; overlap_ms: number }>('connectivity.dht_secret_rotate', {}),
  inspectTicket: (ticket: string) => invoke<TicketInspect>('tickets.inspect', { ticket }),
  /** 本机路由广告的运行时观察；一次快照，items 恒为 1 项。 */
  routingObservation: () =>
    invoke<Page<{ routing: RoutingObservation | null }>>('observability.routing', { limit: 1 }),
  /** 桥自己的方法：经 D-Bus 请求 systemd 启动 bee.service，不走 bee 的 RPC。 */
  nodeStart: () => invoke<UnitStartResult>('apiary.node.start'),
  /** 桥自己的方法：读取 bee.service 的单元状态。 */
  nodeLifecycle: () => invoke<UnitState>('apiary.node.lifecycle'),
  issueTicket: (authorityRef: string, claims: TicketClaims) =>
    invoke<TicketIssueResult>('tickets.issue', { authority_ref: authorityRef, claims }),
  revokeTicket: (authorityRef: string, claims: TicketClaims) =>
    invoke<TicketIssueResult>('tickets.revoke', {
      authority_ref: authorityRef,
      claims: {
        network: claims.network,
        subject: claims.subject,
        revision: claims.revision,
        valid_from: claims.valid_from,
        expires: claims.expires,
      },
    }),
}
