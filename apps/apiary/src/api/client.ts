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
  GuestAddressPreparation,
  GuestAddressStatusRecord,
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
  OpStatus,
  PrepareOpParams,
  PrepareOpResult,
  RoutingObservation,
  SignOpResult,
  StatisticsView,
  TicketClaims,
  TicketInspect,
  TicketIssueResult,
  TopologyItem,
  SubmitReceipt,
  ServiceCandidate,
  ServiceDefinitionRecord,
  ServiceDefinitionInput,
  ServiceInstanceInput,
  ServiceReceipt,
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
 * 写操作不在这里内置签名：本机管理面负责带上管理员身份。
 */
export const api = {
  nodeStatus: () => invoke<NodeStatus>('node.status'),
  nodeStatusFor: (upstreamId: string) => invoke<NodeStatus>('node.status', {}, undefined, upstreamId),
  topologyFor: (upstreamId: string, cursor?: string | null) => invoke<Page<TopologyItem>>('observability.topology', cursor ? { limit: 100, cursor } : { limit: 100 }, undefined, upstreamId),
  pathsFor: (upstreamId: string, cursor?: string | null) => invoke<Page<PathRecord>>('observability.paths', cursor ? { limit: 100, cursor } : { limit: 100 }, undefined, upstreamId),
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
  guestAddresses: paged<GuestAddressStatusRecord>('guest.address_status'),
  guestAllocateAddress: (guestPublic: string, pool: string) =>
    invoke<GuestAddressPreparation>('guest.allocate_address', { guest_public: guestPublic, pool }),
  commits: paged<ManagementCommit>('management.commits'),
  services: paged<ServiceDefinitionRecord>('services.list'),
  serviceCandidates: (service: string, cursor?: string | null) =>
    invoke<Page<ServiceCandidate>>('services.candidates', cursor ? { service, limit: 100, cursor } : { service, limit: 100 }),
  servicesDefinitionPut: (definition: ServiceDefinitionInput, key = newIdempotencyKey()) =>
    invoke<ServiceReceipt>('services.definition_put', { definition }, key),
  servicesInstancePut: (instance: ServiceInstanceInput, key = newIdempotencyKey()) =>
    invoke<ServiceReceipt>('services.instance_put', { instance }, key),
  servicesWithdraw: (kind: 'definition' | 'instance', target: string, key = newIdempotencyKey()) =>
    invoke<ServiceReceipt>('services.withdraw', { kind, target }, key),
  capabilities: paged<CapabilityGrant>('management.capabilities'),
  audit: async (cursor?: string | null): Promise<Page<AuditRecord>> =>
    invoke<Page<AuditRecord>>('audit.list', cursor ? { limit: 100, cursor } : { limit: 100 }),
  configGet: () => invoke<ConfigView>('config.get'),
  addMember: (signedOp: unknown, idempotencyKey = newIdempotencyKey()) =>
    invoke<SubmitReceipt>('members.add', { signed_op: signedOp }, idempotencyKey),
  removeMember: (signedOp: unknown, idempotencyKey = newIdempotencyKey()) =>
    invoke<SubmitReceipt>('members.remove', { signed_op: signedOp }, idempotencyKey),
  configValidate: (baseGeneration: string, patch: Record<string, unknown>) =>
    invoke<ConfigValidateResult>('config.validate', { base_generation: baseGeneration, patch }),
  configReload: (baseGeneration: string, patch: Record<string, unknown>, durable: boolean) =>
    invoke<ConfigReloadResult>('config.reload', {
      base_generation: baseGeneration,
      patch,
      durable,
    }, newIdempotencyKey()),
  disconnectPeer: (peer: string) => invoke<{ peer: string; state: string }>('node.disconnect', { peer }, newIdempotencyKey()),
  prepareOp: (params: PrepareOpParams) =>
    invoke<PrepareOpResult>('management.prepare_op', params),
  /** 本机管理员身份与自身授权；不需要参数，服务端只回调用方自己的数据。 */
  managementSelf: () => invoke<ManagementSelf>('management.self'),
  /** 用 apiary 组可读的 admin 私钥签管理 op 的签名输入（准备字节由 `prepare_op` 产出）。 */
  signOp: (signingInputBase64: string) =>
    invoke<SignOpResult>('apiary.sign_op', { signing_input_base64: signingInputBase64 }),
  /** 已签名 op 的本机状态；成员 socket 免认证，1 秒一次的轮询用它。 */
  opStatus: (opId: string) => invoke<OpStatus>('management.op_status', { op_id: opId }),
  /** 提交一个已签名管理 op；服务端强制要求幂等键。 */
  submitOp: (op: unknown, prepareToken?: string, idempotencyKey = newIdempotencyKey()) =>
    invoke<SubmitReceipt>(
      'management.submit_op',
      prepareToken ? { op, prepare_token: prepareToken } : { op },
      idempotencyKey,
    ),
  rotateDhtSecret: () => invoke<{ state: string; overlap_ms: number }>('connectivity.dht_secret_rotate', {}, newIdempotencyKey()),
  inspectTicket: (ticket: string) => invoke<TicketInspect>('tickets.inspect', { ticket }),
  /** 本机路由广告的运行时观察；一次快照，items 恒为 1 项。 */
  routingObservation: () =>
    invoke<Page<{ routing: RoutingObservation | null }>>('observability.routing', { limit: 1 }),
  /** Apiary 本机方法：健康快照，含 `signer_ready` 与 `signer_state`。 */
  health: () => invoke<{ signer_ready?: boolean; signer_state?: string; signer_path?: string }>(
    'apiary.health',
  ),
  /**
   * 签发 / 撤销票据。
   *
   * 两者都在 bee 的 `audit::Method` 里，服务端强制要求幂等键：不带键会直接回
   * `INVALID_ARGUMENT`。撤销不得携带 `relay`/`data`（`admin_artifacts::issuance`
   * 对它们报 `BAD`），所以这里显式剔除。
   */
  issueTicket: (authorityRef: string, claims: TicketClaims, idempotencyKey = newIdempotencyKey()) =>
    invoke<TicketIssueResult>(
      'tickets.issue',
      { authority_ref: authorityRef, claims },
      idempotencyKey,
    ),
  revokeTicket: (authorityRef: string, claims: TicketClaims, idempotencyKey = newIdempotencyKey()) =>
    invoke<TicketIssueResult>(
      'tickets.revoke',
      {
        authority_ref: authorityRef,
        claims: {
          network: claims.network,
          subject: claims.subject,
          revision: claims.revision,
          valid_from: claims.valid_from,
          expires: claims.expires,
        },
      },
      idempotencyKey,
    ),
}
