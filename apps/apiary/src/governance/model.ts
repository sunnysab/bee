/**
 * 管理操作的数据模型、本地校验与草稿项构造。
 *
 * 这里只有「要不要让用户点提交」的判断：十六进制形状、期限范围、对象 ID 的生成与
 * 冻结。权限判定与对象约束最终仍由服务端的 `management.prepare_op` 给出，前端不做
 * 任何「已获授权」的推断。
 */

import type { ActionDto, Hex6, Hex16, Hex32, ManagementSelfGrant } from '../api/types'

/** `u64::MAX` 的规范十进制写法：与 `bee-core` 的 `PERMANENT` 同一个值。 */
export const PERMANENT = '18446744073709551615'

/** 管理里用到的能力位；与 `bee-core::management` 的常量一一对应。 */
export const CAPABILITY = {
  manageMembers: 1,
  manageAcl: 2,
  allocateAddresses: 4,
  manageIpPools: 8,
  managePeering: 32,
} as const

export type GovernanceKind =
  | 'member.add'
  | 'member.remove'
  | 'acl.put'
  | 'acl.remove'
  | 'ipam.pool'
  | 'ipam.release'
  | 'ipam.guest_address'
  | 'peering.relation'
  | 'peering.discovery'
  | 'peering.access'
  | 'peering.access.remove'
  | 'peering.relay'
  | 'peering.resources'

export const KIND_LABEL: Record<GovernanceKind, string> = {
  'member.add': '添加成员',
  'member.remove': '移除成员',
  'acl.put': '写入 ACL 规则',
  'acl.remove': '删除 ACL 规则',
  'ipam.pool': '设置地址池',
  'ipam.release': '释放地址',
  'ipam.guest_address': '声明访客地址',
  'peering.relation': '设置跨网关系',
  'peering.discovery': '设置跨网发现策略',
  'peering.access': '设置跨网访问规则',
  'peering.access.remove': '删除跨网访问规则',
  'peering.relay': '设置跨网中继策略',
  'peering.resources': '设置跨网资源策略',
}

/**
 * 每种动作需要的 capability 与作用域。
 *
 * 成员动作恒为全网；ACL 跟随规则资源；地址池跟池 ID；释放地址跟已提交声明所在的池
 * （服务端按 `entry.claim.pool` 判定，调用方猜的池不作数）。
 */
export function requiredCapability(kind: GovernanceKind): {
  mask: number
  label: string
} {
  switch (kind) {
    case 'member.add':
    case 'member.remove':
      return { mask: CAPABILITY.manageMembers, label: 'MANAGE_MEMBERS' }
    case 'acl.put':
    case 'acl.remove':
      return { mask: CAPABILITY.manageAcl, label: 'MANAGE_ACL' }
    case 'ipam.pool':
      return { mask: CAPABILITY.manageIpPools, label: 'MANAGE_IP_POOLS' }
    case 'ipam.release':
    case 'ipam.guest_address':
      return { mask: CAPABILITY.allocateAddresses, label: 'ALLOCATE_ADDRESSES' }
    case 'peering.relation':
    case 'peering.discovery':
    case 'peering.access':
    case 'peering.access.remove':
    case 'peering.relay':
    case 'peering.resources':
      return { mask: CAPABILITY.managePeering, label: 'MANAGE_PEERING' }
  }
}

/** 一个草稿项：一个 op 的全部输入，已经冻结成可直接提交的形状。 */
export interface DraftItem {
  /** 本地稳定键，只用于列表与 React key，不进入 op。 */
  id: string
  kind: GovernanceKind
  /** 动作体；`rule` 已冻结，重试复用同一个值。 */
  action: ActionDto
  /** 冻结的目标版本：`remove_member` / `acl.remove` 用它做 `expected`。 */
  expectedOp: Hex32 | null
  /** 展示用的一句话，提交前预览与队列都读它。 */
  summary: string
  /** 提交前的状态（「无」或旧的 effect/期限），预览左列用。 */
  before: string
  /** 该动作涉及的资源 ID（ACL 用），用于展示与作用域说明。 */
  resource: Hex16 | null
  createdAt: number
}

export function newDraftId(): string {
  return randomHex(8)
}

/** 本地生成 16 字节对象 ID（32 个十六进制字符）。 */
export function randomRuleId(): Hex16 {
  return randomHex(16)
}

function randomHex(bytes: number): string {
  const buffer = new Uint8Array(bytes)
  crypto.getRandomValues(buffer)
  return Array.from(buffer, (byte) => byte.toString(16).padStart(2, '0')).join('')
}

/** 长度与字符都严格匹配的小写十六进制；服务端只接受小写。 */
export function isHex(value: string, bytes: number): boolean {
  if (value.length !== bytes * 2) return false
  for (const character of value) {
    if (!((character >= '0' && character <= '9') || (character >= 'a' && character <= 'f'))) {
      return false
    }
  }
  return true
}

/** 非全零的定长十六进制。 */
export function isNonZeroHex(value: string, bytes: number): boolean {
  return isHex(value, bytes) && /[1-9a-f]/.test(value)
}

/** 规范十进制：无前导零、无符号、无空白，零写作 `"0"`。 */
export function isDecimal(value: string): boolean {
  return /^(0|[1-9][0-9]*)$/.test(value)
}

/**
 * 期限校验：`PERMANENT` 或严格大于 `now` 的规范十进制。
 *
 * `0` 会被服务端拒绝（`MANAGEMENT_BAD_MEMBER_TERM` / `MANAGEMENT_BAD_RULE_TERM`），
 * 所以这里一并拦掉。
 */
export function isTerm(value: string, nowSeconds: number): boolean {
  if (!isDecimal(value)) return false
  if (value === PERMANENT) return true
  const number = Number(value)
  return Number.isSafeInteger(number) && number > nowSeconds
}

/** `datetime-local` 的值转成规范十进制秒；空值或不合法返回 `null`。 */
export function localInputToSeconds(value: string): string | null {
  if (!value) return null
  const milliseconds = new Date(value).getTime()
  if (!Number.isFinite(milliseconds)) return null
  const seconds = Math.floor(milliseconds / 1000)
  return seconds > 0 ? String(seconds) : null
}

/** 规范十进制秒转 `datetime-local` 需要的本地时间串。 */
export function secondsToLocalInput(value: string): string {
  const seconds = Number(value)
  if (!Number.isFinite(seconds) || seconds <= 0) return ''
  const date = new Date(seconds * 1000)
  const pad = (part: number) => String(part).padStart(2, '0')
  return `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())}T${pad(
    date.getHours(),
  )}:${pad(date.getMinutes())}`
}

/* ------------------------------------------------------------------------- */
/* 动作构造                                                                   */
/* ------------------------------------------------------------------------- */

export function memberAddAction(
  node: Hex32,
  expires: string,
  relay: boolean,
  data: boolean,
): ActionDto {
  return { type: 'add_member', node, expires, relay, data }
}

export function memberRemoveAction(node: Hex32): ActionDto {
  return { type: 'remove_member', node }
}

export function aclPutAction(
  rule: Hex16,
  subject: Hex32,
  resource: Hex16,
  effect: 'allow' | 'deny',
  validUntil: string,
): ActionDto {
  return { type: 'put_acl_rule', rule, subject, resource, effect, valid_until: validUntil }
}

export function aclRemoveAction(rule: Hex16, expected: Hex32): ActionDto {
  return { type: 'remove_acl_rule', rule, expected }
}

export type PeeringSelectorDto =
  | { kind: 'fixed'; node: Hex32 }
  | { kind: 'dynamic'; group: number | null; include_future: boolean }
  | { kind: 'guest'; guest: Hex32 }
  | { kind: 'guest_any' }

export interface PeeringPortRangeDto {
  start: number
  end: number
}

/** 把表单文本解析成服务端的成员选择器：`<node hex>`、`guest:<GuestID>`、`guest:*`、`group:N`、`all`。 */
export function parsePeeringSelector(value: string): PeeringSelectorDto | null {
  const text = value.trim()
  if (isNonZeroHex(text, 32)) return { kind: 'fixed', node: text }
  if (text === 'all') return { kind: 'dynamic', group: null, include_future: true }
  if (text === 'all:current') return { kind: 'dynamic', group: null, include_future: false }
  const guest = /^guest:([1-9a-f]{64}|\*)$/.exec(text)
  if (guest) {
    if (guest[1] === '*') return { kind: 'guest_any' }
    return { kind: 'guest', guest: guest[1] as Hex32 }
  }
  const match = /^group:([0-9]+|any)(:future)?$/.exec(text)
  if (!match) return null
  const group = match[1] === 'any' ? null : Number(match[1])
  if (group !== null) {
    if (group === 0 || !Number.isSafeInteger(group) || group > 0xffff_ffff) return null
  }
  return { kind: 'dynamic', group, include_future: match[2] !== undefined }
}

/** `any` 或 `start:end`；映射到服务端 `PortRange`。 */
export function parsePeeringPortRange(value: string): PeeringPortRangeDto | null {
  const text = value.trim()
  if (text === 'any') return { start: 0, end: 65535 }
  const match = /^([0-9]+):([0-9]+)$/.exec(text)
  if (!match) return null
  const start = Number(match[1])
  const end = Number(match[2])
  if (!Number.isInteger(start) || !Number.isInteger(end)) return null
  if (start < 0 || end > 65535 || start > end) return null
  return { start, end }
}

export function peeringRelationAction(input: {
  relationNetwork: Hex6
  remoteRoot: Hex32
  generation: string
  notBefore: string
  expires: string
  expectedOp: Hex32
  enabled: boolean
}): ActionDto {
  return {
    type: 'put_peering_relation',
    remote_network: input.relationNetwork,
    remote_root: input.remoteRoot,
    generation: input.generation,
    not_before: input.notBefore,
    expires: input.expires,
    expected_op: input.expectedOp,
    enabled: input.enabled,
  }
}

export function peeringDiscoveryAction(input: {
  relation: Hex32
  version: string
  visibility: 'on_demand' | 'list_allowed' | 'shared_directory'
  audience: PeeringSelectorDto
  targets: PeeringSelectorDto
  fields: number
  dht: 'off' | 'lookup' | 'announce'
  validUntil: string
  expectedOp: Hex32
  enabled: boolean
}): ActionDto {
  return {
    type: 'put_peering_discovery',
    relation: input.relation,
    version: input.version,
    visibility: input.visibility,
    audience: input.audience,
    targets: input.targets,
    fields: input.fields,
    dht: input.dht,
    valid_until: input.validUntil,
    expected_op: input.expectedOp,
    enabled: input.enabled,
  }
}

export function peeringAccessAction(input: {
  rule: Hex16
  relation: Hex32
  direction: 'local_to_remote' | 'remote_to_local'
  effect: 'allow' | 'deny'
  subject: PeeringSelectorDto
  target: PeeringSelectorDto
  source: string | null
  destination: string | null
  protocol: number
  sourcePorts: PeeringPortRangeDto
  destinationPorts: PeeringPortRangeDto
  version: string
  validUntil: string
  expectedOp: Hex32
}): ActionDto {
  return {
    type: 'put_peering_access_rule',
    rule: input.rule,
    relation: input.relation,
    direction: input.direction,
    effect: input.effect,
    subject: input.subject,
    target: input.target,
    source: input.source,
    destination: input.destination,
    protocol: input.protocol,
    source_ports: input.sourcePorts,
    destination_ports: input.destinationPorts,
    version: input.version,
    valid_until: input.validUntil,
    expected_op: input.expectedOp,
  }
}

export function peeringAccessRemoveAction(
  relation: Hex32,
  rule: Hex16,
  expectedOp: Hex32,
): ActionDto {
  return { type: 'remove_peering_access_rule', relation, rule, expected_op: expectedOp }
}

export function peeringRelayAction(input: {
  relation: Hex32
  role: 'borrow' | 'provide'
  version: string
  members: PeeringSelectorDto
  providers: PeeringSelectorDto
  maxCircuits: number
  maxPending: number
  maxQueuedBytes: number
  maxBytesPerSec: number
  validUntil: string
  expectedOp: Hex32
  enabled: boolean
}): ActionDto {
  return {
    type: 'put_peering_relay_policy',
    relation: input.relation,
    role: input.role,
    version: input.version,
    members: input.members,
    providers: input.providers,
    max_circuits: input.maxCircuits,
    max_pending: input.maxPending,
    max_queued_bytes: input.maxQueuedBytes,
    max_bytes_per_sec: input.maxBytesPerSec,
    valid_until: input.validUntil,
    expected_op: input.expectedOp,
    enabled: input.enabled,
  }
}

export function peeringResourcesAction(input: {
  relation: Hex32
  version: string
  accessForward: boolean
  relayForward: boolean
  maxSessions: number
  maxCircuits: number
  maxPending: number
  maxQueuedBytes: number
  maxBytesPerSec: number
  validUntil: string
  expectedOp: Hex32
  enabled: boolean
}): ActionDto {
  return {
    type: 'put_peering_resources',
    relation: input.relation,
    version: input.version,
    access_forward: input.accessForward,
    relay_forward: input.relayForward,
    max_sessions: input.maxSessions,
    max_circuits: input.maxCircuits,
    max_pending: input.maxPending,
    max_queued_bytes: input.maxQueuedBytes,
    max_bytes_per_sec: input.maxBytesPerSec,
    valid_until: input.validUntil,
    expected_op: input.expectedOp,
    enabled: input.enabled,
  }
}

/**
 * `claims.parents`：删除类动作必须把被删对象的当前 op 写进父依赖，否则
 * `MANAGEMENT_RULE_EXPECTED_NOT_PARENT`。非根身份还必须把 `capability_proof` 写进
 * 父依赖（`Op::validate` 的 `MANAGEMENT_PROOF_NOT_PARENT`）。
 *
 * 结果严格升序、去重，最多 4 项。
 */
/** 管理根的 `capability_proof`：64 个零。 */
export const ZERO_HEX32: Hex32 = '0'.repeat(64)

export function buildParents(expectedOp: Hex32 | null, proof: Hex32): Hex32[] {
  const parents = new Set<Hex32>()
  if (expectedOp && expectedOp !== ZERO_HEX32) parents.add(expectedOp)
  if (proof !== ZERO_HEX32) parents.add(proof)
  return [...parents].sort()
}

/* ------------------------------------------------------------------------- */
/* 能力与签名者                                                               */
/* ------------------------------------------------------------------------- */

export interface ProofChoice {
  /** 写进 `claims.capability_proof`；管理根是 64 个零。 */
  proof: Hex32
  /** 为什么是这个来源，用于界面标注。 */
  reason: '管理根' | '自身授权'
  /** 非根时命中的授权，用于展示范围与期限。 */
  grant: ManagementSelfGrant | null
}

function scopeCovers(candidate: ManagementSelfGrant['scope'], resource: Hex16 | null): boolean {
  if (candidate.kind === 'network') return true
  return resource !== null && candidate.resource_id === resource
}

/**
 * 从 `management.self.grants` 里挑一个能覆盖该动作的授权。
 *
 * 管理根不受能力表限制，`proof` 为零；非根必须带一个 `subject == 自己` 的授权，且
 * 掩码与作用域都要覆盖。挑不到就返回 `null`——界面据此进入只读态，而不是伪造一个
 * 注定被 `prepare_op` 拒绝的 op。
 */
export function chooseProof(
  root: boolean,
  grants: readonly ManagementSelfGrant[] | undefined,
  mask: number,
  resource: Hex16 | null,
): ProofChoice | null {
  if (root) {
    return { proof: ZERO_HEX32, reason: '管理根', grant: null }
  }
  const candidates = (grants ?? []).filter(
    (grant) =>
      grant.active &&
      (grant.mask & mask) === mask &&
      scopeCovers(grant.scope, resource),
  )
  if (candidates.length === 0) return null
  // 优先作用域最小（资源级优于全网）、掩码最小、期限最长，减少误用更宽的授权。
  const ranked = [...candidates].sort((left, right) => {
    const scopeRank = (grant: ManagementSelfGrant) => (grant.scope.kind === 'network' ? 1 : 0)
    if (scopeRank(left) !== scopeRank(right)) return scopeRank(left) - scopeRank(right)
    if (left.mask !== right.mask) return left.mask - right.mask
    return Number(right.expires) - Number(left.expires)
  })
  const grant = ranked[0]
  if (!grant) return null
  return { proof: grant.grant, reason: '自身授权', grant }
}

/** 一次提交要用到的 claims 上下文；`author_seq` 由草稿队列按序分配。 */
export interface OpContext {
  network: Hex6
  epoch: string
  authorPublic: Hex32
  proof: Hex32
  /** 当前墙上时间（秒），作为 `issued`。 */
  issued: string
}

export function buildClaims(
  context: OpContext,
  authorSeq: string,
  parents: Hex32[],
): {
  network: Hex6
  epoch: string
  author_seq: string
  issued: string
  expires: string
  capability_proof: Hex32
  parents: Hex32[]
} {
  return {
    network: context.network,
    epoch: context.epoch,
    author_seq: authorSeq,
    issued: context.issued,
    expires: PERMANENT,
    capability_proof: context.proof,
    parents,
  }
}
