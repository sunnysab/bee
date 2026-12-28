/**
 * 管理提交引擎：串行、一次一个 op、失败即停、不自动重试。
 *
 * 流程严格照 `governance-ui.md` §4.4：
 *
 * 1. 每次提交前重读目标快照，核对 `expectedOp`；变化即停止整批（保护，不是错误）。
 * 2. 按序分配 `author_seq`：同一次运行内递增，批次开始时的基值来自
 *    `management.self.next_author_seq`。
 * 3. `prepare_op` → `apiary.sign_op` → `submit_op`，每步失败都停。
 * 4. `submit` 成功后只表示「本机已受理」；`op_status` 轮询到 `committed` 才写
 *    本机已提交。第三层「对端未知」永远不可观测，界面不推断。
 *
 * 绝不并发：两个在途 op 用同一个 `author_seq` 会触发 `MANAGEMENT_AUTHOR_EQUIVOCATION`，
 * 然后把作者永久隔离——这是管理层最贵的错误。
 */

import { api, newIdempotencyKey } from '../api/client'
import type { AclRule, Head, ManagementSelfGrant, OpStatus, SignedOp } from '../api/types'
import { KIND_LABEL, buildClaims, buildParents, requiredCapability } from './model'
import type { DraftItem } from './model'

/**
 * 本机现在的管理快照；提交前重读它核对目标版本。
 *
 * `membersRead` / `rulesRead` 记录那两页是否真的读到了（而不是被 `PERMISSION_DENIED`
 * 或未连接）。读不到就不能核对版本，删除类动作一律不提交——宁可停下，也不要拿一份
 * 残缺的列表去赌 `expected` 没变。
 */
export interface Snapshot {
  head: (Head & { network: string; epoch: string; local_root?: boolean; realm?: string | null }) | null
  members: readonly { node: string; op: string }[]
  rules: readonly AclRule[]
  /** 地址声明：释放地址按 claim 核对，名额与作用域都来自已提交的声明。 */
  claims: readonly { claim: string; pool: string }[]
  /** 地址池：同 realm 重叠预检用；不代表服务端一定接受。 */
  pools: readonly { pool: string; realm: string; address: string; prefix_len: number }[]
  /** 节点级访客地址声明：释放与更新前核对 claim 与 generation。 */
  guestAddresses: readonly { claim: string; pool: string; generation: string }[]
  grants: readonly ManagementSelfGrant[]
  membersRead: boolean
  rulesRead: boolean
  claimsRead: boolean
  poolsRead: boolean
  guestAddressesRead: boolean
}

/**
 * 一次提交的上下文；由页面在点「提交」时按当前快照构造。
 *
 * `proofFor` 逐项解析授权：成员动作是全网，ACL 动作跟着规则的资源，同一个批次里
 * 不同项可能用不同的 proof（甚至一项不可提交）。
 */
export interface SubmitContext {
  snapshot: Snapshot
  authorPublic: string
  /** 本机作者序号；批次内每次 +1。 */
  authorSeq: string
  proofFor: (item: DraftItem) => string | null
  issued: string
}

/**
 * 每项发出时的 `author_seq`，供调用方记入悬挂账本。
 *
 * 放在回调的第二个参数而不是事件体里：事件里已经有一份 `item`，再塞序号会让
 * 「哪些事件需要它」变得含糊。所有事件都带上，调用方按需取。
 */
export interface SubmitMeta {
  authorSeq: string
}

export type SubmitEvent =
  | { kind: 'prepared'; item: DraftItem }
  | { kind: 'signed'; item: DraftItem }
  | { kind: 'accepted'; item: DraftItem; opId: string; state: string }
  | { kind: 'committed'; item: DraftItem; opId: string; status: OpStatus | null }
  | { kind: 'queued'; item: DraftItem; opId: string; status: OpStatus | null }
  | { kind: 'unknown'; item: DraftItem; requestKey: string; signatureDigest: string }
  | { kind: 'stale'; item: DraftItem; reason: string }
  | { kind: 'failed'; item: DraftItem; reason: string; code?: string | undefined }

export interface RunResult {
  /** 每个成功受理项：草稿 id → op_id。 */
  accepted: Array<{ id: string; opId: string }>
  /** 首项失败或过期时停在哪一项的下标；全部成功为 `null`。 */
  stoppedAt: number | null
  /** 已受理项的轮询结果，按键 op_id；`null` 表示轮询未能确认结果。 */
  statuses: Record<string, OpStatus | null>
}

/**
 * 该草稿项的目标版本是否仍然一致。
 *
 * - 删成员：成员仍在 `members.list` 里（`node` 存在）。
 * - 删 ACL：`acl.rules` 里 `rule` 的 `op` 必须等于冻结的 `expectedOp`。
 * - 写 ACL / 加成员：不依赖预期版本，但如果 `rule` 已被别的 op 占用（写）或成员
 *   已存在（删）会由服务端 `CONFLICT` 处理，前端不预先猜测。
 */
export function staleness(item: DraftItem, snapshot: Snapshot): string | null {
  if (item.kind === 'member.remove') {
    if (!snapshot.membersRead) return '读不到成员表，无法核对目标版本'
    const node = item.action.node
    if (typeof node !== 'string') return '草稿缺少目标节点'
    if (!snapshot.members.some((member) => member.node === node)) {
      return '该成员已不在管理表中'
    }
    return null
  }
  if (item.kind === 'acl.remove') {
    if (!snapshot.rulesRead) return '读不到 ACL 规则表，无法核对目标版本'
    const rule = item.action.rule
    if (typeof rule !== 'string') return '草稿缺少规则 ID'
    const current = snapshot.rules.find((candidate) => candidate.rule === rule)
    if (!current) return '该规则已不存在'
    if (item.expectedOp && current.op !== item.expectedOp) {
      return '规则版本已变化，需重新起草'
    }
    return null
  }
  if (item.kind === 'ipam.release') {
    if (!snapshot.claimsRead && !snapshot.guestAddressesRead) {
      return '读不到地址声明，无法核对要释放的地址'
    }
    const claim = item.action.claim
    if (typeof claim !== 'string') return '草稿缺少声明 ID'
    if (snapshot.claims.some((candidate) => candidate.claim === claim)) return null
    if (snapshot.guestAddresses.some((candidate) => candidate.claim === claim)) return null
    if (!snapshot.claimsRead || !snapshot.guestAddressesRead) {
      return '地址声明列表未完整读取，无法核对要释放的目标'
    }
    return '该声明已不存在或已释放'
  }
  if (item.kind === 'ipam.guest_address') {
    const claim = item.action.claim
    if (typeof claim !== 'string') return '草稿缺少声明 ID'
    if (!snapshot.guestAddressesRead || !snapshot.claimsRead) return null
    const current = snapshot.guestAddresses.find((candidate) => candidate.claim === claim)
    if (current) {
      const generation = Number(item.action.generation)
      if (!Number.isSafeInteger(generation) || generation <= Number(current.generation)) {
        return '访客地址声明已变化，需使用更大的 generation 重新起草'
      }
      return null
    }
    if (snapshot.claims.some((candidate) => candidate.claim === claim)) {
      return '声明 ID 已被其他地址声明占用'
    }
    return null
  }
  // 设置池是「按 pool ID 覆盖」：没有可核对的版本；重叠与容量交给 prepare_op。
  return null
}

/**
 * 帧出一项的可提交形状；`proof` 与 `parents` 在批次开始时已固定。
 *
 * `RemoveAclRule` 必须把 `expected` 写进 `claims.parents`，否则
 * `MANAGEMENT_RULE_EXPECTED_NOT_PARENT`；`capability_proof` 也必须在父依赖里。
 */
function parentsOf(item: DraftItem, proof: string): string[] {
  // 删除 ACL 与所有跨网关系/策略覆写都要求把目标版本放进父依赖；释放地址由服务端
  // 按已提交声明判定作用域，设置池按 pool ID 覆盖，两者都不带 expected。
  const expected =
    item.kind === 'acl.remove' || item.kind.startsWith('peering.') ? item.expectedOp : null
  return buildParents(expected, proof)
}

/**
 * 串行提交一批草稿。
 *
 * 任何一步失败都会停下：后面的项保持未提交，页面把它们留在草稿里。不自动重试——
 * `RESULT_UNKNOWN` 下重试等于赌一把。
 */
export async function submitBatch(
  items: readonly DraftItem[],
  context: SubmitContext,
  onEvent: (event: SubmitEvent, meta: SubmitMeta) => void,
  options: { signal?: AbortSignal } = {},
): Promise<RunResult> {
  const accepted: RunResult['accepted'] = []
  const statuses: RunResult['statuses'] = {}
  let authorSeq = Number(context.authorSeq)
  if (!Number.isSafeInteger(authorSeq) || authorSeq <= 0) {
    throw new Error('作者序号不可用，暂不能提交')
  }
  const head = context.snapshot.head
  if (!head) throw new Error('读不到本机 head，暂不能提交')

  for (const [index, item] of items.entries()) {
    if (options.signal?.aborted) {
      return { accepted, stoppedAt: index, statuses }
    }
    // 本项将占用的序号；预检失败时不推进，所以先算出候选值，构造 op 时才提交到计数器。
    const meta: SubmitMeta = { authorSeq: String(authorSeq) }
    const stale = staleness(item, context.snapshot)
    if (stale) {
      onEvent({ kind: 'stale', item, reason: stale }, meta)
      return { accepted, stoppedAt: index, statuses }
    }
    const proof = context.proofFor(item)
    if (proof === null) {
      onEvent(
        {
          kind: 'failed',
          item,
          reason: `当前身份缺少 ${requiredCapability(item.kind).label}，不能提交该项`,
          code: 'PERMISSION_DENIED',
        },
        meta,
      )
      return { accepted, stoppedAt: index, statuses }
    }

    const claims = buildClaims(
      {
        network: head.network,
        epoch: head.epoch,
        authorPublic: context.authorPublic,
        proof,
        issued: context.issued,
      },
      String(authorSeq),
      parentsOf(item, proof),
    )
    authorSeq += 1

    let signingInput: string
    let prepareToken: string
    try {
      const prepared = await api.prepareOp({
        claims,
        author_public: context.authorPublic,
        action: item.action,
      })
      signingInput = prepared.signing_input_base64
      prepareToken = prepared.prepare_token
    } catch (error) {
      onEvent(
        {
          kind: 'failed',
          item,
          reason: `权限预检未通过：${messageOf(error)}`,
          code: codeOf(error),
        },
        meta,
      )
      return { accepted, stoppedAt: index, statuses }
    }
    onEvent({ kind: 'prepared', item }, meta)

    let signature: string
    try {
      const signed = await api.signOp(signingInput)
      signature = signed.signature
    } catch (error) {
      onEvent(
        {
          kind: 'failed',
          item,
          reason: `本机签名不可用：${messageOf(error)}`,
          code: codeOf(error),
        },
        meta,
      )
      return { accepted, stoppedAt: index, statuses }
    }
    onEvent({ kind: 'signed', item }, meta)

    const op: SignedOp = {
      claims,
      author_public: context.authorPublic,
      action: item.action,
      signature,
    }

    let opId: string
    let state: string
    const requestKey = newIdempotencyKey()
    const digest = await signatureDigest(signature)
    let committed: boolean
    try {
      // members.add / members.remove 是 submit_op 的类型化入口；用统一入口，
      // 保留 prepare_token 绑定。
      const receipt = await api.submitOp(op, prepareToken, requestKey)
      opId = receipt.op_id
      state = receipt.state
      committed = receipt.committed
    } catch (error) {
      if (codeOf(error) === 'RESULT_UNKNOWN') {
        onEvent({ kind: 'unknown', item, requestKey, signatureDigest: digest }, meta)
        return { accepted, stoppedAt: index + 1 < items.length ? index + 1 : null, statuses }
      }
      onEvent(
        {
          kind: 'failed',
          item,
          reason: `提交未成功：${messageOf(error)}`,
          code: codeOf(error),
        },
        meta,
      )
      return { accepted, stoppedAt: index, statuses }
    }
    accepted.push({ id: item.id, opId })
    onEvent({ kind: 'accepted', item, opId, state }, meta)

    const status = await pollStatus(opId, options)
    statuses[opId] = status
    if (committed || status?.committed) {
      onEvent({ kind: 'committed', item, opId, status }, meta)
    } else {
      onEvent({ kind: 'queued', item, opId, status }, meta)
      return {
        accepted,
        stoppedAt: index + 1 < items.length ? index + 1 : null,
        statuses,
      }
    }
  }
  return { accepted, stoppedAt: null, statuses }
}

/**
 * 1 秒一次、最多 35 次；`op_status` 在成员 socket 上免认证，任何身份都能轮询自己的
 * op。轮询期间 `state:"unknown"` 不是失败（进程重启会丢内存队列），继续等满 35 秒
 * 后如实返回 `null`，由界面标「等待管理根 / 结果未确认」。
 */
async function pollStatus(
  opId: string,
  options: { signal?: AbortSignal },
): Promise<OpStatus | null> {
  for (let attempt = 0; attempt < 35; attempt += 1) {
    if (options.signal?.aborted) return null
    try {
      const status = await api.opStatus(opId)
      if (status.state !== 'unknown') return status
    } catch {
      // 瞬时读失败与 `unknown` 同样处理：不当作终态。
    }
    await new Promise<void>((resolve) => {
      const timer = window.setTimeout(resolve, 1_000)
      options.signal?.addEventListener('abort', () => {
        window.clearTimeout(timer)
        resolve()
      })
    })
  }
  return null
}

/** 只保留用于核对提交日志的摘要，不持久化签名。 */
export async function signatureDigest(signature: string): Promise<string> {
  const bytes = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(signature))
  return Array.from(new Uint8Array(bytes), (byte) => byte.toString(16).padStart(2, '0')).join('')
}

function codeOf(error: unknown): string | undefined {
  if (typeof error === 'object' && error !== null && 'code' in error) {
    return typeof error.code === 'string' ? error.code : undefined
  }
  return undefined
}

function messageOf(error: unknown): string {
  if (error instanceof Error) return error.message
  if (typeof error === 'string') return error
  return '未知错误'
}

/**
 * 整批的统一预检：批内各项的目标版本必须仍然一致。
 *
 * 只在这里检查「本机读得到的」事实；权限与对象约束留给 `prepare_op`——界面不推断
 * 服务端会不会拒绝。
 */
export function preflight(items: readonly DraftItem[], snapshot: Snapshot): string | null {
  if (items.length === 0) return '草稿为空'
  if (!snapshot.head) return '读不到本机 head'
  for (const item of items) {
    const stale = staleness(item, snapshot)
    if (stale) return `${KIND_LABEL[item.kind]}：${stale}`
    const capability = requiredCapability(item.kind)
    if (!Number.isInteger(capability.mask) || capability.mask === 0) {
      return `${KIND_LABEL[item.kind]}：缺少能力映射`
    }
  }
  return null
}
