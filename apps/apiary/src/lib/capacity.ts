import type { ManagementCapacity, ManagementStatus } from '../api/types'

/**
 * 管理容量的档位。
 *
 * `node.status.management.capacity` 给出真实的字节预算：`material_used` 与
 * `material_limit` 就是写入闸门 `State::admits` 用的那两个数。两个预算里 material
 * （4 MiB）永远先于 image（8 MiB）耗尽，所以它才是闸门，比例一律按它算。
 *
 * 不推导 op 上限：每条 op 的 material 成本是 `120 + 98 + action_len` 字节，能装多少
 * 取决于动作大小，任何「总格数」都只是某个动作长度的实测值。
 */

/** 73% 起 warning，88% 起 destructive。 */
const WARNING_RATIO = 0.73
const DANGER_RATIO = 0.88

export type CapacityLevel = 'calm' | 'warning' | 'danger'

export interface CapacityState {
  /** 已用 material 字节，来自 `node.status.management.capacity`。 */
  used: number
  /** material 预算字节。 */
  limit: number
  /** 已提交的 op 数，只作次要信息。 */
  ops: number
  imageUsed: number
  imageLimit: number
  /** 未夹取：越过上限时仍显示真实比例。 */
  ratio: number
  level: CapacityLevel
}

/** 把一份容量读数换算成档位；缺失或非法时返回 null，界面不画占位。 */
export function capacityOf(capacity: ManagementCapacity | null | undefined): CapacityState | null {
  if (!capacity) return null
  const { material_used: used, material_limit: limit } = capacity
  if (!Number.isFinite(used) || !Number.isFinite(limit) || limit <= 0 || used < 0) return null
  const ratio = used / limit
  const level: CapacityLevel =
    ratio >= DANGER_RATIO ? 'danger' : ratio >= WARNING_RATIO ? 'warning' : 'calm'
  return {
    used,
    limit,
    ops: capacity.ops,
    imageUsed: capacity.image_used,
    imageLimit: capacity.image_limit,
    ratio,
    level,
  }
}

/**
 * `unavailable_reason` 的人话解释。`ok` 不该走到这里（调用方先判 `ready`），
 * 但保留一条兜底以免出现空白。
 */
export const REASON_TEXT: Record<ManagementStatus['unavailable_reason'], string> = {
  ok: '管理面正常。',
  busy: '写入进行中，稍等。',
  capacity: '管理容量已耗尽，需要换 epoch。',
  fork: '管理历史出现分叉，需要人工处置。',
  corrupt: '状态文件损坏，需要从备份恢复。',
  disabled: '管理面未配置或被宿主停止。',
}

/** 千分位：`10500` → `10,500`。 */
export const formatOps = new Intl.NumberFormat('zh-CN')

/**
 * 管理面停止的处置类别。
 *
 * `busy` 是瞬时的，绝不能拿来拦页面；其余都是终态，重试不会好。
 */
export type ManagementStopCause =
  | 'capacity'
  | 'fork'
  | 'corrupt'
  | 'disabled'
  | 'unconfigured'
  | 'busy'
  | 'late'
  | 'unknown'

/** 管理面停止的描述；判定与文案都在这里，组件只排版。 */
export interface ManagementStop {
  /** 旧判定的形状，横幅按它分色。 */
  kind: 'node-unreadable' | 'reason' | 'unconfigured'
  /** 横幅第二行：为什么管理面停了。 */
  reason: string
  /** 终态：重试不会好，应整屏拦截。`busy` 与读不到节点都不是终态。 */
  terminal: boolean
  cause: ManagementStopCause
}

const DETAIL_CAUSE: Partial<Record<ManagementStatus['unavailable_reason'], ManagementStopCause>> = {
  capacity: 'capacity',
  fork: 'fork',
  corrupt: 'corrupt',
  disabled: 'disabled',
  busy: 'busy',
}

/**
 * 从 `management.head` 的错误与 `node.status` 判定管理面是否停止。
 *
 * 判定要求 `management.head` 报 `MANAGEMENT_UNAVAILABLE`——只有这一条能证明管理读取
 * 真的停了（`node.status.ready` 只描述本机视图）。原因取 `node.status.management`：
 *
 * - `enabled === false` 是「没配」，处置与「配了但坏了」完全不同；
 * - `busy` 瞬时，`terminal` 为 false，只留横幅；
 * - `capacity` / `fork` / `corrupt` / `disabled` 是终态。
 *
 * 其他错误（例如 `PERMISSION_DENIED`）不是「停止」，返回 null，交给连接门禁或页面自己。
 */
export function managementStopOf(
  headError: unknown,
  node: { management?: ManagementStatus | null; management_ready?: boolean } | undefined,
): ManagementStop | null {
  if (codeOfError(headError) !== 'MANAGEMENT_UNAVAILABLE') return null
  if (!node) {
    return {
      kind: 'node-unreadable',
      reason: '本机节点状态 node.status 也不可达，无法判断本机管理视图是否仍在。',
      terminal: false,
      cause: 'unknown',
    }
  }
  const status = node.management
  if (!status) {
    // 旧节点没有 management 块：只能退回顶层布尔值，说明局限。
    return {
      kind: 'reason',
      reason: node.management_ready
        ? '本机节点报告管理视图就绪，但 management.head 仍被拒绝。'
        : '本机节点在线，但本机管理视图不可用。',
      terminal: false,
      cause: 'late',
    }
  }
  if (!status.enabled) {
    return {
      kind: 'unconfigured',
      reason: '这一节点没有启用管理面，成员、ACL、IPAM 与提交日志都没有可读的来源。',
      terminal: true,
      cause: 'unconfigured',
    }
  }
  const cause = DETAIL_CAUSE[status.unavailable_reason] ?? 'unknown'
  return {
    kind: 'reason',
    reason: `${REASON_TEXT[status.unavailable_reason]} · ${status.unavailable_reason}`,
    // 只有 `busy`（与没见过的码）不拦：节点短暂繁忙时锁住用户比看到错误更糟。
    terminal: cause !== 'busy' && cause !== 'unknown',
    cause,
  }
}

/** 读一个错误对象上的 `code`；不是对象或没有该字段时为 null。 */
function codeOfError(error: unknown): string | null {
  if (typeof error !== 'object' || error === null) return null
  const code = Reflect.get(error, 'code')
  return typeof code === 'string' ? code : null
}
