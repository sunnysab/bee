import type { ManagementCapacity, ManagementStatus } from '../api/types'

/**
 * 治理容量的档位。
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
  ok: '治理面正常。',
  busy: '写入进行中，稍等。',
  capacity: '治理容量已耗尽，需要换 epoch。',
  fork: '治理历史出现分叉，需要人工处置。',
  corrupt: '状态文件损坏，需要从备份恢复。',
  disabled: '治理面未配置或被宿主停止。',
}

/** 千分位：`10500` → `10,500`。 */
export const formatOps = new Intl.NumberFormat('zh-CN')
