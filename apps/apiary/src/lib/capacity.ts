/**
 * 治理链的 op 上限与档位。
 *
 * 写入按编码后的镜像字节判定，不是按条数：治理状态是两个 8 MiB 槽，image 与
 * material 两套预算同时生效，而每条 op 的 material 成本总高于 image 成本的一半，
 * 所以 material（4 MiB）永远先耗尽。
 *
 * material 每 op 的成本是 `120 + fact`，`fact = 98 + action_len`，所以能装多少
 * 取决于动作大小：
 * - 74 字节 action 实测约 14,363 个 op；
 * - 1 字节的最小 action 约 19,000 个 op；
 * - 更长 action 更少。
 *
 * 因此 14,363 不是上限，是「74 字节动作」这一点的实测值。界面把它当**保守下界**
 * 做分母：百分比只会偏高，警告来得早，不会因为按乐观值算而撞顶。凡是引用它都
 * 带「约」并注明区间。
 *
 * TODO(management-capacity): 后端正在给 `node.status` 增加 `management.capacity`
 * （`material_used/material_limit/image_used/image_limit` 四个字节预算）。字段落地
 * 后改为按字节显示精确剩余，并删除本常量与所有 op 数换算。
 */
export const MANAGEMENT_OP_LIMIT = 14_363

/**
 * 最小 action（1 字节）时的约数，只用于说明区间，不参与任何计算：
 * 分母始终是保守下界 `MANAGEMENT_OP_LIMIT`，百分比不会因此变低。
 */
export const MANAGEMENT_OP_CEILING = 19_000

/** 73% 起 warning，88% 起 destructive。 */
const WARNING_RATIO = 0.73
const DANGER_RATIO = 0.88

export type CapacityLevel = 'calm' | 'warning' | 'danger'

export interface CapacityState {
  used: number
  limit: number
  /** 未夹取：越过上限时仍显示真实比例。分母是保守下界，见 `MANAGEMENT_OP_LIMIT`。 */
  ratio: number
  level: CapacityLevel
  /**
   * 数据取自哪次读取。`head` 是 `management.head` 的已授权视图；`node` 是
   * `node.status.head` 的本机快照（未授权即可读，冻结后仍可读）。
   */
  source: 'head' | 'node'
}

/** 把一个 op 数换算成档位；非法输入返回 null，界面不画占位。 */
export function capacityOf(used: number, source: CapacityState['source']): CapacityState | null {
  if (!Number.isFinite(used) || used < 0) return null
  const ratio = used / MANAGEMENT_OP_LIMIT
  const level: CapacityLevel =
    ratio >= DANGER_RATIO ? 'danger' : ratio >= WARNING_RATIO ? 'warning' : 'calm'
  return { used, limit: MANAGEMENT_OP_LIMIT, ratio, level, source }
}

/** 千分位：`14363` → `14,363`。 */
export const formatOps = new Intl.NumberFormat('zh-CN')
