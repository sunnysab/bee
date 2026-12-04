/**
 * 治理链的 op 上限与档位。
 *
 * 写入按编码后的镜像字节判定，不是按条数：治理状态是两个 8 MiB 槽，image 与
 * material 两套预算同时生效，而每条 op 的 material 成本总高于 image 成本的一半，
 * 所以 material（4 MiB）永远先耗尽。按实测平均成本折算约 14,363 个 op，因此这是
 * 一个等值上限——动作大小不同，实际可用格数会上下浮动，界面上凡引用都带「约」。
 *
 * TODO(management-capacity): 后端正在给 `node.status` 增加
 * `management.capacity`（已用/上限/预算）。字段落地后改为读它并删除本常量；
 * 现在只能硬编码，因为 `management.head` 只给 seq，不给预算。
 */
export const MANAGEMENT_OP_LIMIT = 14_363

/** 73% 起 warning，88% 起 destructive。 */
const WARNING_RATIO = 0.73
const DANGER_RATIO = 0.88

export type CapacityLevel = 'calm' | 'warning' | 'danger'

export interface CapacityState {
  used: number
  limit: number
  /** 未夹取：越过上限时仍显示真实比例。 */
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
