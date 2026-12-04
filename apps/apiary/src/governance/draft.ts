/**
 * 治理草稿队列：只存「意图」，不存签名材料。
 *
 * 一次提交 = 一个 op，队列里每一项恒为 1 op。草稿写进 `localStorage`，关窗再开还在；
 * 但生产端每次提交前都会重读目标对象核对 `expectedOp`，冻结的版本一旦变化就把该项
 * 标成过期，不允许提交。
 *
 * 键名按 `governance-ui.md` §4.1：`apiary.governance.draft.<network>.<epoch>`。本机
 * 还没读到 network/epoch 时用 `pending`，读到之后再迁移——绝不静默丢弃用户输入。
 */

import { create } from 'zustand'
import type { DraftItem } from './model'

const PREFIX = 'apiary.governance.draft'
const PENDING = `${PREFIX}.pending`

/** 队列项在提交过程中的状态；不持久化，刷新后一律回到 `draft`。 */
export type ItemState = 'draft' | 'pending' | 'committed' | 'queued' | 'stale' | 'failed'

/**
 * 作者序号水位：本机已经用掉的最高 `author_seq`。
 *
 * 只靠 `management.self.next_author_seq` 不够：第一批被受理但还没落盘时，
 * `next_author_seq` 仍停在同一格；再开第二批就会用同一个序号签出两个不同的 op，
 * 触发 `MANAGEMENT_AUTHOR_EQUIVOCATION`，作者被**永久隔离**。水位只在本地前进，
 * 刷新后仍保留，宁可让用户看到「序号冲突，请稍后再试」，也不要静默撞车。
 */
const WATERMARK = `${PREFIX}.author_seq`

/** 一次批次的结果，留在内存里供回执展示；只存 op_id 与状态。 */
export interface BatchOutcome {
  index: number
  item: DraftItem
  opId: string | null
  state: string
  detail: string
}

interface DraftState {
  /** 已用掉的最高 `author_seq`；`0` 表示还没有记录。 */
  authorSeqHigh: number
  /**
   * 认领一段作者序号：起点是 `max(链上, 水位) + 1`，并把水位推进 `count`。
   *
   * 一次认领整批（而不是每项认一次）：即使批次中途停下，后面没提交的序号也一起作废，
   * 下一批从更后面开始。序号空号是合法的（服务端只拒绝「同号不同 op」），复用才是
   * 致命的——所以宁可留洞。
   */
  claimAuthorSeq: (nextFromChain: string, count: number) => string | null
  /** 当前草稿键里的 network；空串表示还没读到。 */
  network: string
  epoch: string
  items: DraftItem[]
  /** 每一项的运行态；键是 `DraftItem.id`。 */
  states: Record<string, ItemState>
  /** 最近一次批次的回执；下一次提交开始时清空。 */
  batch: BatchOutcome[] | null
  /** 批次因某项失败而中止时，停在哪一项。 */
  stoppedAt: number | null
  /** 草稿是否与当前 head 的 epoch 不一致（跨 epoch 失效）。 */
  crossEpoch: boolean
  bind: (network: string, epoch: string) => void
  add: (item: DraftItem) => void
  remove: (id: string) => void
  clear: () => void
  setState: (id: string, state: ItemState) => void
  setBatch: (batch: BatchOutcome[] | null, stoppedAt: number | null) => void
  /** 提交前把已提交/已受理的项从队列里摘掉。 */
  dropSubmitted: (ids: readonly string[]) => void
}

function readStorage(key: string): DraftItem[] {
  try {
    const raw = window.localStorage.getItem(key)
    if (!raw) return []
    const parsed: unknown = JSON.parse(raw)
    if (!Array.isArray(parsed)) return []
    // 只接受形状完整的项：类型漂移的旧草稿宁可丢弃，也不要带着坏数据去起草。
    return parsed.filter(isDraftItem)
  } catch {
    return []
  }
}

function isDraftItem(value: unknown): value is DraftItem {
  if (typeof value !== 'object' || value === null) return false
  const item = value as Record<string, unknown>
  return (
    typeof item.id === 'string' &&
    typeof item.kind === 'string' &&
    typeof item.action === 'object' &&
    item.action !== null &&
    typeof item.summary === 'string' &&
    typeof item.createdAt === 'number'
  )
}

function writeStorage(key: string, items: DraftItem[]): void {
  try {
    if (items.length === 0) window.localStorage.removeItem(key)
    else window.localStorage.setItem(key, JSON.stringify(items))
  } catch {
    // 隐私模式或配额满：内存队列仍可用，不把异常抛给界面。
  }
}

function keyOf(network: string, epoch: string): string {
  return network && epoch ? `${PREFIX}.${network}.${epoch}` : PENDING
}

function readWatermark(): number {
  try {
    const raw = window.localStorage.getItem(WATERMARK)
    if (!raw) return 0
    const value = Number(raw)
    return Number.isSafeInteger(value) && value > 0 ? value : 0
  } catch {
    return 0
  }
}

function writeWatermark(value: number): void {
  try {
    window.localStorage.setItem(WATERMARK, String(value))
  } catch {
    // 存不下就只能靠内存值；本次会话内仍然单调。
  }
}

export const useDraftQueue = create<DraftState>((set, get) => ({
  network: '',
  epoch: '',
  items: readStorage(PENDING),
  authorSeqHigh: readWatermark(),
  claimAuthorSeq: (nextFromChain, count) => {
    const fromChain = Number(nextFromChain)
    if (!Number.isSafeInteger(fromChain) || fromChain <= 0) return null
    if (!Number.isSafeInteger(count) || count <= 0) return null
    const sequence = Math.max(fromChain, get().authorSeqHigh + 1)
    const high = sequence + count - 1
    if (!Number.isSafeInteger(high) || high <= 0) return null
    writeWatermark(high)
    set({ authorSeqHigh: high })
    return String(sequence)
  },
  states: {},
  batch: null,
  stoppedAt: null,
  crossEpoch: false,
  bind: (network, epoch) => {
    const current = get()
    if (current.network === network && current.epoch === epoch) return

    // 首次绑定（还没读到 network/epoch）：把 `pending` 里的草稿迁到真实键下，
    // 同时保留该键下已有的草稿（刷新后 key 已知、但会话状态还没绑定）。
    if (current.network === '') {
      const stored = readStorage(keyOf(network, epoch))
      const known = new Set(current.items.map((item) => item.id))
      const migrated = [...current.items, ...stored.filter((item) => !known.has(item.id))]
      writeStorage(keyOf(network, epoch), migrated)
      if (current.items.length > 0) writeStorage(PENDING, [])
      set({
        network,
        epoch,
        items: migrated,
        states: {},
        batch: null,
        stoppedAt: null,
        crossEpoch: false,
      })
      return
    }

    // 已经绑定过、但 epoch 变了：旧草稿不能改写进新键，否则会带着旧 epoch 的
    // 对象版本提交。保留旧项供查看/导出，整批标失效，禁止提交。
    if (current.epoch !== epoch) {
      set({
        network,
        epoch,
        crossEpoch: current.items.length > 0,
        states: {},
        batch: null,
        stoppedAt: null,
        items: current.items,
      })
      return
    }

    // 同一 epoch 但 network 变了（换上游）：读该键下已有的草稿。
    set({
      network,
      epoch,
      items: readStorage(keyOf(network, epoch)),
      states: {},
      batch: null,
      stoppedAt: null,
      crossEpoch: false,
    })
  },
  add: (item) => {
    const { network, epoch, items, crossEpoch } = get()
    // 跨 epoch 的旧草稿不能被追加：先清掉，再存新项，避免新旧混批。
    const base = crossEpoch ? [] : items
    const next = [...base, item]
    writeStorage(keyOf(network, epoch), next)
    set({ items: next, batch: null, stoppedAt: null, crossEpoch: false })
  },
  remove: (id) => {
    const { network, epoch, items, states } = get()
    const next = items.filter((item) => item.id !== id)
    writeStorage(keyOf(network, epoch), next)
    const nextStates = { ...states }
    delete nextStates[id]
    set({ items: next, states: nextStates })
  },
  clear: () => {
    const { network, epoch } = get()
    writeStorage(keyOf(network, epoch), [])
    set({ items: [], states: {}, batch: null, stoppedAt: null })
  },
  setState: (id, state) => set((current) => ({ states: { ...current.states, [id]: state } })),
  setBatch: (batch, stoppedAt) => set({ batch, stoppedAt }),
  dropSubmitted: (ids) => {
    const { network, epoch, items } = get()
    const remove = new Set(ids)
    const next = items.filter((item) => !remove.has(item.id))
    writeStorage(keyOf(network, epoch), next)
    set({ items: next })
  },
}))

/**
 * 跨 epoch 检查：草稿键里的 epoch 与当前 head 不同时整批失效。
 *
 * 服务端 `check_header` 会回 `MANAGEMENT_DENIED`，界面提前标出来，避免用户白跑一遍。
 */
export function checkEpoch(boundEpoch: string, headEpoch: string | undefined): boolean {
  return boundEpoch !== '' && headEpoch !== undefined && boundEpoch !== headEpoch
}

/** 导出为可交给 CLI 或其他管理员查看的 JSON；不含任何签名材料。 */
export function exportDraft(network: string, epoch: string, items: readonly DraftItem[]): string {
  return JSON.stringify(
    {
      kind: 'apiary.governance.draft',
      exported_at: new Date().toISOString(),
      network,
      epoch,
      items: items.map((item) => ({
        kind: item.kind,
        action: item.action,
        expected_op: item.expectedOp,
        resource: item.resource,
        summary: item.summary,
      })),
    },
    null,
    2,
  )
}
