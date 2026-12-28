/**
 * 管理草稿队列：只存「意图」，不存签名材料。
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
import { gateHung, nextAuthorSeq, seqRange } from './authorSeq.ts'
import type { HungGate, HungOp, HungVerdict } from './authorSeq'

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

/** 悬挂账本：已发出、尚未观察到落盘的 op，按 op_id 去重。 */
const HUNG = `${PREFIX}.hung`

/** 一次批次的结果，留在内存里供回执展示；只存 op_id 与状态。 */
export interface BatchOutcome {
  index: number
  item: DraftItem
  opId: string | null
  state: 'queued' | 'committed' | 'unknown' | 'failed'
  materialized?: boolean
  detail: string
}

interface DraftState {
  /** 已用掉的最高 `author_seq`；`0` 表示还没有记录。 */
  authorSeqHigh: number
  /**
   * 认领一段作者序号：起点取链上值、本地水位、悬挂序号三者中的最大值。
   *
   * 一次认领整批（而不是每项认一次）：即使批次中途停下，后面没提交的序号也一起作废，
   * 下一批从更后面开始。序号空号是合法的（服务端只拒绝「同号不同 op」），复用才是
   * 致命的——所以宁可留洞。
   *
   * `nextFromChain` 是本批开始时**重读**的 `management.self.next_author_seq`，不是
   * 挂载时的旧值。
   */
  claimAuthorSeq: (nextFromChain: string | null, count: number) => string | null
  /** 悬挂账本：本次会话可见的未确认 op。 */
  hung: HungOp[]
  /** 把一项记进悬挂账本（提交受理后、观察落盘前）。 */
  recordHung: (entry: Omit<HungOp, 'id'>) => void
  /** 用 `op_status` 的结果结算悬挂项；仍 queued/unknown 的保留。 */
  settleHung: (verdicts: Readonly<Record<string, HungVerdict>>) => HungGate
  /** 清空悬挂账本（用户明确核对后）。 */
  clearHung: () => void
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
  resetBinding: () => void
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

function ledgerKey(base: string, network: string): string {
  return network ? `${base}.${network}` : base
}

// Legacy ledgers had no network identity. Retain them as a conservative fallback.
function readWatermark(network: string): number {
  try {
    const raw = window.localStorage.getItem(ledgerKey(WATERMARK, network)) ?? window.localStorage.getItem(WATERMARK)
    if (!raw) return 0
    const value = Number(raw)
    return Number.isSafeInteger(value) && value > 0 ? value : 0
  } catch {
    return 0
  }
}

function writeWatermark(network: string, value: number): void {
  try {
    window.localStorage.setItem(ledgerKey(WATERMARK, network), String(value))
  } catch {
    // 存不下就只能靠内存值；本次会话内仍然单调。
  }
}

function readHung(network: string): HungOp[] {
  try {
    const raw = window.localStorage.getItem(ledgerKey(HUNG, network)) ?? window.localStorage.getItem(HUNG)
    if (!raw) return []
    const parsed: unknown = JSON.parse(raw)
    if (!Array.isArray(parsed)) return []
    return parsed.filter((value): value is HungOp => {
      if (typeof value !== 'object' || value === null) return false
      const entry = value as Record<string, unknown>
      return (
        typeof entry.id === 'string' &&
        typeof entry.item_id === 'string' &&
        (typeof entry.op_id === 'string' ||
          (entry.op_id === null && typeof entry.requestKey === 'string' && typeof entry.signatureDigest === 'string')) &&
        typeof entry.author_seq === 'string' &&
        typeof entry.batch === 'number' &&
        typeof entry.at === 'number'
      )
    })
  } catch {
    return []
  }
}

function writeHung(network: string, hung: readonly HungOp[]): void {
  try {
    const key = ledgerKey(HUNG, network)
    if (!network && hung.length === 0) window.localStorage.removeItem(key)
    else window.localStorage.setItem(key, JSON.stringify(hung))
  } catch {
    // 同上：内存账本仍生效，只是刷新后会丢。
  }
}

function highestHung(hung: readonly HungOp[]): number {
  let high = 0
  for (const entry of hung) {
    const sequence = Number(entry.author_seq)
    if (Number.isSafeInteger(sequence) && sequence > high) high = sequence
  }
  return high
}

export const useDraftQueue = create<DraftState>((set, get) => ({
  network: '',
  epoch: '',
  items: readStorage(PENDING),
  authorSeqHigh: readWatermark(''),
  hung: readHung(''),
  claimAuthorSeq: (nextFromChain, count) => {
    const start = nextAuthorSeq(
      nextFromChain,
      get().authorSeqHigh,
      highestHung(get().hung),
    )
    if (start === null) return null
    const range = seqRange(start, count)
    if (range === null) return null
    writeWatermark(get().network, range.high)
    set({ authorSeqHigh: range.high })
    return String(range.start)
  },
  recordHung: (entry) => {
    const id = entry.op_id ?? entry.requestKey
    if (!id) throw new Error('缺少操作或请求标识')
    const next = [
      ...get().hung.filter((known) => known.id !== id),
      { ...entry, id },
    ]
    writeHung(get().network, next)
    set({ hung: next })
  },
  settleHung: (verdicts) => {
    const gate = gateHung(get().hung, verdicts)
    const settled = new Set(gate.settled)
    if (settled.size > 0) {
      const { network, epoch, items, states, hung } = get()
      const ids = new Set(hung.filter((entry) => settled.has(entry.id)).map((entry) => entry.item_id))
      const remaining = items.filter((item) => !ids.has(item.id))
      const next = hung.filter((entry) => !settled.has(entry.id))
      const nextStates = { ...states }
      for (const id of ids) delete nextStates[id]
      writeStorage(keyOf(network, epoch), remaining)
      writeHung(network, next)
      set({ hung: next, items: remaining, states: nextStates })
    }
    return gate
  },
  clearHung: () => {
    writeHung(get().network, [])
    set({ hung: [] })
  },
  states: {},
  batch: null,
  stoppedAt: null,
  crossEpoch: false,
  resetBinding: () => set({ network: '', epoch: '', items: [], authorSeqHigh: 0, hung: [], states: {}, batch: null, stoppedAt: null, crossEpoch: false }),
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
        authorSeqHigh: readWatermark(network),
        hung: readHung(network),
        states: {},
        batch: null,
        stoppedAt: null,
        crossEpoch: false,
      })
      return
    }
    if (current.network !== network) {
      set({ network, epoch, items: readStorage(keyOf(network, epoch)), authorSeqHigh: readWatermark(network), hung: readHung(network), states: {}, batch: null, stoppedAt: null, crossEpoch: false })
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
