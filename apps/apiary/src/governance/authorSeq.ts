/**
 * 作者序号的本地水位与「悬挂项」账本。
 *
 * `author_seq` 是管理链的防重放序号。同一 `(principal, author_seq)` 对应两个不同的 op
 * 会被判 `MANAGEMENT_AUTHOR_EQUIVOCATION`，并且该主体被写进 `isolated`——此后所有
 * `permits()` 对它恒假。代价是永久性的，所以这里的规则只有一个：**序号可以留空，
 * 绝不能复用**。
 *
 * 两条来源取大者：
 *
 * - 链上 `management.self.next_author_seq`：已经提交过的最大值 +1。
 * - 本地水位：本机已经签出去的序号。链上值在「已受理、未落盘」时**不会前进**，所以
 *   单看链上值会在批次之间复用同一格。
 *
 * 本地水位是 `localStorage`，会被清空；链上值在排队期间又不动。两者同时落后只剩
 * 一个窗口：水位被清 **且** 上一批仍在本机内存队列里。这一窗口由悬挂账本堵住——
 * 每次提交前先对上一批已发出但未确认的 op 查一次 `op_status`，仍 `queued` 就拒绝
 * 开新批次。
 *
 * 这个模块不读 DOM、不读时间，输入输出都是值，便于直接测。
 */

/**
 * 本次提交应使用的作者序号起点。
 *
 * 参数都是「本机已知的最大值」或「下一个可用值」，返回下一个可用值；无法得出安全
 * 结论时返回 `null`，调用方必须据此拒绝提交。
 *
 * - `chainNext`：链上 `next_author_seq`，读不到为 `null`。
 * - `localHigh`：本地已用掉的最高序号，`0` 表示没有记录。
 * - `hungHigh`：悬挂账本里最高的序号，`0` 表示没有悬挂项。
 *
 * 取舍：`chainNext` 与 `localHigh + 1` 取大者，再与 `hungHigh + 1` 取大者。链上值
 * 可能落后于本地（排队中），本地可能被清空，悬挂账本可能被清空——三者取大者，任何
 * 一个还在就能挡住复用。
 */
export function nextAuthorSeq(
  chainNext: string | null,
  localHigh: number,
  hungHigh: number,
): string | null {
  const chain = chainNext === null ? null : Number(chainNext)
  if (chain !== null && (!Number.isSafeInteger(chain) || chain <= 0)) return null
  if (!Number.isSafeInteger(localHigh) || localHigh < 0) return null
  if (!Number.isSafeInteger(hungHigh) || hungHigh < 0) return null
  if (chain === null && localHigh === 0 && hungHigh === 0) return null
  const sequence = Math.max(chain ?? 1, localHigh + 1, hungHigh + 1)
  return Number.isSafeInteger(sequence) && sequence > 0 ? String(sequence) : null
}

/** 一次提交会占用的序号区间：起点与末位（都包含）。 */
export interface SeqRange {
  start: number
  high: number
}

/** 由起点与数量算区间；越界返回 `null`。 */
export function seqRange(start: string, count: number): SeqRange | null {
  const begin = Number(start)
  if (!Number.isSafeInteger(begin) || begin <= 0) return null
  if (!Number.isSafeInteger(count) || count <= 0) return null
  const high = begin + count - 1
  return Number.isSafeInteger(high) && high > 0 ? { start: begin, high } : null
}

/**
 * 一条悬挂项：已发出、尚未观察到落盘的 op。
 *
 * 只记 `op_id` 与它占用的序号区间——够用来回答「下一批能不能用这些序号」，不含任何
 * 凭证或签名材料。
 */
export interface HungOp {
  id: string
  /** 草稿项 id：把悬挂账本与队列行对上，刷新后仍能显示「等待管理根」。 */
  item_id: string
  op_id: string | null
  /** 提交结果未知时尚无 op_id，按原请求键标识，用签名摘要核对日志。 */
  requestKey?: string
  signatureDigest?: string
  /** 该 op 占用的 `author_seq`。 */
  author_seq: string
  /** 发出时的批次序号，仅用于展示。 */
  batch: number
  /** 发出时间（毫秒），用于展示「等了多久」。 */
  at: number
}

/**
 * `op_status` 的观察结果。`frozen` 是查询本身失败且错误码为
 * `MANAGEMENT_UNAVAILABLE`：管理面已冻结，连「本机见没见过」都无法确认。
 */
export type HungVerdict = 'committed' | 'queued' | 'unknown' | 'frozen'

/**
 * 悬挂账本对提交的裁决。
 *
 * `unknown` 与 `queued` 都阻断：`unknown` 意味着本机没见过这条 op（进程重启丢了内存
 * 队列，或该 op 从未到达），此时重新提交会用同一格序号；`queued` 意味着它还在队列里。
 * 两种情况都不能开新批次，但文案不同——不能把「没见过」说成「还在等」。
 */
export interface HungGate {
  blocked: boolean
  /** 阻断原因，`blocked` 为真时可展示。 */
  reason: string | null
  /** 已被 `op_status` 确认为 committed 的项，调用方应从账本里删掉。 */
  settled: string[]
  /** 最高悬挂序号，作为水位下限。 */
  high: number
}

export function gateHung(
  hung: readonly HungOp[],
  verdicts: Readonly<Record<string, HungVerdict>>,
): HungGate {
  const settled: string[] = []
  let queued = 0
  let unknown = 0
  let frozen = 0
  let high = 0
  for (const entry of hung) {
    const verdict = verdicts[entry.op_id ?? entry.id] ?? 'unknown'
    if (verdict === 'committed') {
      settled.push(entry.id)
      continue
    }
    if (verdict === 'frozen') frozen += 1
    else if (verdict === 'queued') queued += 1
    else unknown += 1
    const sequence = Number(entry.author_seq)
    if (Number.isSafeInteger(sequence) && sequence > high) high = sequence
  }
  if (frozen > 0) {
    return {
      blocked: true,
      reason: `管理面已冻结，上一批有 ${frozen} 项操作状态无法确认——可能已落盘，也可能未落盘。先恢复管理面，再用 ${'`management.commits`'} 核对；不要重提。`,
      settled,
      high,
    }
  }
  if (queued > 0) {
    return {
      blocked: true,
      reason: `上一批仍有 ${queued} 项在本机提交队列中，尚未落盘。等待管理根签章或确认后再提交——此时重新提交会复用同一个作者序号。`,
      settled,
      high,
    }
  }
  if (unknown > 0) {
    return {
      blocked: true,
      reason: `上一批有 ${unknown} 项结果未知，本机可能未见过该操作。请核对提交日志，不要重提。`,
      settled,
      high,
    }
  }
  return { blocked: false, reason: null, settled, high }
}
