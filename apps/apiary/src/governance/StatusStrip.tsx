/**
 * 三层状态条：已受理 → 本机已提交 → 对端未知。
 *
 * 每一层的文案与判定严格照 `governance-ui.md` §2.2。第三层永远是空心点，因为
 * `observability.nodes` 对远端只给 `node_id`/`member`，head 恒为 `null`——本机读不到
 * 别人的状态，界面就不假装知道。
 *
 * 提交回执与提交日志共用这一份组件，避免两处各写一套文案。
 */

import type { Head } from '../api/types'
import { shortHex } from '../lib/format'
import { Dot } from '../shell/primitives'

export interface StatusLayers {
  accepted: boolean
  queued: boolean
  committed: boolean
  materialized: boolean
  /** `commit` 来自 `op_status`；排队时为空。 */
  commit: { seq: string; commit_id: string } | null
  head: Head | null
  /** 本机是否治理根；非根时 L1 的说明不同。 */
  localRoot: boolean
  opId: string | null
}

/**
 * 一行三格。`compact` 用于草稿队列行内，只画点与短句；完整版带副文案与 op_id。
 */
export function StatusStrip({ layers, compact = false }: { layers: StatusLayers; compact?: boolean }) {
  const committedText = layers.commit
    ? `本机已提交 · seq ${layers.commit.seq}`
    : '本机已提交'
  const committedSub = layers.commit
    ? `commit ${shortHex(layers.commit.commit_id, 6, 4)}；本机磁盘已确认`
    : '本机磁盘已确认'

  return (
    <ol
      className={
        compact
          ? 'flex flex-wrap items-center gap-x-4 gap-y-1 text-[12.5px]'
          : 'flex flex-col gap-1'
      }
    >
      <li className="flex min-w-0 items-center gap-2">
        <Dot tone={layers.accepted ? 'success' : 'idle'} />
        <span className="min-w-0">
          {layers.accepted ? (
            layers.queued && !layers.localRoot ? (
              <span>
                已受理，等待治理根
                {compact ? null : (
                  <span className="ml-2 text-[12.5px] text-[var(--muted-fg)]">
                    本机不是治理根，需由根签章后才会落盘；本机无法判断根是否在线
                  </span>
                )}
              </span>
            ) : (
              <span>
                已受理
                {compact ? null : (
                  <span className="ml-2 text-[12.5px] text-[var(--muted-fg)]">
                    已进入本机提交队列，尚在磁盘上不可见
                  </span>
                )}
              </span>
            )
          ) : (
            <span className="text-[var(--muted-fg)]">未提交</span>
          )}
        </span>
      </li>

      <li className="flex min-w-0 items-center gap-2">
        <Dot tone={layers.committed ? 'success' : 'idle'} />
        <span className="min-w-0">
          {layers.committed ? (
            <span>
              {committedText}
              {layers.materialized ? (
                <span className="ml-2 text-[12.5px] text-[var(--success-text)]">已生效</span>
              ) : null}
              {compact ? null : (
                <span className="ml-2 text-[12.5px] text-[var(--muted-fg)]">{committedSub}</span>
              )}
            </span>
          ) : (
            <span className="text-[var(--muted-fg)]">本机尚未落盘</span>
          )}
        </span>
      </li>

      {/* 第三格永远不可点击、永远是空心点：这是唯一一处「没有数据也要显示」的地方。 */}
      <li className="flex min-w-0 items-center gap-2">
        <span
          aria-hidden
          className="inline-block size-1.5 shrink-0 rounded-full border border-[var(--subtle-fg)]"
        />
        <span className="min-w-0">
          对端未知
          {compact ? null : (
            <span className="ml-2 text-[12.5px] text-[var(--muted-fg)]">
              本机只知道自己。其他成员是否收到，无法从本机读取
            </span>
          )}
        </span>
      </li>
    </ol>
  )
}
