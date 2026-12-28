/**
 * 把 [`submitBatch`] 接到草稿队列的运行态上。
 *
 * 页面只调用 `run()`；失败即停、不重试、保留已完成 op_id 的行为全部在引擎里实现，
 * 这里只负责把每个事件翻译成队列状态与回执行。
 */

import { useCallback, useRef, useState } from 'react'
import { actionError } from '../shell/ActionError'
import { rpcCode } from '../lib/query'
import { KIND_LABEL } from './model'
import type { DraftItem } from './model'
import { useDraftQueue } from './draft'
import type { BatchOutcome } from './draft'
import { submitBatch } from './submit'
import { useConnection } from '../state/connection'
import type { Snapshot, SubmitContext } from './submit'

export interface SubmitOptions {
  items: readonly DraftItem[]
  snapshot: Snapshot
  authorPublic: string
  authorSeq: string
  /** 逐项解析该动作的 capability proof；`null` 表示不可提交。 */
  proofFor: (item: DraftItem) => string | null
  /** 提交前的整批预检结论；非空则不启动。 */
  preflight: string | null
}

export interface UseSubmitResult {
  busy: boolean
  run: (options: SubmitOptions) => Promise<void>
  /** 首项失败时的说明；成功后为 `null`。 */
  failure: string | null
}

export function useGovernanceSubmit(): UseSubmitResult {
  const [busy, setBusy] = useState(false)
  const [failure, setFailure] = useState<string | null>(null)
  const abort = useRef<AbortController | null>(null)
  const setState = useDraftQueue((state) => state.setState)
  const setBatch = useDraftQueue((state) => state.setBatch)
  const dropSubmitted = useDraftQueue((state) => state.dropSubmitted)
  const recordHung = useDraftQueue((state) => state.recordHung)

  const run = useCallback(
    async (options: SubmitOptions) => {
      if (options.preflight || options.items.length === 0 || abort.current) return
      const controller = new AbortController()
      abort.current = controller
      useConnection.getState().setSwitchBlocked(true)
      setBusy(true)
      setFailure(null)
      const outcomes: BatchOutcome[] = []
      const context: SubmitContext = {
        snapshot: options.snapshot,
        authorPublic: options.authorPublic,
        authorSeq: options.authorSeq,
        proofFor: options.proofFor,
        issued: String(Math.floor(Date.now() / 1000)),
      }
      // 只把「本机已提交」的项移出草稿；「等待管理根」仍在队列里，计入在途。
      const committedIds: string[] = []
      try {
        for (const item of options.items) setState(item.id, 'draft')
        const result = await submitBatch(
          options.items,
          context,
          (event, meta) => {
            const index = options.items.findIndex((item) => item.id === event.item.id)
            switch (event.kind) {
              case 'accepted':
                outcomes.push({
                  index,
                  item: event.item,
                  opId: event.opId,
                  state: 'queued',
                  detail: '已受理，正在等待本机落盘',
                })
                setBatch([...outcomes], null)
                break
              case 'committed':
                committedIds.push(event.item.id)
                replaceOutcome(outcomes, index, {
                  index,
                  item: event.item,
                  opId: event.opId,
                  state: 'committed',
                  ...(event.status?.committed ? { materialized: event.status.materialized } : {}),
                  detail: `本机已提交 · seq ${event.status?.commit?.seq ?? '—'}`,
                })
                setBatch([...outcomes], null)
                break
              case 'unknown':
                outcomes.push({
                  index,
                  item: event.item,
                  opId: null,
                  state: 'unknown',
                  detail: actionError('RESULT_UNKNOWN').message,
                })
                recordHung({
                  item_id: event.item.id,
                  op_id: null,
                  requestKey: event.requestKey,
                  signatureDigest: event.signatureDigest,
                  author_seq: meta.authorSeq,
                  batch: index + 1,
                  at: Date.now(),
                })
                setState(event.item.id, 'queued')
                break
              case 'queued':
                replaceOutcome(outcomes, index, {
                  index,
                  item: event.item,
                  opId: event.opId,
                  state: event.status ? 'queued' : 'unknown',
                  detail: event.status ? '已受理，等待管理根' : '已受理，提交结果未知',
                })
                setState(event.item.id, 'queued')
                // 已发出但未观察到落盘：记进悬挂账本，下次提交前必须先结算。
                recordHung({
                  item_id: event.item.id,
                  op_id: event.opId,
                  author_seq: meta.authorSeq,
                  batch: index + 1,
                  at: Date.now(),
                })
                setBatch([...outcomes], null)
                break
              case 'stale':
                outcomes.push({
                  index,
                  item: event.item,
                  opId: null,
                  state: 'failed',
                  detail: `已过期：${event.reason}`,
                })
                setState(event.item.id, 'stale')
                setBatch([...outcomes], index)
                setFailure(`${KIND_LABEL[event.item.kind]}：${event.reason}`)
                break
              case 'failed':
                outcomes.push({
                  index,
                  item: event.item,
                  opId: null,
                  state: 'failed',
                  detail: event.code ? actionError(event.code).message : event.reason,
                })
                setState(event.item.id, 'failed')
                setBatch([...outcomes], index)
                setFailure(event.code ? `${actionError(event.code).title}：${actionError(event.code).message}` : `${KIND_LABEL[event.item.kind]}：${event.reason}`)
                break
              case 'prepared':
                setState(event.item.id, 'pending')
                break
              case 'signed':
                break
            }
          },
          { signal: controller.signal },
        )
        setBatch(outcomes, result.stoppedAt)
        // 只移出已落盘的项。排队的 op 若留在草稿里被再提交一次，op 完全相同
        // （同 author_seq / issued / action，id 也一样），服务端会幂等回读，不会产生
        // 第二个 op；但界面不应把它再算进「本批」。
        if (committedIds.length > 0) dropSubmitted(committedIds)
      } catch (error) {
        setFailure(rpcCode(error) ? `${actionError(rpcCode(error)).title}：${actionError(rpcCode(error)).message}` : error instanceof Error ? error.message : '提交失败')
      } finally {
        setBusy(false)
        useConnection.getState().setSwitchBlocked(false)
        abort.current = null
      }
    },
    [dropSubmitted, recordHung, setBatch, setState],
  )

  return { busy, run, failure }
}

function replaceOutcome(outcomes: BatchOutcome[], index: number, next: BatchOutcome): void {
  const at = outcomes.findIndex((entry) => entry.index === index)
  if (at >= 0) outcomes[at] = next
  else outcomes.push(next)
}
