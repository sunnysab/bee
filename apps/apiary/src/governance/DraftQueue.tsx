/**
 * 草稿队列：待提交的一批 op。
 *
 * 表头只写「本批 N 个 op」；提交前给一屏两列预览（提交前 / 提交后）；提交严格串行，
 * 失败即停，已完成项的 op_id 保留在回执里，不自动重试。第三层状态条与提交日志共用
 * [`StatusStrip`]。
 *
 * 草稿只存意图，不存签名。跨 epoch 或目标版本变化时整批/单项标「已过期」，禁止提交。
 */

import { useState } from 'react'
import { AlertTriangle, CheckCircle2, Download, Trash2, XCircle } from 'lucide-react'
import { shortHex } from '../lib/format'
import { Button } from '../shell/controls'
import { Dot, Empty, Section } from '../shell/primitives'
import { cn } from '../lib/cn'
import type { Head } from '../api/types'
import { KIND_LABEL } from './model'
import type { DraftItem } from './model'
import { exportDraft, useDraftQueue } from './draft'
import type { HungOp } from './authorSeq'
import type { BatchOutcome, ItemState } from './draft'
import { StatusStrip } from './StatusStrip'
import type { StatusLayers } from './StatusStrip'
import { InfoBar } from './Fields'

const STATE_LABEL: Record<ItemState, string> = {
  draft: '待提交',
  pending: '提交中',
  committed: '本机已提交',
  queued: '等待治理根',
  stale: '已过期',
  failed: '未提交',
}

const STATE_TONE: Record<ItemState, 'success' | 'warning' | 'destructive' | 'idle'> = {
  draft: 'idle',
  pending: 'warning',
  committed: 'success',
  queued: 'warning',
  stale: 'warning',
  failed: 'destructive',
}

export interface QueueProps {
  /** 悬挂项：上一批已发出、尚未确认落盘；按 `item_id` 对齐队列行。 */
  hung: readonly HungOp[]
  /** 目标版本检查：返回过期原因，`null` 表示仍可提交。 */
  staleness: (item: DraftItem) => string | null
  /** 提交前对整批的预检结论。 */
  preflight: string | null
  busy: boolean
  onSubmit: () => void
  head: Head | null
  /** 提交按钮是否因只读被禁；与 `preflight` 分开，避免把权限问题说成版本问题。 */
  submitDisabledReason: string | null
  localRoot: boolean
}

export function DraftQueue({
  staleness,
  preflight,
  busy,
  onSubmit,
  head,
  submitDisabledReason,
  localRoot,
  hung,
}: QueueProps) {
  const items = useDraftQueue((state) => state.items)
  const states = useDraftQueue((state) => state.states)
  const batch = useDraftQueue((state) => state.batch)
  const stoppedAt = useDraftQueue((state) => state.stoppedAt)
  const remove = useDraftQueue((state) => state.remove)
  const clear = useDraftQueue((state) => state.clear)
  const network = useDraftQueue((state) => state.network)
  const epoch = useDraftQueue((state) => state.epoch)
  const [previewing, setPreviewing] = useState(false)

  if (items.length === 0 && !batch) {
    return (
      <Section title="草稿队列">
        <Empty>草稿为空。在上方表单里起草，加入草稿后再一起提交。</Empty>
      </Section>
    )
  }

  // 在途项已经发出去了，不算进「本批」——否则表头会比实际能提交的多。
  const hungIds = new Set(hung.map((entry) => entry.item_id))
  const pending = items.filter((item) => !hungIds.has(item.id))
  const staleCount = pending.filter((item) => staleness(item) !== null).length
  const blocked = submitDisabledReason ?? preflight

  return (
    <Section
      title="草稿队列"
      meta={
        <span className="flex flex-wrap items-center gap-x-3 gap-y-1">
          <span>
            本批 <span className="tabular-nums text-[var(--fg)]">{pending.length}</span> 个 op
          </span>
          {staleCount > 0 ? (
            <span className="text-[var(--warning-text)]">{staleCount} 项已过期</span>
          ) : null}
        </span>
      }
      actions={
        <div className="flex items-center gap-3">
          <button
            type="button"
            onClick={() => setPreviewing((open) => !open)}
            disabled={items.length === 0}
            className="h-[34px] text-[15px] text-[var(--muted-fg)] hover:text-[var(--fg)] disabled:opacity-45"
          >
            {previewing ? '收起预览' : '提交前预览'}
          </button>
          <button
            type="button"
            onClick={clear}
            disabled={items.length === 0 || busy}
            className="h-[34px] text-[15px] text-[var(--muted-fg)] hover:text-[var(--fg)] disabled:opacity-45"
          >
            清空
          </button>
        </div>
      }
    >
      {blocked ? (
        <InfoBar
          tone={hung.length > 0 ? 'warning' : staleCount > 0 ? 'warning' : 'denied'}
          title={
            hung.length > 0
              ? '上一批未确认落盘，暂停提交'
              : staleCount > 0
                ? '草稿中有过期项，整批暂停提交'
                : '提交已禁用'
          }
        >
          {blocked}
        </InfoBar>
      ) : null}

      {previewing && items.length > 0 ? (
        <Preview items={items} head={head} staleness={staleness} />
      ) : null}

      <ul className="flex flex-col gap-2">
        {items.map((item, index) => {
          const state = stateOf(item, states, batch, stoppedAt, hung)
          const stale = staleness(item)
          return (
            <li
              key={item.id}
              className="flex flex-col gap-1 rounded-[var(--radius-control)] bg-[var(--panel)] px-3 py-2"
            >
              <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
                <span className="w-5 shrink-0 tabular-nums text-[12.5px] text-[var(--subtle-fg)]">
                  {index + 1}
                </span>
                <span className="shrink-0 text-[15px]">{KIND_LABEL[item.kind]}</span>
                <span className="min-w-0 flex-1 truncate font-mono text-[12.5px] text-[var(--muted-fg)]">
                  {item.summary}
                </span>
                <span className="flex shrink-0 items-center gap-1.5 text-[12.5px]">
                  <Dot tone={STATE_TONE[state]} />
                  {STATE_LABEL[state]}
                </span>
                <button
                  type="button"
                  aria-label="从草稿移除"
                  disabled={busy}
                  onClick={() => remove(item.id)}
                  className="shrink-0 text-[var(--muted-fg)] hover:text-[var(--destructive-text)] disabled:opacity-45"
                >
                  <Trash2 size={14} strokeWidth={1.75} />
                </button>
              </div>
              {stale ? (
                <span className="pl-8 text-[12.5px] text-[var(--warning-text)]">{stale}</span>
              ) : null}
              {state === 'queued' ? (
                <div className="pl-8">
                  <StatusStrip layers={queuedLayers(localRoot)} compact />
                </div>
              ) : null}
            </li>
          )
        })}
      </ul>

      {batch ? <Receipt batch={batch} stoppedAt={stoppedAt} localRoot={localRoot} /> : null}

      <div className="flex flex-wrap items-center justify-between gap-3">
        <span className="text-[12.5px] text-[var(--muted-fg)]">
          一次提交一个 op；失败即停，不自动重试。每项消耗 1 op 额度。
        </span>
        <div className="flex items-center gap-2">
          <Button
            variant="secondary"
            size="sm"
            icon={<Download size={16} strokeWidth={1.75} />}
            disabled={items.length === 0}
            onClick={() => download(network, epoch, items)}
          >
            导出 JSON
          </Button>
          <Button
            variant="primary"
            size="sm"
            disabled={pending.length === 0 || blocked !== null || busy}
            onClick={onSubmit}
          >
            {busy ? '提交中…' : `提交本批（${pending.length}）`}
          </Button>
        </div>
      </div>
    </Section>
  )
}

function stateOf(
  item: DraftItem,
  states: Record<string, ItemState>,
  batch: BatchOutcome[] | null,
  stoppedAt: number | null,
  hung: readonly HungOp[],
): ItemState {
  const known = states[item.id]
  if (known !== undefined) return known
  // 悬挂账本是持久化的：刷新后内存态归零，但这条 op 已经发出去了，不能显示成「待提交」。
  if (hung.some((entry) => entry.item_id === item.id)) return 'queued'
  if (!batch) return 'draft'
  const outcome = batch.find((entry) => entry.item.id === item.id)
  if (!outcome) return 'draft'
  if (outcome.state === 'committed') return 'committed'
  if (outcome.state === 'queued') return 'queued'
  if (outcome.state === 'failed') return 'failed'
  if (stoppedAt !== null && outcome.index >= stoppedAt) return 'draft'
  return 'draft'
}

function queuedLayers(localRoot: boolean): StatusLayers {
  return {
    accepted: true,
    queued: true,
    committed: false,
    materialized: false,
    commit: null,
    head: null,
    localRoot,
    opId: null,
  }
}

/** 一屏两列：左「提交前」右「提交后」，每行一条 op。 */
function Preview({
  items,
  head,
  staleness,
}: {
  items: readonly DraftItem[]
  head: Head | null
  staleness: (item: DraftItem) => string | null
}) {
  return (
    <div className="flex flex-col gap-2">
      <div className="flex flex-col gap-1">
        {items.map((item, index) => {
          const stale = staleness(item)
          return (
            <div
              key={item.id}
              className={cn(
                'grid grid-cols-1 gap-x-4 gap-y-1 rounded-[var(--radius-control)] bg-[var(--panel)] px-3 py-2 md:grid-cols-[28px_144px_minmax(0,1fr)_minmax(0,1fr)]',
                stale && 'opacity-60',
              )}
            >
              <span className="tabular-nums text-[12.5px] text-[var(--subtle-fg)]">{index + 1}</span>
              <span className="text-[15px]">{KIND_LABEL[item.kind]}</span>
              <span className="min-w-0 break-words text-[15px]">
                <span className="text-[12.5px] text-[var(--muted-fg)]">提交前：</span>
                <span className="text-[var(--muted-fg)]">{item.before}</span>
              </span>
              <span className="min-w-0 break-words text-[15px]">
                <span className="text-[12.5px] text-[var(--muted-fg)]">提交后：</span>
                {item.summary}
              </span>
            </div>
          )
        })}
      </div>
      <p className="text-[12.5px] text-[var(--muted-fg)]">
        预览基于本机 head <span className="font-mono">{head?.seq ?? '—'}</span>。提交时若 head
        已前进，涉及删除/撤销的项会因目标版本变化被拒绝——这是保护，不是错误。
      </p>
    </div>
  )
}

/** 批次回执：成功项保留 op_id，失败项给出原因，整批停在哪一项。 */
function Receipt({
  batch,
  stoppedAt,
  localRoot,
}: {
  batch: BatchOutcome[]
  stoppedAt: number | null
  localRoot: boolean
}) {
  if (batch.length === 0) return null
  return (
    <Section title="本批结果">
      <ul className="flex flex-col gap-2">
        {batch.map((entry) => {
          const committed = entry.state === 'committed'
          const queued = entry.state === 'queued'
          const failed = entry.state === 'failed'
          const Icon = failed ? XCircle : committed || queued ? CheckCircle2 : AlertTriangle
          const tone = failed
            ? 'text-[var(--destructive-text)]'
            : queued
              ? 'text-[var(--warning-text)]'
              : 'text-[var(--success-text)]'
          return (
            <li key={entry.item.id} className="flex flex-col gap-1 rounded-[var(--radius-control)] bg-[var(--panel)] px-3 py-2">
              <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
                <span className="w-5 shrink-0 tabular-nums text-[12.5px] text-[var(--subtle-fg)]">
                  {entry.index + 1}
                </span>
                <Icon size={16} strokeWidth={1.75} className={cn('shrink-0', tone)} aria-hidden />
                <span className="shrink-0 text-[15px]">{KIND_LABEL[entry.item.kind]}</span>
                <span className="min-w-0 flex-1 truncate text-[12.5px] text-[var(--muted-fg)]">
                  {entry.detail}
                </span>
                {entry.opId ? (
                  <span className="shrink-0 font-mono text-[12.5px] text-[var(--muted-fg)]">
                    op {shortHex(entry.opId)}
                  </span>
                ) : null}
              </div>
              {entry.state === 'committed' || entry.state === 'queued' ? (
                <div className="pl-8">
                  <StatusStrip
                    compact
                    layers={{
                      accepted: true,
                      queued: entry.state === 'queued',
                      committed: entry.state === 'committed',
                      materialized: false,
                      commit: null,
                      head: null,
                      localRoot,
                      opId: entry.opId,
                    }}
                  />
                </div>
              ) : null}
            </li>
          )
        })}
      </ul>
      {stoppedAt !== null ? (
        <p className="text-[12.5px] text-[var(--muted-fg)]">
          整批在第 {stoppedAt + 1} 项停止；其余项仍留在草稿里，未提交。不自动重试。
        </p>
      ) : null}
    </Section>
  )
}

function download(network: string, epoch: string, items: readonly DraftItem[]): void {
  const blob = new Blob([exportDraft(network, epoch, items)], { type: 'application/json' })
  const url = URL.createObjectURL(blob)
  const anchor = document.createElement('a')
  anchor.href = url
  anchor.download = `apiary-governance-draft-${new Date().toISOString().slice(0, 10)}.json`
  anchor.click()
  URL.revokeObjectURL(url)
}
