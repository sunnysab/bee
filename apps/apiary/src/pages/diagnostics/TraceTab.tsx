import { zodResolver } from '@hookform/resolvers/zod'
import { Route, ShieldCheck, Timer } from 'lucide-react'
import { useMemo, useState } from 'react'
import { useForm } from 'react-hook-form'
import { z } from 'zod'
import type { PathRecord } from '../../api/types'
import { useNeighbors } from '../../api/queries'
import { formatMicros, shortHex } from '../../lib/format'
import { Empty, FactRow, Section } from '../../shell/primitives'
import { Button } from '../../shell/controls'
import { cn } from '../../lib/cn'

const traceSchema = z.object({
  target: z.string().regex(/^[0-9a-f]{64}$/i, '请选择一个目标节点'),
})

type TraceInput = z.infer<typeof traceSchema>

/** 追踪：本机没有专用 probe RPC，结果由 observability.paths 的路径事实推导。 */
export function TraceTab({
  paths,
  localId,
  alias,
}: {
  paths: readonly PathRecord[]
  localId: string | null
  alias: string
}) {
  const neighbors = useNeighbors()
  const [target, setTarget] = useState<string | null>(null)
  const form = useForm<TraceInput>({
    resolver: zodResolver(traceSchema),
    defaultValues: { target: '' },
  })

  const candidates = useMemo(() => {
    const ids = new Set<string>()
    for (const path of paths) ids.add(path.peer)
    for (const neighbor of neighbors.data?.items ?? []) ids.add(neighbor.node)
    return [...ids]
      .filter((id) => id !== localId)
      .sort()
      .map((id) => ({ id, label: shortHex(id, 8, 8) }))
  }, [localId, neighbors.data, paths])

  const result = useMemo(() => {
    if (!target) return null
    const matches = paths.filter((path) => path.peer === target)
    if (matches.length === 0) return { target, path: null as PathRecord | null }
    const direct = matches.find((path) => path.kind === 'direct')
    const path = direct ?? matches[0] ?? null
    return { target, path }
  }, [paths, target])

  const reverse = useMemo(() => {
    if (!localId) return null
    return paths.find((path) => path.peer === localId) ?? null
  }, [localId, paths])

  return (
    <form
      onSubmit={form.handleSubmit((values) => {
        setTarget(values.target.toLowerCase())
      })}
      className="flex flex-col gap-5"
    >
      <div className="flex flex-wrap items-end gap-3 pb-1">
        <label className="flex flex-col gap-1">
          <span className="text-[12.5px] text-[var(--muted-fg)]">从</span>
          <select
            value={localId ?? ''}
            disabled
            className="h-[34px] w-[200px] rounded-[var(--radius-control)] border border-[var(--border-strong)] bg-[var(--surface)] px-2"
          >
            <option value={localId ?? ''}>{alias}（本机）</option>
          </select>
        </label>
        <span className="pb-1.5 text-[var(--subtle-fg)]">→</span>
        <label className="flex min-w-0 flex-col gap-1">
          <span className="text-[12.5px] text-[var(--muted-fg)]">到</span>
          <select
            {...form.register('target')}
            className="h-[34px] w-[200px] rounded-[var(--radius-control)] border border-[var(--border-strong)] bg-[var(--surface)] px-2 font-mono"
          >
            <option value="">选择目标节点</option>
            {candidates.map((candidate) => (
              <option key={candidate.id} value={candidate.id}>
                {candidate.label}
              </option>
            ))}
          </select>
        </label>
        <Button
          variant="primary"
          type="submit"
          disabled={candidates.length === 0}
          className="mb-0"
        >
          开始追踪
        </Button>
        {form.formState.errors.target ? (
          <span className="pb-1.5 text-[var(--destructive-text)]">
            {form.formState.errors.target.message}
          </span>
        ) : null}
        {candidates.length === 0 ? (
          <span className="pb-1.5 text-[var(--muted-fg)]">本机没有可追踪的对端。</span>
        ) : null}
      </div>

      {!result ? (
        <Empty>选择目标后，用本机已有路径事实生成追踪结果。</Empty>
      ) : result.path === null ? (
        <Empty>本机快照中没有到该节点的路径。</Empty>
      ) : (
        <>
          <Section title="路径摘要" icon={<Route size={16} strokeWidth={1.75} />} meta="租约与探测窗口来自本机快照">
            <div className="flex flex-wrap items-center gap-x-4 gap-y-1">
              <span className="font-medium">{result.path.kind}</span>
              <span className="text-[var(--muted-fg)]">{result.path.transport}</span>
              <span>
                RTT {result.path.rtt_us === null ? '—' : formatMicros(result.path.rtt_us)}
              </span>
              <span className="text-[var(--muted-fg)]">
                策略来源 {result.path.rule_origin ?? 'local'}
              </span>
              <span className="text-[var(--muted-fg)]">generation {result.path.generation}</span>
            </div>

            <div className="flex flex-wrap items-center gap-0">
              <HopBox label={alias} detail={`本机 · ${shortHex(localId ?? '')}`} edge />
              <Connector label={result.path.transport} />
              {result.path.next_hop !== result.path.peer ? (
                <>
                  <HopBox
                    label={shortHex(result.path.next_hop)}
                    detail={`下一跳 · ${result.path.transport}`}
                  />
                  <Connector label={result.path.transport} />
                </>
              ) : null}
              <HopBox
                label={shortHex(result.target)}
                detail={`${result.path.transport} · ${
                  result.path.rtt_us === null ? '—' : formatMicros(result.path.rtt_us)
                }`}
                edge
              />
            </div>
          </Section>

          <Section title="判定依据" icon={<ShieldCheck size={16} strokeWidth={1.75} />}>
            <FactRow label="选择原因">
              {result.path.kind === 'direct' ? '本机已有直连路径' : '本机经中继到达'}
            </FactRow>
            <FactRow label="回落原因">{result.path.fallback_reason ?? '无'}</FactRow>
            <FactRow label="策略约束">
              {result.path.route_constraint ?? '无'} / {result.path.family_constraint}
            </FactRow>
            <FactRow label="传输族">{result.path.outer_family}</FactRow>
          </Section>

          <Section title="反向验证" icon={<Timer size={16} strokeWidth={1.75} />}>
            <div className="flex flex-wrap items-center gap-2">
              {reverse ? (
                <>
                  <span>
                    反向路径 {shortHex(reverse.peer)} → {shortHex(localId ?? '')} · {reverse.kind}{' '}
                    {reverse.rtt_us === null ? '—' : formatMicros(reverse.rtt_us)}
                  </span>
                  <span className="text-[var(--success-text)]">一致</span>
                </>
              ) : (
                <span className="text-[var(--muted-fg)]">
                  本机快照没有反向路径记录，无法验证一致性。
                </span>
              )}
            </div>
          </Section>

        </>
      )}
    </form>
  )
}

function HopBox({
  label,
  detail,
  edge,
}: {
  label: string
  detail: string
  edge?: boolean
}) {
  return (
    <div
      className={cn(
        'flex h-14 w-[120px] shrink-0 flex-col justify-center gap-0.5 rounded-[var(--radius-control)] border bg-[var(--panel)] px-2',
        edge ? 'border-[var(--honey)] [border-width:1.5px]' : 'border-[var(--border)]',
      )}
    >
      <span className="truncate font-mono font-medium">{label}</span>
      <span className="truncate text-[12.5px] text-[var(--muted-fg)]">{detail}</span>
    </div>
  )
}

function Connector({ label }: { label: string }) {
  return (
    <div className="flex min-w-10 flex-1 flex-col items-center justify-center gap-0.5 px-1">
      <span className="h-px w-full bg-[var(--border-strong)]" />
      <span className="text-[12.5px] text-[var(--subtle-fg)]">{label}</span>
    </div>
  )
}
