import { ArrowLeftRight, Gauge, Route, Waypoints } from 'lucide-react'
import { useMemo } from 'react'
import type { PathRecord } from '../../api/types'
import { formatMicros, formatRemaining, shortHex } from '../../lib/format'
import { useNow } from '../../lib/hooks'
import { DataTable } from '../../shell/DataTable'
import type { ApiColumn } from '../../shell/DataTable'
import { BarRow, Empty, Metric, MetricCell, MetricRow } from '../../shell/primitives'

interface Row {
  key: string
  peer: string
  nextHop: string
  kind: string
  transport: string
  scheduler: string
  rttUs: number | null
  expiresAtMs: number
  origin: string
  fallback: string
}

function buildColumns(now: number): ReadonlyArray<ApiColumn<Row>> {
  return [
  {
    id: 'peer',
    header: 'peer',
    meta: { width: '140px' },
    cell: ({ row }) => <span className="font-mono text-[12.5px]">{shortHex(row.original.peer)}</span>,
  },
  {
    id: 'next-hop',
    header: '下一跳',
    meta: { width: '140px' },
    cell: ({ row }) => (
      <span className="font-mono text-[12.5px] text-[var(--muted-fg)]">
        {shortHex(row.original.nextHop)}
      </span>
    ),
  },
  {
    id: 'kind',
    header: '类型',
    meta: { width: '80px' },
    cell: ({ row }) => <span>{row.original.kind}</span>,
  },
  {
    id: 'transport',
    header: '传输',
    meta: { width: '80px' },
    cell: ({ row }) => <span>{row.original.transport}</span>,
  },
  {
    id: 'scheduler',
    header: '调度',
    meta: { width: '96px' },
    cell: ({ row }) => (
      <span className="text-[var(--muted-fg)]">{row.original.scheduler}</span>
    ),
  },
  {
    id: 'rtt',
    header: 'RTT',
    meta: { width: '88px', align: 'right' },
    cell: ({ row }) => (
      <span className="tabular-nums">
        {row.original.rttUs === null ? '—' : formatMicros(row.original.rttUs)}
      </span>
    ),
  },
  {
    id: 'loss',
    header: '丢包',
    meta: { width: '72px', align: 'right' },
    cell: () => <span className="text-[var(--muted-fg)]">—</span>,
  },
    {
      id: 'expires',
      header: '过期',
      meta: { width: '88px', align: 'right' },
      cell: ({ row }) => (
        <span className="tabular-nums text-[var(--muted-fg)]">
          {formatRemaining(row.original.expiresAtMs - now)}
        </span>
      ),
    },
  {
    id: 'origin',
    header: '策略来源',
    meta: { width: '130px' },
    cell: ({ row }) => <span>{row.original.origin}</span>,
  },
  {
    id: 'fallback',
    header: '回落原因',
      cell: ({ row }) => (
        <span className="text-[var(--warning-text)]">
          {row.original.fallback === '' ? '—' : row.original.fallback}
        </span>
      ),
    },
  ]
}

/** 路径 tab：指标 → 回落原因 → 表格（过期倒计时每秒本地递减）。 */
export function PathTable({ paths, localId }: { paths: readonly PathRecord[]; localId: string | null }) {
  const now = useNow(1000)

  const columns = useMemo(() => buildColumns(now), [now])

  const rows = useMemo<Row[]>(
    () =>
      paths.map((path) => ({
        key: path.path,
        peer: path.peer,
        nextHop: path.next_hop,
        kind: path.kind,
        transport: path.transport,
        scheduler: path.scheduler_mode ?? '—',
        rttUs: path.rtt_us,
        expiresAtMs: path.expires_at_ms,
        origin: path.rule_origin ?? 'local',
        fallback: path.fallback_reason ?? '',
      })),
    [paths],
  )

  const p95 = useMemo(() => {
    const values = paths
      .map((path) => path.rtt_us)
      .filter((value): value is number => value !== null)
      .sort((a, b) => a - b)
    if (values.length === 0) return null
    const index = Math.min(values.length - 1, Math.floor(values.length * 0.95))
    return values[index] ?? null
  }, [paths])

  const fallbackGroups = useMemo(() => {
    const counts = new Map<string, number>()
    for (const path of paths) {
      if (!path.fallback_reason) continue
      counts.set(path.fallback_reason, (counts.get(path.fallback_reason) ?? 0) + 1)
    }
    return [...counts.entries()].sort((a, b) => b[1] - a[1]).slice(0, 4)
  }, [paths])

  const direct = paths.filter((path) => path.kind === 'direct').length
  const relay = paths.filter((path) => path.kind === 'relay').length

  return (
    <>
      <MetricRow>
        <MetricCell>
          <Metric label="活跃路径" icon={<Waypoints size={16} strokeWidth={1.75} />} value={paths.length} sub={`本机视角${localId ? ` · ${shortHex(localId)}` : ''}`} />
        </MetricCell>
        <MetricCell>
          <Metric label="direct" icon={<ArrowLeftRight size={16} strokeWidth={1.75} />} value={direct} sub="直连边" />
        </MetricCell>
        <MetricCell>
          <Metric label="relay" icon={<Route size={16} strokeWidth={1.75} />} value={relay} sub="中继边" />
        </MetricCell>
        <MetricCell>
          <Metric label="RTT p95" icon={<Gauge size={16} strokeWidth={1.75} />} value={p95 === null ? '—' : formatMicros(p95)} sub="当前快照" />
        </MetricCell>
      </MetricRow>

      <div className="flex flex-col gap-1">
        <p className="text-[12.5px] font-medium text-[var(--muted-fg)]">回落原因</p>
        {fallbackGroups.length === 0 ? (
          <Empty>没有发生策略回落。</Empty>
        ) : (
          fallbackGroups.map(([reason, count]) => (
            <BarRow
              key={reason}
              label={reason}
              value={count}
              max={Math.max(...fallbackGroups.map(([, value]) => value))}
            />
          ))
        )}
      </div>

      {rows.length === 0 ? (
        <Empty>没有活跃路径。</Empty>
      ) : (
        <DataTable columns={columns} data={rows} empty="没有活跃路径。" />
      )}    </>
  )
}
