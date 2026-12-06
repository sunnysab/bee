import { useMemo, useState } from 'react'
import { X } from 'lucide-react'
import { useNeighbors, usePaths, useTopology } from '../../api/queries'
import { useNodeStatus } from '../../state/connection'
import { formatMicros, formatSince, shortHex } from '../../lib/format'
import { useNow } from '../../lib/hooks'
import { REFRESH_INTERVALS } from '../../lib/labels'
import { cn } from '../../lib/cn'
import {
  Dot,
  Empty,
  FactRow,
  PageHeader,
} from '../../shell/primitives'
import { failureOf } from '../../lib/query'
import { QueryFallback, ReadGate } from '../../shell/queryState'
import { Select, TextButton } from '../../shell/controls'
import { TopologyCanvas } from './TopologyCanvas'
import type { TopologyFilter } from './TopologyCanvas'

const FILTERS: ReadonlyArray<{ value: TopologyFilter; label: string }> = [
  { value: 'all', label: '全部' },
  { value: 'direct', label: 'direct' },
  { value: 'relay', label: 'relay' },
]

const LAYOUTS = ['layered', 'radial'] as const
type LayoutMode = (typeof LAYOUTS)[number]

/** 拓扑：全宽画布 + 可关的详情浮层；边一律带方向。 */
export function TopologyPage() {
  const node = useNodeStatus()
  const topology = useTopology()
  const paths = usePaths()
  const neighbors = useNeighbors()
  const [filter, setFilter] = useState<TopologyFilter>('all')
  const [layout, setLayout] = useState<LayoutMode>('layered')
  const [selected, setSelected] = useState<string | null>(null)
  const now = useNow(1000)

  const items = topology.data?.items ?? []
  const pathItems = paths.data?.items ?? []
  const nodeCount = items.filter((item) => item.kind === 'node').length
  const linkCount = items.filter((item) => item.kind === 'link').length
  const localId = node.data?.node_id ?? null
  const topologyFailure = failureOf(topology)
  const pathsFailure = failureOf(paths)

  const detail = useMemo(() => {
    if (!selected) return null
    const neighbor = neighbors.data?.items.find((item) => item.node === selected)
    const nodePaths = pathItems.filter((path) => path.peer === selected)
    const direct = nodePaths.find((path) => path.kind === 'direct')
    const runtime = items.find(
      (item) => item.kind === 'node' && item.node === selected,
    )
    return {
      id: selected,
      neighbor,
      paths: nodePaths,
      direct,
      relay: runtime && runtime.kind === 'node' ? runtime.relay : false,
    }
  }, [items, neighbors.data, pathItems, selected])

  return (
    <>
      <PageHeader
        title="全网拓扑"
        meta={
          node.data
            ? topologyFailure === 'ready'
              ? `${REFRESH_INTERVALS.topology} · ${nodeCount} 节点 · ${linkCount} 链路`
              : '读不到拓扑公告'
            : undefined
        }
        actions={
          <>
            <label className="flex items-center gap-2 text-[var(--muted-fg)]">
              布局
              <Select
                value={layout}
                onChange={(event) => setLayout(event.target.value as LayoutMode)}
                aria-label="布局"
                className="w-[92px]"
              >
                <option value="layered">分层</option>
                <option value="radial">环形</option>
              </Select>
            </label>
            <div className="flex items-center gap-4">
              {FILTERS.map((item) => (
                <button
                  key={item.value}
                  type="button"
                  onClick={() => setFilter(item.value)}
                  className={cn(
                    'relative -mb-px border-b pb-1 transition-colors',
                    filter === item.value
                      ? 'border-[var(--honey)] font-semibold text-[var(--fg)]'
                      : 'border-transparent text-[var(--muted-fg)] hover:text-[var(--fg)]',
                  )}
                >
                  {item.label}
                </button>
              ))}
            </div>
          </>
        }
      />

      <ReadGate query={node} method="observability.topology" loading="读取本机拓扑视图…">
      {topologyFailure !== 'ready' ? (
        <QueryFallback
          failure={topologyFailure}
          error={topology.error}
          capability="DELEGATE_ADMIN"
          loading="读取拓扑公告…"
        />
      ) : pathsFailure !== 'ready' ? (
        // 画布把路径的 RTT 写进节点副标题：路径读不到时不能画成「没有路径」。
        <QueryFallback
          failure={pathsFailure}
          error={paths.error}
          capability="DELEGATE_ADMIN"
          loading="读取路径…"
        />
      ) : items.length === 0 ? (
        <Empty>尚无拓扑公告；采集到节点与链路后在此绘制。</Empty>
      ) : (
        <div className="relative min-h-0 flex-1">
          <TopologyCanvas
            items={items}
            paths={pathItems}
            localId={localId}
            localLabel={node.data?.alias ?? '本机'}
            localSublabel={node.data?.node_ipv6 ?? '本机'}
            filter={filter}
            selectedId={selected}
            onSelect={setSelected}
            heightClass="h-[calc(100dvh-180px)] min-h-[420px]"
          />

          {detail ? (
            <aside className="absolute right-4 top-4 w-[320px] max-w-[calc(100%-32px)] rounded-[var(--radius-overlay)] border border-[var(--border)] bg-[var(--panel)] p-3 shadow-[var(--shadow-overlay)]">
              <div className="flex items-start justify-between gap-2 pb-2">
                <div className="min-w-0">
                  <p className="truncate text-[15px] font-semibold">
                    {detail.neighbor?.alias ?? shortHex(detail.id)}
                  </p>
                  <p className="text-[12.5px] mt-0.5 text-[var(--muted-fg)]">
                    {detail.relay ? 'relay' : 'relay 未启用'}
                    <span aria-hidden> · </span>
                    {detail.neighbor?.neighbor ? '邻接已认证' : '邻接未认证'}
                  </p>
                </div>
                <button
                  type="button"
                  aria-label="关闭详情"
                  onClick={() => setSelected(null)}
                  className="flex size-6 shrink-0 items-center justify-center rounded-[var(--radius-control)] text-[var(--muted-fg)] hover:bg-[var(--hover)] hover:text-[var(--fg)]"
                >
                  <X size={18} />
                </button>
              </div>

              <div className="border-t border-[var(--border)] pt-1">
                <FactRow label="NodeId" mono>
                  {detail.id}
                </FactRow>
                <FactRow label="地址">
                  <span className="font-mono text-[12.5px]">
                    {detail.direct?.remote ?? detail.neighbor?.endpoints[0] ?? '—'}
                  </span>
                </FactRow>
                <FactRow label="RTT">
                  {detail.direct?.rtt_us === null || detail.direct === undefined
                    ? '—'
                    : formatMicros(detail.direct.rtt_us)}
                </FactRow>
                <FactRow label="传输">{detail.direct?.transport ?? '—'}</FactRow>
                <FactRow label="下一跳" mono>
                  {detail.direct ? shortHex(detail.direct.next_hop) : '—'}
                </FactRow>
                <FactRow label="路径数">{detail.paths.length}</FactRow>
                <FactRow label="最后可见">
                  {formatSince(topology.dataUpdatedAt || undefined, now)}
                </FactRow>
              </div>

              <div className="mt-2 border-t border-[var(--border)] pt-2">
                <p className="text-[12.5px] mb-1 text-[var(--muted-fg)]">活跃路径</p>
                {detail.paths.length === 0 ? (
                  <p className="py-1 text-[var(--muted-fg)]">无活跃路径</p>
                ) : (
                  <ul className="flex flex-col gap-1">
                    {detail.paths.map((path) => (
                      <li
                        key={path.path}
                        className="flex items-center justify-between gap-2"
                      >
                        <span className="truncate">
                          {node.data?.alias ?? '本机'} → {shortHex(path.peer)}
                        </span>
                        <span className="shrink-0 text-[var(--muted-fg)]">
                          {path.kind} {path.rtt_us === null ? '—' : formatMicros(path.rtt_us)}
                        </span>
                      </li>
                    ))}
                  </ul>
                )}
              </div>
            </aside>
          ) : null}

          <div className="pointer-events-none flex items-center gap-3 max-md:pt-2 md:absolute md:bottom-2 md:left-4">
            <span className="flex items-center gap-1.5 text-[12.5px] text-[var(--subtle-fg)]">
              <Dot tone="success" />
              <span>{nodeCount} 节点</span>
              <span aria-hidden>·</span>
              <TextButton
                className="pointer-events-auto text-[12.5px]"
                onClick={() => setSelected(null)}
                disabled={selected === null}
              >
                清除选中
              </TextButton>
            </span>
          </div>
        </div>
      )}
      </ReadGate>
    </>
  )
}
