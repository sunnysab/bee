import { useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { useNavigate } from '@tanstack/react-router'
import { api } from '../../api/client'
import type { Upstream } from '../../api/bridge'
import { loadAllPages } from '../../api/paging'
import { useConnection } from '../../state/connection'
import { cn } from '../../lib/cn'
import { PageHeader } from '../../shell/primitives'
import { TopologyCanvas } from './TopologyCanvas'
import type { TopologyFilter } from './TopologyCanvas'

const FILTERS: ReadonlyArray<{ value: TopologyFilter; label: string }> = [
  { value: 'all', label: '全部' },
  { value: 'direct', label: '直连' },
  { value: 'relay', label: '中继' },
]

/** Each canvas owns one realm and its own query; node IDs never join across canvases. */
function NetworkTopology({ upstream, filter }: { upstream?: Upstream; filter: TopologyFilter }) {
  const navigate = useNavigate()
  const select = useConnection((state) => state.setActiveUpstream)
  const id = upstream?.id
  const query = useQuery({
    queryKey: ['network-topology', id ?? null],
    queryFn: async () => {
      const [node, topology, paths] = await Promise.all([
        id ? api.nodeStatusFor(id) : api.nodeStatus(),
        loadAllPages((cursor) => id ? api.topologyFor(id, cursor) : api.topology(cursor)),
        loadAllPages((cursor) => id ? api.pathsFor(id, cursor) : api.paths(cursor))
          .then((data) => ({ data, error: null }), (error: unknown) => ({ data: null, error })),
      ])
      return { node, topology, paths }
    },
    enabled: upstream?.enabled !== false,
    refetchInterval: 10_000,
    retry: false,
  })

  return <section aria-label={`${upstream?.label ?? '本机网络'}拓扑`} className="rounded-lg border border-[var(--border)] bg-[var(--panel)] p-4">
    <div className="mb-3 flex flex-wrap items-baseline justify-between gap-2">
      <h2 className="text-lg font-semibold">{upstream?.label ?? '本机网络'}</h2>
      {query.dataUpdatedAt > 0 && !query.isError ? <span className="text-sm text-[var(--muted-fg)]">本网络读取完成：{new Date(query.dataUpdatedAt).toLocaleString()}</span> : null}
    </div>
    {upstream?.enabled === false ? <p className="text-[var(--muted-fg)]">已禁用</p> :
      query.isError ? <p role="status" className="text-[var(--destructive-text)]">不可用：{query.error instanceof Error ? query.error.message : '读取失败'}</p> :
      !query.data ? <p className="text-[var(--muted-fg)]">读取拓扑…</p> : <>
      {query.data.paths.error !== null ? <p className="text-sm text-[var(--warning-text)]">路径不可用，未绘制路径边。</p> : null}
      <TopologyCanvas
        items={query.data.topology.items}
        paths={query.data.paths.data?.items ?? []}
        localId={query.data.node.node_id}
        localLabel={query.data.node.alias ?? '本机'}
        localSublabel={query.data.node.node_ipv6 ?? query.data.node.node_ipv4 ?? '—'}
        filter={filter}
        onSelect={(nodeId) => {
          if (!nodeId) return
          if (id && !select(id)) return
          void navigate({ to: '/members', search: { tab: 'members', member: nodeId } })
        }}
        heightClass="h-[420px] min-h-[320px]"
      /></>}
  </section>
}

export function TopologyPage() {
  const upstreams = useConnection((state) => state.upstreams)
  const [filter, setFilter] = useState<TopologyFilter>('all')

  return <>
    <PageHeader title="拓扑" actions={<div className="flex gap-4">{FILTERS.map((item) => <button key={item.value} type="button" onClick={() => setFilter(item.value)} className={cn('border-b-2 pb-1 text-base', filter === item.value ? 'border-[var(--honey)] font-semibold' : 'border-transparent text-[var(--muted-fg)]')}>{item.label}</button>)}</div>} />
    <p className="text-sm text-[var(--muted-fg)]">各网络独立读取，时间分别标注；不同网络之间没有连接。</p>
    {upstreams.length > 0 ? upstreams.map((upstream) => <NetworkTopology key={upstream.id} upstream={upstream} filter={filter} />) : <NetworkTopology filter={filter} />}
  </>
}
