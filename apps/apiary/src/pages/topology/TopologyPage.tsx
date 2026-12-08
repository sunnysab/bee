import { useState } from 'react'
import { useNavigate } from '@tanstack/react-router'
import { usePaths, useTopology } from '../../api/queries'
import { useNodeStatus } from '../../state/connection'
import { cn } from '../../lib/cn'
import { Empty, PageHeader } from '../../shell/primitives'
import { failureOf } from '../../lib/query'
import { QueryFallback, ReadGate } from '../../shell/queryState'
import { TopologyCanvas } from './TopologyCanvas'
import type { TopologyFilter } from './TopologyCanvas'

const FILTERS: ReadonlyArray<{ value: TopologyFilter; label: string }> = [
  { value: 'all', label: '全部' },
  { value: 'direct', label: '直连' },
  { value: 'relay', label: '中继' },
]

export function TopologyPage() {
  const navigate = useNavigate()
  const node = useNodeStatus()
  const topology = useTopology()
  const paths = usePaths()
  const [filter, setFilter] = useState<TopologyFilter>('all')
  const items = topology.data?.items ?? []
  const pathItems = paths.data?.items ?? []
  const topologyFailure = failureOf(topology)
  const pathsFailure = failureOf(paths)

  return <>
    <PageHeader title="拓扑" actions={<div className="flex gap-4">{FILTERS.map((item) => <button key={item.value} type="button" onClick={() => setFilter(item.value)} className={cn('border-b-2 pb-1 text-base', filter === item.value ? 'border-[var(--honey)] font-semibold' : 'border-transparent text-[var(--muted-fg)]')}>{item.label}</button>)}</div>} />
    <ReadGate query={node} method="observability.topology" loading="读取拓扑…">
      {topologyFailure !== 'ready' ? <QueryFallback failure={topologyFailure} error={topology.error} capability="DELEGATE_ADMIN" loading="读取拓扑…" /> :
        pathsFailure !== 'ready' ? <QueryFallback failure={pathsFailure} error={paths.error} capability="DELEGATE_ADMIN" loading="读取路径…" /> :
        items.length === 0 ? <Empty>暂无拓扑。</Empty> : <TopologyCanvas
          items={items} paths={pathItems} localId={node.data?.node_id ?? null} localLabel={node.data?.alias ?? '本机'} localSublabel={node.data?.node_ipv6 ?? node.data?.node_ipv4 ?? '—'} filter={filter}
          onSelect={(id) => { if (id) void navigate({ to: '/members', search: { tab: 'members', member: id } }) }}
          heightClass="h-[calc(100dvh-240px)] min-h-[420px]"
        />}
    </ReadGate>
  </>
}
