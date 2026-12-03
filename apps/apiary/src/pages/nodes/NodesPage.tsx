import { useMemo, useState } from 'react'
import { Download, RefreshCw } from 'lucide-react'
import { useNavigate, useSearch } from '@tanstack/react-router'
import { useNeighbors, useObservabilityNodes, usePaths } from '../../api/queries'
import { useNodeStatus } from '../../state/connection'
import { downloadJson } from '../../lib/download'
import { formatSince } from '../../lib/format'
import { useNow } from '../../lib/hooks'
import { cn } from '../../lib/cn'
import { Button } from '../../shell/controls'
import {
  Caption,
  Dot,
  Empty,
  NotConnected,
  PageHeader,
  Tabs,
} from '../../shell/primitives'
import { NodeTable } from './NodeTable'
import { PathTable } from './PathTable'
import type { NodeRow } from './NodeTable'

const TABS = [
  { value: 'nodes' as const, label: '节点' },
  { value: 'paths' as const, label: '路径' },
]

export interface NodeRowInternal extends NodeRow {
  alias: string | null
  reachable: boolean
  isLocal: boolean
}

/** 节点页：节点 / 路径两个 tab，共用同一份本机观测。 */
export function NodesPage() {
  const search = useSearch({ from: '/nodes' }) as { tab?: string }
  const navigate = useNavigate()
  const tab = search.tab === 'paths' ? 'paths' : 'nodes'
  const node = useNodeStatus()
  const nodes = useObservabilityNodes()
  const neighbors = useNeighbors()
  const paths = usePaths()
  const now = useNow(1000)
  const [roleFilter, setRoleFilter] = useState<'all' | 'relay' | 'data'>('all')
  const [onlineOnly, setOnlineOnly] = useState(false)
  const [query, setQuery] = useState('')
  const [sortByRtt, setSortByRtt] = useState(true)

  const pathItems = paths.data?.items ?? []
  const neighborItems = neighbors.data?.items ?? []

  const rows = useMemo<NodeRowInternal[]>(() => {
    const rttByPeer = new Map<string, number>()
    const transportByPeer = new Map<string, string>()
    const nextHopByPeer = new Map<string, string>()
    for (const path of pathItems) {
      if (path.rtt_us !== null) {
        const current = rttByPeer.get(path.peer)
        if (current === undefined || path.rtt_us < current) rttByPeer.set(path.peer, path.rtt_us)
      }
      if (path.kind === 'direct') transportByPeer.set(path.peer, path.transport)
      if (path.kind === 'relay') nextHopByPeer.set(path.peer, path.next_hop)
    }

    const local = node.data
    const localRow: NodeRowInternal | null = local
      ? {
          id: local.node_id,
          alias: local.alias,
          isLocal: true,
          reachable: true,
          relay: true,
          data: true,
          address: local.node_ipv6 ?? local.node_ipv4 ?? '',
          paths: pathItems.filter((path) => path.peer === local.node_id).length,
          rttUs: null,
          transport: null,
          lastSeenMs: nodes.dataUpdatedAt || null,
          role: '本机',
        }
      : null

    const remote = (nodes.data?.items ?? [])
      .filter((item) => item.node_id !== local?.node_id)
      .map<NodeRowInternal>((item) => {
        const neighbor = neighborItems.find((entry) => entry.node === item.node_id)
        const member = item.member
        const peerPaths = pathItems.filter((path) => path.peer === item.node_id)
        return {
          id: item.node_id,
          alias: neighbor?.alias ?? null,
          isLocal: false,
          reachable: peerPaths.length > 0,
          relay: member?.relay ?? false,
          data: member?.data ?? false,
          address: neighbor?.node_ipv6 ?? neighbor?.node_ipv4 ?? '',
          paths: peerPaths.length,
          rttUs: rttByPeer.get(item.node_id) ?? null,
          transport: transportByPeer.get(item.node_id) ?? null,
          lastSeenMs: peerPaths.length > 0 ? paths.dataUpdatedAt || null : null,
          role: member?.relay ? 'relay' : 'leaf',
        }
      })

    const merged = localRow ? [localRow, ...remote] : remote
    const filtered = merged.filter((row) => {
      if (onlineOnly && !row.reachable) return false
      if (roleFilter === 'relay' && !row.relay) return false
      if (roleFilter === 'data' && !row.data) return false
      if (query) {
        const needle = query.toLowerCase()
        return (
          row.id.toLowerCase().includes(needle) ||
          (row.alias ?? '').toLowerCase().includes(needle) ||
          row.address.toLowerCase().includes(needle)
        )
      }
      return true
    })

    if (!sortByRtt) return filtered
    return [...filtered].sort((a, b) => {
      if (a.isLocal) return -1
      if (b.isLocal) return 1
      const left = a.rttUs ?? Number.POSITIVE_INFINITY
      const right = b.rttUs ?? Number.POSITIVE_INFINITY
      return left - right
    })
  }, [
    neighborItems,
    node.data,
    nodes.data,
    nodes.dataUpdatedAt,
    onlineOnly,
    pathItems,
    paths.dataUpdatedAt,
    query,
    roleFilter,
    sortByRtt,
  ])

  const onlineCount = rows.filter((row) => row.reachable).length

  return (
    <>
      <PageHeader
        title="节点"
        meta={node.data ? `${onlineCount} 在线 / ${rows.length} 成员` : undefined}
        actions={
          <>
            <Button
              variant="secondary"
              size="sm"
              icon={<RefreshCw size={13} strokeWidth={1.75} />}
              onClick={() => {
                void nodes.refetch()
                void paths.refetch()
              }}
            >
              刷新
            </Button>
            <Button
              variant="secondary"
              size="sm"
              icon={<Download size={13} strokeWidth={1.75} />}
              onClick={() =>
                downloadJson('apiary-nodes.json', {
                  observed_at: new Date().toISOString(),
                  nodes: rows,
                })
              }
            >
              导出
            </Button>
          </>
        }
      />

      <Tabs
        items={TABS}
        value={tab}
        onChange={(value) => navigate({ to: '/nodes', search: { tab: value } })}
      />

      {!node.data && !node.isLoading ? (
        <NotConnected method="observability.nodes" />
      ) : tab === 'nodes' ? (
        <>
          <div className="flex flex-wrap items-center gap-3">
            <input
              value={query}
              onChange={(event) => setQuery(event.target.value)}
              placeholder="搜索节点或地址"
              className="h-7 w-full min-w-0 rounded-[var(--radius-control)] border border-[var(--border-strong)] bg-[var(--surface)] px-2 text-[13px] placeholder:text-[var(--subtle-fg)] sm:w-60"
            />
            <div className="flex items-center gap-2 text-[12px]">
              <span className="text-[var(--muted-fg)]">角色</span>
              <select
                value={roleFilter}
                onChange={(event) =>
                  setRoleFilter(event.target.value as 'all' | 'relay' | 'data')
                }
                className="h-7 rounded-[var(--radius-control)] border border-[var(--border-strong)] bg-[var(--surface)] px-2 text-[12px]"
              >
                <option value="all">全部角色</option>
                <option value="relay">relay</option>
                <option value="data">data</option>
              </select>
            </div>
            <label className="flex items-center gap-2 text-[12px] text-[var(--muted-fg)]">
              <input
                type="checkbox"
                checked={onlineOnly}
                onChange={(event) => setOnlineOnly(event.target.checked)}
                className="size-3.5 accent-[var(--honey)]"
              />
              仅在线
            </label>
            <button
              type="button"
              onClick={() => setSortByRtt((value) => !value)}
              className={cn(
                'ml-auto h-7 rounded-[var(--radius-control)] border px-2 text-[12px] transition-colors',
                sortByRtt
                  ? 'border-[var(--border-strong)] bg-[var(--selected)] text-[var(--fg)]'
                  : 'border-[var(--border)] text-[var(--muted-fg)]',
              )}
            >
              按 RTT 排序 {sortByRtt ? '↓' : '·'}
            </button>
          </div>

          {rows.length === 0 ? (
            <Empty>没有匹配的节点。</Empty>
          ) : (
            <NodeTable rows={rows} />
          )}

          <div className="flex flex-wrap items-center justify-between gap-2">
            <span className="flex items-center gap-2 text-[11px] text-[var(--muted-fg)]">
              <Dot tone="success" />
              {onlineCount} / {rows.length} 在线 · 最后刷新{' '}
              {formatSince(nodes.dataUpdatedAt || undefined, now)}
            </span>
            <span className="font-mono text-[11px] text-[var(--subtle-fg)]">
              {rows.length === 0 ? '0' : `1–${rows.length}`} / {rows.length}
            </span>
          </div>
        </>
      ) : (
        <PathTable paths={pathItems} localId={node.data?.node_id ?? null} />
      )}

      <Caption>
        不可达只降次要列：节点名保持正常颜色，RTT 与传输显示 —。
      </Caption>
    </>
  )
}
