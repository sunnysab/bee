import { useMemo, useState } from 'react'
import { useMutation } from '@tanstack/react-query'
import { Download, Play, RefreshCw } from 'lucide-react'
import { useNavigate, useSearch } from '@tanstack/react-router'
import { api } from '../../api/client'
import { useNeighbors, useNodeLifecycle, useObservabilityNodes, usePaths } from '../../api/queries'
import { useNodeStatus } from '../../state/connection'
import { downloadJson } from '../../lib/download'
import { formatSince } from '../../lib/format'
import { useNow } from '../../lib/hooks'
import { cn } from '../../lib/cn'
import { Button } from '../../shell/controls'
import { Dot, Empty, PageHeader, Tabs } from '../../shell/primitives'
import { failureOf } from '../../lib/query'
import { QueryFallback, ReadGate } from '../../shell/queryState'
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
  const lifecycle = useNodeLifecycle()
  const start = useMutation({
    mutationFn: () => api.nodeStart(),
    // 启动请求被受理后 systemd 还要拉起进程，就地重新读取单元状态。
    onSuccess: () => void lifecycle.refetch(),
  })
  const canStart =
    lifecycle.data?.active_state === 'inactive' || lifecycle.data?.active_state === 'failed'
  // `Result` 在正常退出时也是 success，只在失败或非成功结果时才提示。
  const unitResult =
    lifecycle.data && lifecycle.data.result && lifecycle.data.result !== 'success'
      ? lifecycle.data.result
      : null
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
  // 「可达」与「路径」都是从 observability.paths 推出来的：读不到时它们不是 0，而是未知。
  const nodesFailure = failureOf(nodes)
  const pathsFailure = failureOf(paths)
  const listReady = tab === 'nodes' ? nodesFailure === 'ready' && pathsFailure === 'ready' : pathsFailure === 'ready'

  return (
    <>
      <PageHeader
        title="节点"
        meta={
          node.data ? (
            <span className="flex flex-wrap items-center gap-x-3 gap-y-1">
              <span>
                {listReady
                  ? `${onlineCount} 在线 / ${rows.length} 成员`
                  : tab === 'nodes'
                    ? nodesFailure !== 'ready'
                      ? '读不到节点列表'
                      : '读不到路径，可达性未知'
                    : '读不到路径'}
              </span>
              {lifecycle.data ? (
                <span className="flex items-center gap-1.5 font-mono">
                  <Dot
                    tone={
                      lifecycle.data.active_state === 'active'
                        ? 'success'
                        : lifecycle.data.active_state === 'failed'
                          ? 'destructive'
                          : lifecycle.data.active_state === 'inactive'
                            ? 'idle'
                            : 'warning'
                    }
                  />
                  {lifecycle.data.active_state} / {lifecycle.data.sub_state}
                  {lifecycle.data.main_pid ? ` · pid ${lifecycle.data.main_pid}` : ''}
                </span>
              ) : null}
            </span>
          ) : undefined
        }
        actions={
          <>
            {canStart ? (
              <Button
                variant="primary"
                size="sm"
                icon={<Play size={16} strokeWidth={1.75} />}
                disabled={start.isPending}
                onClick={() => start.mutate()}
              >
                {start.isPending ? '启动中…' : '启动节点'}
              </Button>
            ) : null}
            <Button
              variant="secondary"
              size="sm"
              icon={<RefreshCw size={16} strokeWidth={1.75} />}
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
              icon={<Download size={16} strokeWidth={1.75} />}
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

      {unitResult ? (
        <p className="text-[var(--destructive-text)]">
          单元上次退出原因：{unitResult}
          {unitResult === 'start-limit-hit'
            ? ' · 执行 systemctl reset-failed bee.service 后再启动。'
            : ''}
        </p>
      ) : null}
      {start.isError ? (
        <p className="text-[var(--destructive-text)]">{start.error.message}</p>
      ) : null}
      {start.isSuccess ? (
        <p className="text-[var(--success-text)]">
          已受理启动请求（job {start.data.job}）。
        </p>
      ) : null}

      <Tabs
        items={TABS}
        value={tab}
        onChange={(value) => navigate({ to: '/nodes', search: { tab: value } })}
        hideFrom="lg"
      />

      <ReadGate query={node} method="observability.nodes" loading="读取本机节点视图…">
      {tab === 'nodes' && nodesFailure !== 'ready' ? (
        <QueryFallback
          failure={nodesFailure}
          error={nodes.error}
          capability="DELEGATE_ADMIN"
          loading="读取节点列表…"
        />
      ) : tab === 'nodes' && pathsFailure !== 'ready' ? (
        <QueryFallback
          failure={pathsFailure}
          error={paths.error}
          capability="DELEGATE_ADMIN"
          loading="读取路径…"
        />
      ) : tab === 'nodes' ? (
        <>
          <div className="flex flex-wrap items-center gap-3">
            <input
              value={query}
              onChange={(event) => setQuery(event.target.value)}
              placeholder="搜索节点或地址"
              className="h-[34px] w-full min-w-0 rounded-[var(--radius-control)] border border-[var(--border-strong)] bg-[var(--surface)] px-2 placeholder:text-[var(--subtle-fg)] sm:w-60"
            />
            <div className="flex items-center gap-2">
              <span className="text-[var(--muted-fg)]">角色</span>
              <select
                value={roleFilter}
                onChange={(event) =>
                  setRoleFilter(event.target.value as 'all' | 'relay' | 'data')
                }
                className="h-[34px] rounded-[var(--radius-control)] border border-[var(--border-strong)] bg-[var(--surface)] px-2"
              >
                <option value="all">全部角色</option>
                <option value="relay">relay</option>
                <option value="data">data</option>
              </select>
            </div>
            <label className="flex items-center gap-2 text-[var(--muted-fg)]">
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
                'ml-auto h-[34px] rounded-[var(--radius-control)] border px-2 transition-colors',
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
            <span className="flex items-center gap-2 text-[12.5px] text-[var(--muted-fg)]">
              <Dot tone="success" />
              {onlineCount} / {rows.length} 在线 · 最后刷新{' '}
              {formatSince(nodes.dataUpdatedAt || undefined, now)}
            </span>
            <span className="font-mono text-[12.5px] text-[var(--subtle-fg)]">
              {rows.length === 0 ? '0' : `1–${rows.length}`} / {rows.length}
            </span>
          </div>
        </>
      ) : pathsFailure !== 'ready' ? (
        <QueryFallback
          failure={pathsFailure}
          error={paths.error}
          capability="DELEGATE_ADMIN"
          loading="读取路径…"
        />
      ) : (
        <PathTable paths={pathItems} localId={node.data?.node_id ?? null} />
      )}
      </ReadGate>
    </>
  )
}
