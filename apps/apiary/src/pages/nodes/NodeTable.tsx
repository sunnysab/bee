import { useMutation } from '@tanstack/react-query'
import { PlugZap } from 'lucide-react'
import { useState } from 'react'
import { api } from '../../api/client'
import { formatMicros, formatSince, shortHex } from '../../lib/format'
import { useNow } from '../../lib/hooks'
import { DataTable } from '../../shell/DataTable'
import type { ApiColumn } from '../../shell/DataTable'
import { Button } from '../../shell/controls'
import { Drawer } from '../../shell/Drawer'
import { Dot } from '../../shell/primitives'
import { cn } from '../../lib/cn'

export interface NodeRow {
  id: string
  alias: string | null
  isLocal: boolean
  reachable: boolean
  relay: boolean
  data: boolean
  role: string
  address: string
  paths: number
  rttUs: number | null
  transport: string | null
  lastSeenMs: number | null
}

const columns: ReadonlyArray<ApiColumn<NodeRow>> = [
  {
    id: 'status',
    header: '',
    meta: { width: '28px' },
    cell: ({ row }) => (
      <Dot tone={row.original.reachable ? 'success' : 'idle'} />
    ),
  },
  {
    id: 'node',
    header: '节点',
    meta: { width: '200px' },
    cell: ({ row }) => (
      <span className="flex min-w-0 items-center gap-2">
        <span className={cn('truncate font-mono', !row.original.reachable && '')}>
          {row.original.alias ?? shortHex(row.original.id)}
        </span>
        {row.original.isLocal ? (
          <span className="shrink-0 text-[12.5px] text-[var(--muted-fg)]">本机</span>
        ) : null}
        {!row.original.isLocal && !row.original.reachable ? (
          <span className="shrink-0 text-[12.5px] text-[var(--destructive-text)]">不可达</span>
        ) : null}
      </span>
    ),
  },
  {
    id: 'role',
    header: '角色',
    meta: { width: '120px' },
    cell: ({ row }) => {
      /* 并列属性各用一个极淡的小胶囊，不共享分隔点。 */
      const roles = [row.original.relay ? 'relay' : null, row.original.data ? 'data' : null].filter(
        (role): role is string => role !== null,
      )
      if (roles.length === 0) return <span className="text-[var(--muted-fg)]">—</span>
      return (
        <span className="flex items-center gap-1.5">
          {roles.map((role) => (
            <span
              key={role}
              className="rounded-[var(--radius-control)] bg-[var(--surface)] px-1.5 py-0.5 text-[12.5px] text-[var(--muted-fg)]"
            >
              {role}
            </span>
          ))}
        </span>
      )
    },
  },
  {
    id: 'address',
    header: '地址',
    meta: { width: '180px' },
    cell: ({ row }) => (
      <span className="truncate font-mono text-[12.5px] text-[var(--muted-fg)]">
        {row.original.address || '—'}
      </span>
    ),
  },
  {
    id: 'paths',
    header: '路径',
    meta: { width: '72px', align: 'right' },
    cell: ({ row }) => <span className="tabular-nums">{row.original.paths}</span>,
  },
  {
    id: 'rtt',
    header: 'RTT',
    meta: { width: '88px', align: 'right' },
    cell: ({ row }) => (
      <span
        className={cn(
          'tabular-nums',
          !row.original.reachable && 'text-[var(--muted-fg)]',
        )}
      >
        {row.original.reachable && row.original.rttUs !== null
          ? formatMicros(row.original.rttUs)
          : '—'}
      </span>
    ),
  },
  {
    id: 'transport',
    header: '传输',
    meta: { width: '80px' },
    cell: ({ row }) => (
      <span className={cn('', !row.original.reachable && 'text-[var(--muted-fg)]')}>
        {row.original.reachable ? (row.original.transport ?? '—') : '—'}
      </span>
    ),
  },
  {
    id: 'last-seen',
    header: '最后可见',
    meta: { width: '110px', align: 'right' },
    cell: ({ row }) => (
      <span className="text-[var(--muted-fg)]">
        {formatSince(row.original.lastSeenMs ?? undefined)}
      </span>
    ),
  },
]

/** 节点表：不在行内放启停，操作只有「详情」。 */
export function NodeTable({ rows }: { rows: readonly NodeRow[] }) {
  const now = useNow(1000)
  const [selected, setSelected] = useState<NodeRow | null>(null)
  const disconnect = useMutation({
    mutationFn: (peer: string) => api.disconnectPeer(peer),
  })

  const withAction: ReadonlyArray<ApiColumn<NodeRow>> = [
    ...columns.map((column) =>
      column.id === 'last-seen'
        ? {
            ...column,
            cell: ({ row }: { row: { original: NodeRow } }) => (
              <span className="text-[var(--muted-fg)]">
                {formatSince(row.original.lastSeenMs ?? undefined, now)}
              </span>
            ),
          }
        : column,
    ),
    {
      id: 'actions',
      header: '操作',
      meta: { width: '64px', align: 'right' },
      cell: ({ row }) => (
        <button
          type="button"
          onClick={() => setSelected(row.original)}
          className="text-[var(--muted-fg)] hover:text-[var(--fg)]"
        >
          详情
        </button>
      ),
    },
  ]

  return (
    <>
      <DataTable
        columns={withAction}
        data={rows}
        empty="没有匹配的节点。"
      />
      <Drawer
        open={selected !== null}
        onClose={() => setSelected(null)}
        title={selected?.alias ?? shortHex(selected?.id)}
        subtitle={selected ? `${selected.role} · ${selected.reachable ? '在线' : '不可达'}` : undefined}
        footer={
          selected && !selected.isLocal ? (
            <div className="flex items-center justify-between gap-2">
              <span className="text-[12.5px] text-[var(--subtle-fg)]">
                断开只影响本机运行期，不改变成员身份。
              </span>
              <Button
                variant="secondary"
                size="sm"
                icon={<PlugZap size={16} strokeWidth={1.75} />}
                disabled={disconnect.isPending}
                onClick={() => {
                  if (selected) disconnect.mutate(selected.id)
                }}
              >
                {disconnect.isPending ? '请求中…' : '断开连接'}
              </Button>
            </div>
          ) : (
            <span className="text-[12.5px] text-[var(--subtle-fg)]">
              本机节点不能从自身界面断开。
            </span>
          )
        }
      >
        {selected ? (
          <dl className="flex flex-col">
            <DetailRow label="NodeId" mono>
              {selected.id}
            </DetailRow>
            <DetailRow label="别名">{selected.alias ?? '—'}</DetailRow>
            <DetailRow label="地址" mono>
              {selected.address || '—'}
            </DetailRow>
            <DetailRow label="角色">{selected.role}</DetailRow>
            <DetailRow label="活跃路径">{selected.paths}</DetailRow>
            <DetailRow label="RTT">
              {selected.rttUs === null ? '—' : formatMicros(selected.rttUs)}
            </DetailRow>
            <DetailRow label="传输">{selected.transport ?? '—'}</DetailRow>
            <DetailRow label="最后可见">
              {formatSince(selected.lastSeenMs ?? undefined, now)}
            </DetailRow>
            {disconnect.isError ? (
              <p className="mt-2 text-[var(--destructive-text)]">
                {disconnect.error.message}
              </p>
            ) : null}
            {disconnect.isSuccess ? (
              <p className="mt-2 text-[var(--success-text)]">已请求断开。</p>
            ) : null}
          </dl>
        ) : null}
      </Drawer>
    </>
  )
}

function DetailRow({
  label,
  mono,
  children,
}: {
  label: string
  mono?: boolean
  children: React.ReactNode
}) {
  return (
    <div className="flex items-start gap-3">
      <dt className="text-[12.5px] w-[104px] shrink-0 text-[var(--muted-fg)]">{label}</dt>
      <dd className={cn('min-w-0 flex-1 break-all', mono && 'font-mono text-[12.5px]')}>
        {children}
      </dd>
    </div>
  )
}
