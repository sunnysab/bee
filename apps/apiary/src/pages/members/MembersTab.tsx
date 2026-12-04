import { useState } from 'react'
import type { MemberRecord } from '../../api/types'
import { formatRemaining, formatUnixSeconds, shortHex } from '../../lib/format'
import { PERMANENT } from '../../governance/model'
import { DataTable } from '../../shell/DataTable'
import type { ApiColumn } from '../../shell/DataTable'
import { Drawer } from '../../shell/Drawer'
import { Dot, Empty } from '../../shell/primitives'

interface Row extends MemberRecord {
  expiresMs: number
  state: 'valid' | 'expiring' | 'expired'
}

export function MembersTab({
  members,
  localId,
  now,
}: {
  members: readonly MemberRecord[]
  localId: string | null
  now: number
}) {
  const [selected, setSelected] = useState<MemberRecord | null>(null)

  const rows: Row[] = members.map((member) => {
    // `u64::MAX` 是「永久」，换算成毫秒会溢出成天文数字，不能拿去算剩余。
    const permanent = member.expires === PERMANENT
    const expiresMs = permanent ? Number.POSITIVE_INFINITY : Number(member.expires) * 1000
    const remaining = expiresMs - now
    return {
      ...member,
      expiresMs,
      state: remaining <= 0 ? 'expired' : remaining <= 24 * 3600 * 1000 ? 'expiring' : 'valid',
    }
  })

  const columns: ReadonlyArray<ApiColumn<Row>> = [
    {
      id: 'status',
      header: '',
      meta: { width: '28px' },
      cell: ({ row }) => (
        <Dot tone={row.original.state === 'valid' ? 'success' : row.original.state === 'expiring' ? 'warning' : 'idle'} />
      ),
    },
    {
      id: 'node',
      header: '节点',
      meta: { width: '220px' },
      cell: ({ row }) => (
        <span className="flex items-center gap-2">
          <span className="font-mono">{shortHex(row.original.node)}</span>
          {row.original.node === localId ? (
            <span className="text-[12.5px] text-[var(--muted-fg)]">本机</span>
          ) : null}
        </span>
      ),
    },
    {
      id: 'revision',
      header: 'revision',
      meta: { width: '88px', align: 'right' },
      cell: () => <span className="text-[var(--muted-fg)]">—</span>,
    },
    {
      id: 'relay',
      header: 'relay',
      meta: { width: '64px' },
      cell: ({ row }) => <span>{row.original.relay ? '是' : '—'}</span>,
    },
    {
      id: 'data',
      header: 'data',
      meta: { width: '64px' },
      cell: ({ row }) => <span>{row.original.data ? '是' : '—'}</span>,
    },
    {
      id: 'expires',
      header: '票据到期',
      meta: { width: '140px' },
      cell: ({ row }) => (
        <span
          style={{
            color:
              row.original.state === 'expiring'
                ? 'var(--warning-text)'
                : row.original.state === 'expired'
                  ? 'var(--muted-fg)'
                  : undefined,
          }}
        >
          {row.original.expiresMs === Number.POSITIVE_INFINITY
            ? '永久'
            : formatRemaining(row.original.expiresMs - now)}
        </span>
      ),
    },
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
      {rows.length === 0 ? (
        <Empty>本机没有配置成员。</Empty>
      ) : (
        <DataTable columns={columns} data={rows} empty="本机没有配置成员。" />
      )}

      <Drawer
        open={selected !== null}
        onClose={() => setSelected(null)}
        title={selected ? shortHex(selected.node) : ''}
        subtitle={selected ? '本机成员视图' : undefined}
      >
        {selected ? (
          <dl className="flex flex-col">
            <Row label="NodeId" mono>
              {selected.node}
            </Row>
            <Row label="操作引用" mono>
              {selected.op}
            </Row>
            <Row label="relay">{selected.relay ? '是' : '否'}</Row>
            <Row label="data">{selected.data ? '是' : '否'}</Row>
            <Row label="票据到期">
              {selected.expires === PERMANENT ? '永久' : formatUnixSeconds(selected.expires)}
            </Row>
            <Row label="剩余">
              {selected.expires === PERMANENT
                ? '不过期'
                : formatRemaining(Number(selected.expires) * 1000 - now)}
            </Row>
          </dl>
        ) : null}
      </Drawer>

    </>
  )
}

function Row({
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
      <dt className="text-[12.5px] w-[96px] shrink-0 text-[var(--muted-fg)]">{label}</dt>
      <dd className={`min-w-0 flex-1 break-all ${mono ? 'font-mono text-[12.5px]' : ''}`}>
        {children}
      </dd>
    </div>
  )
}
