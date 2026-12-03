import { useMutation } from '@tanstack/react-query'
import { useState } from 'react'
import { z } from 'zod'
import { api } from '../../api/client'
import type { MemberRecord } from '../../api/types'
import { formatRemaining, formatUnixSeconds, shortHex } from '../../lib/format'
import { DataTable } from '../../shell/DataTable'
import type { ApiColumn } from '../../shell/DataTable'
import { Button } from '../../shell/controls'
import { Drawer } from '../../shell/Drawer'
import { Dot, Empty } from '../../shell/primitives'

interface Row extends MemberRecord {
  expiresMs: number
  state: 'valid' | 'expiring' | 'expired'
}

const signedOpSchema = z.record(z.string(), z.unknown())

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
  const [addOpen, setAddOpen] = useState(false)
  const [signedOpText, setSignedOpText] = useState('')
  const [parseError, setParseError] = useState<string | null>(null)
  const addMember = useMutation({
    mutationFn: (signedOp: unknown) => api.addMember(signedOp),
  })

  const rows: Row[] = members.map((member) => {
    const expiresMs = Number(member.expires) * 1000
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
          <span className="font-mono text-[12px]">{shortHex(row.original.node)}</span>
          {row.original.node === localId ? (
            <span className="text-[11px] text-[var(--muted-fg)]">本机</span>
          ) : null}
        </span>
      ),
    },
    {
      id: 'revision',
      header: 'revision',
      meta: { width: '88px', align: 'right' },
      cell: () => <span className="text-[12px] text-[var(--muted-fg)]">—</span>,
    },
    {
      id: 'relay',
      header: 'relay',
      meta: { width: '64px' },
      cell: ({ row }) => <span className="text-[12px]">{row.original.relay ? '是' : '—'}</span>,
    },
    {
      id: 'data',
      header: 'data',
      meta: { width: '64px' },
      cell: ({ row }) => <span className="text-[12px]">{row.original.data ? '是' : '—'}</span>,
    },
    {
      id: 'expires',
      header: '票据到期',
      meta: { width: '140px' },
      cell: ({ row }) => (
        <span
          className="text-[12px]"
          style={{
            color:
              row.original.state === 'expiring'
                ? 'var(--warning-text)'
                : row.original.state === 'expired'
                  ? 'var(--muted-fg)'
                  : undefined,
          }}
        >
          {formatRemaining(row.original.expiresMs - now)}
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
          className="text-[12px] text-[var(--muted-fg)] hover:text-[var(--fg)]"
        >
          详情
        </button>
      ),
    },
  ]

  return (
    <>
      <div className="flex flex-wrap items-center justify-end gap-3">
        <span className="t-label text-[var(--muted-fg)]">成员上限与槽位见本机配置同步配置</span>
        <Button variant="secondary" size="sm" onClick={() => setAddOpen(true)}>
          提交成员变更
        </Button>
      </div>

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
            <Row label="票据到期">{formatUnixSeconds(selected.expires)}</Row>
            <Row label="剩余">{formatRemaining(Number(selected.expires) * 1000 - now)}</Row>
          </dl>
        ) : null}
      </Drawer>

      <Drawer
        open={addOpen}
        onClose={() => {
          setAddOpen(false)
          setSignedOpText('')
          setParseError(null)
        }}
        title="添加成员"
        subtitle="粘贴已签名的 add_member 操作 JSON"
        footer={
          <div className="flex items-center justify-end gap-2">
            <Button variant="text" size="sm" onClick={() => setAddOpen(false)}>
              取消
            </Button>
            <Button
              variant="primary"
              size="sm"
              disabled={addMember.isPending}
              onClick={() => {
                let parsed: unknown
                try {
                  parsed = JSON.parse(signedOpText)
                } catch {
                  setParseError('不是合法 JSON')
                  return
                }
                const result = signedOpSchema.safeParse(parsed)
                if (!result.success) {
                  setParseError('操作必须是 JSON 对象')
                  return
                }
                setParseError(null)
                addMember.mutate(result.data)
              }}
            >
              {addMember.isPending ? '提交中…' : '提交成员变更'}
            </Button>
          </div>
        }
      >
        <p className="mb-2 text-[12px] text-[var(--muted-fg)]">
          配置变更需要管理员签名；本页不持有私钥，只转发由外部签名器产出的
          <span className="font-mono"> signed_op</span>。
        </p>
        <textarea
          value={signedOpText}
          onChange={(event) => setSignedOpText(event.target.value)}
          rows={12}
          spellCheck={false}
          placeholder='{"claims":{…},"author_public":"…","action":{"type":"add_member",…},"signature":"…"}'
          className="w-full rounded-[var(--radius-control)] border border-[var(--border-strong)] bg-[var(--surface)] p-2 font-mono text-[11.5px]"
        />
        {parseError ? (
          <p className="mt-2 text-[12px] text-[var(--destructive-text)]">{parseError}</p>
        ) : null}
        {addMember.isError ? (
          <p className="mt-2 text-[12px] text-[var(--destructive-text)]">{addMember.error.message}</p>
        ) : null}
        {addMember.isSuccess ? (
          <p className="mt-2 text-[12px] text-[var(--success-text)]">
            已提交：{addMember.data.state} · {shortHex(addMember.data.op_id)}
          </p>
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
    <div className="flex items-start gap-3 border-b border-[var(--border)] py-1.5 last:border-b-0">
      <dt className="t-label w-[96px] shrink-0 text-[var(--muted-fg)]">{label}</dt>
      <dd className={`min-w-0 flex-1 break-all text-[12px] ${mono ? 'font-mono text-[11.5px]' : ''}`}>
        {children}
      </dd>
    </div>
  )
}
