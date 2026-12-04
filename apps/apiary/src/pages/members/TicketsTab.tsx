import { useMemo, useState } from 'react'
import { useMutation } from '@tanstack/react-query'
import { z } from 'zod'
import { api } from '../../api/client'
import type { MemberRecord, TicketClaims, TicketInspect } from '../../api/types'
import { formatRemaining, formatUnixSeconds, shortHex } from '../../lib/format'
import { DataTable } from '../../shell/DataTable'
import type { ApiColumn } from '../../shell/DataTable'
import { Button } from '../../shell/controls'
import { Drawer } from '../../shell/Drawer'
import { Caption, Dot, Empty, Section } from '../../shell/primitives'

const ONE_DAY = 24 * 3600 * 1000

interface TicketRow {
  node: string
  expiresMs: number
  relay: boolean
  data: boolean
  state: 'valid' | 'expiring' | 'expired'
}

const claimsSchema = z.object({
  authority_ref: z.string().regex(/^[0-9a-f]{64}$/i, 'authority_ref 必须是 64 位十六进制'),
  network: z.string().regex(/^[0-9a-f]{64}$/i, 'network 必须是 64 位十六进制'),
  subject: z.string().regex(/^[0-9a-f]{64}$/i, 'subject 必须是 64 位十六进制'),
  revision: z.string().regex(/^[1-9][0-9]*$/, 'revision 必须是非零十进制'),
  valid_from: z.string().regex(/^[0-9]+$/, 'valid_from 必须是 Unix 秒'),
  expires: z.string().regex(/^[0-9]+$/, 'expires 必须是 Unix 秒'),
  relay: z.boolean(),
  data: z.boolean(),
})

type ClaimsInput = z.infer<typeof claimsSchema>

/**
 * 票据 tab：本地 API 不枚举票据正本，只提供签发/撤销/检查。
 * 已有票据窗口从成员声明的 expires 推导，并在界面上明确口径。
 */
export function TicketsTab({
  members,
  network,
  now,
}: {
  members: readonly MemberRecord[]
  network: string
  now: number
}) {
  const [inspectOpen, setInspectOpen] = useState(false)
  const [issueOpen, setIssueOpen] = useState(false)

  const rows: TicketRow[] = useMemo(
    () =>
      members.map((member) => {
        const expiresMs = Number(member.expires) * 1000
        const remaining = expiresMs - now
        return {
          node: member.node,
          expiresMs,
          relay: member.relay,
          data: member.data,
          state: remaining <= 0 ? 'expired' : remaining <= ONE_DAY ? 'expiring' : 'valid',
        }
      }),
    [members, now],
  )

  const expiring = rows.filter((row) => row.state === 'expiring')

  const columns: ReadonlyArray<ApiColumn<TicketRow>> = [
    {
      id: 'node',
      header: 'node',
      meta: { width: '200px' },
      cell: ({ row }) => <span className="font-mono text-[12px]">{shortHex(row.original.node, 6, 6)}</span>,
    },
    {
      id: 'expires',
      header: '到期',
      meta: { width: '160px' },
      cell: ({ row }) => (
        <span className="font-mono text-[11px] text-[var(--muted-fg)]">
          {formatUnixSeconds(Math.floor(row.original.expiresMs / 1000))}
        </span>
      ),
    },
    {
      id: 'remaining',
      header: '剩余',
      meta: { width: '120px', align: 'right' },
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
      id: 'relay-data',
      header: 'relay/data',
      meta: { width: '96px' },
      cell: ({ row }) => (
        <span className="text-[12px] text-[var(--muted-fg)]">
          {row.original.relay ? 'relay' : '—'} · {row.original.data ? 'data' : '—'}
        </span>
      ),
    },
    {
      id: 'state',
      header: '状态',
      meta: { width: '96px' },
      cell: ({ row }) => (
        <span className="flex items-center gap-1.5 text-[12px]">
          <Dot
            tone={
              row.original.state === 'valid'
                ? 'success'
                : row.original.state === 'expiring'
                  ? 'warning'
                  : 'idle'
            }
          />
          {row.original.state === 'valid' ? '有效' : row.original.state === 'expiring' ? '即将过期' : '已过期'}
        </span>
      ),
    },
  ]

  return (
    <>
      <Section
        title="即将过期"
        meta={`${expiring.length} 张 24 小时内过期`}
        actions={
          <>
            <Button variant="secondary" size="sm" onClick={() => setInspectOpen(true)}>
              检查票据
            </Button>
            <Button
              variant="primary"
              size="sm"
              title="票据签发由本机运维用 bee admin tickets issue 完成，接口不向 GUI 开放"
              onClick={() => setIssueOpen(true)}
            >
              签发（运维执行）
            </Button>
          </>
        }
      >
        {expiring.length === 0 ? (
          <Empty>24 小时内没有到期的票据。</Empty>
        ) : (
          <ul className="flex flex-col">
            {expiring.map((row) => (
              <li
                key={row.node}
                className="flex min-h-11 items-center gap-3 border-b border-[var(--border)] py-2 last:border-b-0"
              >
                <Dot tone="warning" />
                <span className="font-mono text-[12px]">{shortHex(row.node, 6, 6)}</span>
                <span className="ml-auto text-[12px] text-[var(--warning-text)]">
                  还剩 {formatRemaining(row.expiresMs - now)}
                </span>
                <Button
                  variant="text"
                  size="sm"
                  title="票据签发由本机运维用 bee admin tickets issue 完成，接口不向 GUI 开放"
                  onClick={() => setIssueOpen(true)}
                >
                  续签
                </Button>
              </li>
            ))}
          </ul>
        )}
      </Section>

      <Section title="全部票据">
        {rows.length === 0 ? (
          <Empty>没有成员声明，因此没有可展示的票据窗口。</Empty>
        ) : (
          <DataTable columns={columns} data={rows} empty="没有成员声明。" />
        )}
      </Section>

      <Caption>
        TTL 上限 3600s · 撤销票据不带 relay/data · 本机 API 不枚举票据正本。票据签发与撤销由本机运维用
        bee admin tickets issue|revoke 完成，特权桥刻意不转发这两个方法。
      </Caption>

      <InspectDrawer open={inspectOpen} onClose={() => setInspectOpen(false)} />
      <IssueDrawer
        open={issueOpen}
        onClose={() => setIssueOpen(false)}
        network={network}
        now={now}
      />
    </>
  )
}

function InspectDrawer({ open, onClose }: { open: boolean; onClose: () => void }) {
  const [ticket, setTicket] = useState('')
  const [result, setResult] = useState<TicketInspect | null>(null)
  const inspect = useMutation({
    mutationFn: (value: string) => api.inspectTicket(value),
    onSuccess: (data) => setResult(data),
  })

  return (
    <Drawer
      open={open}
      onClose={() => {
        onClose()
        setResult(null)
        inspect.reset()
      }}
      title="检查票据"
      subtitle="粘贴 Base64 的 TCKT 正本"
      footer={
        <div className="flex justify-end">
          <Button
            variant="primary"
            size="sm"
            disabled={ticket.trim().length === 0 || inspect.isPending}
            onClick={() => inspect.mutate(ticket.trim())}
          >
            {inspect.isPending ? '检查中…' : '检查'}
          </Button>
        </div>
      }
    >
      <textarea
        value={ticket}
        onChange={(event) => setTicket(event.target.value)}
        rows={6}
        spellCheck={false}
        className="w-full rounded-[var(--radius-control)] border border-[var(--border-strong)] bg-[var(--surface)] p-2 font-mono text-[11.5px]"
        placeholder="TCKT…"
      />
      {inspect.isError ? (
        <p className="mt-2 text-[12px] text-[var(--destructive-text)]">{inspect.error.message}</p>
      ) : null}
      {result ? (
        <dl className="mt-3 flex flex-col">
          <Fact label="subject" mono>
            {result.subject}
          </Fact>
          <Fact label="network" mono>
            {result.network}
          </Fact>
          <Fact label="revision">{result.revision}</Fact>
          <Fact label="生效">{formatUnixSeconds(result.valid_from)}</Fact>
          <Fact label="到期">{formatUnixSeconds(result.expires)}</Fact>
          <Fact label="撤销">{result.revoked ? '已撤销' : '未撤销'}</Fact>
          <Fact label="验签">{result.verified ? '通过' : '未通过'}</Fact>
        </dl>
      ) : null}
    </Drawer>
  )
}

function IssueDrawer({
  open,
  onClose,
  network,
  now,
}: {
  open: boolean
  onClose: () => void
  network: string
  now: number
}) {
  const [values, setValues] = useState<ClaimsInput>({
    authority_ref: '',
    network,
    subject: '',
    revision: '1',
    valid_from: String(Math.floor(now / 1000)),
    expires: String(Math.floor(now / 1000) + 3600),
    relay: false,
    data: false,
  })
  const [error, setError] = useState<string | null>(null)
  const issue = useMutation({
    mutationFn: (claims: ClaimsInput) =>
      api.issueTicket(claims.authority_ref, toClaims(claims)),
  })

  return (
    <Drawer
      open={open}
      onClose={() => {
        onClose()
        issue.reset()
        setError(null)
      }}
      title="签发票据"
      subtitle="有效期不超过 3600 秒"
      footer={
        <div className="flex items-center justify-end gap-2">
          <Button variant="text" size="sm" onClick={onClose}>
            取消
          </Button>
          <Button
            variant="primary"
            size="sm"
            disabled={issue.isPending}
            onClick={() => {
              const parsed = claimsSchema.safeParse(values)
              if (!parsed.success) {
                setError(parsed.error.issues[0]?.message ?? '字段不合法')
                return
              }
              setError(null)
              issue.mutate(parsed.data)
            }}
          >
            {issue.isPending ? '签发中…' : '签发'}
          </Button>
        </div>
      }
    >
      <div className="grid grid-cols-1 gap-2">
        <Field
          label="authority_ref"
          value={values.authority_ref}
          onChange={(value) => setValues((current) => ({ ...current, authority_ref: value }))}
          mono
        />
        <Field
          label="network"
          value={values.network}
          onChange={(value) => setValues((current) => ({ ...current, network: value }))}
          mono
        />
        <Field
          label="subject"
          value={values.subject}
          onChange={(value) => setValues((current) => ({ ...current, subject: value }))}
          mono
        />
        <div className="grid grid-cols-3 gap-2">
          <Field
            label="revision"
            value={values.revision}
            onChange={(value) => setValues((current) => ({ ...current, revision: value }))}
          />
          <Field
            label="valid_from"
            value={values.valid_from}
            onChange={(value) => setValues((current) => ({ ...current, valid_from: value }))}
          />
          <Field
            label="expires"
            value={values.expires}
            onChange={(value) => setValues((current) => ({ ...current, expires: value }))}
          />
        </div>
        <div className="flex items-center gap-4 pt-1">
          <label className="flex items-center gap-2 text-[12px]">
            <input
              type="checkbox"
              checked={values.relay}
              onChange={(event) => setValues((current) => ({ ...current, relay: event.target.checked }))}
              className="size-3.5 accent-[var(--honey)]"
            />
            relay
          </label>
          <label className="flex items-center gap-2 text-[12px]">
            <input
              type="checkbox"
              checked={values.data}
              onChange={(event) => setValues((current) => ({ ...current, data: event.target.checked }))}
              className="size-3.5 accent-[var(--honey)]"
            />
            data
          </label>
        </div>
      </div>
      {error ? <p className="mt-2 text-[12px] text-[var(--destructive-text)]">{error}</p> : null}
      {issue.isError ? (
        <p className="mt-2 text-[12px] text-[var(--destructive-text)]">{issue.error.message}</p>
      ) : null}
      {issue.isSuccess ? (
        <div className="mt-3">
          <p className="text-[12px] text-[var(--success-text)]">
            已签发 revision {issue.data.revision}；sha256 {shortHex(issue.data.ticket_sha256, 8, 8)}
          </p>
          <textarea
            readOnly
            value={issue.data.ticket}
            rows={5}
            className="mt-2 w-full rounded-[var(--radius-control)] border border-[var(--border)] bg-[var(--surface)] p-2 font-mono text-[11px]"
          />
        </div>
      ) : null}
    </Drawer>
  )
}

function toClaims(values: ClaimsInput): TicketClaims {
  return {
    network: values.network.toLowerCase(),
    subject: values.subject.toLowerCase(),
    revision: values.revision,
    valid_from: values.valid_from,
    expires: values.expires,
    relay: values.relay,
    data: values.data,
  }
}

function Field({
  label,
  value,
  onChange,
  mono,
}: {
  label: string
  value: string
  onChange: (value: string) => void
  mono?: boolean
}) {
  return (
    <label className="flex flex-col gap-1">
      <span className="t-label text-[var(--muted-fg)]">{label}</span>
      <input
        value={value}
        onChange={(event) => onChange(event.target.value)}
        className={`h-7 rounded-[var(--radius-control)] border border-[var(--border-strong)] bg-[var(--surface)] px-2 text-[12px] ${
          mono ? 'font-mono text-[11.5px]' : ''
        }`}
      />
    </label>
  )
}

function Fact({ label, mono, children }: { label: string; mono?: boolean; children: React.ReactNode }) {
  return (
    <div className="flex items-start gap-3 border-b border-[var(--border)] py-1.5 last:border-b-0">
      <dt className="t-label w-[84px] shrink-0 text-[var(--muted-fg)]">{label}</dt>
      <dd className={`min-w-0 flex-1 break-all text-[12px] ${mono ? 'font-mono text-[11.5px]' : ''}`}>
        {children}
      </dd>
    </div>
  )
}
