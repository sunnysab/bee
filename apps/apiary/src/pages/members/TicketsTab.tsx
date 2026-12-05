import { FileSearch, Ticket } from 'lucide-react'
import { useEffect, useMemo, useState } from 'react'
import { useMutation } from '@tanstack/react-query'
import { z } from 'zod'
import { api } from '../../api/client'
import { RpcError } from '../../api/bridge'
import type { MemberRecord, TicketClaims, TicketInspect } from '../../api/types'
import { formatRemaining, formatUnixSeconds, shortHex } from '../../lib/format'
import { DataTable } from '../../shell/DataTable'
import type { ApiColumn } from '../../shell/DataTable'
import { Button, Input } from '../../shell/controls'
import { Drawer } from '../../shell/Drawer'
import { Dot, Empty, ErrorNote, FactRow, Section } from '../../shell/primitives'
import { Field, FormStack, HexInput, InfoBar, TermField, Toggle } from '../../governance/Fields'
import { localInputToSeconds, secondsToLocalInput } from '../../governance/model'

const ONE_DAY = 24 * 3600 * 1000

/** 从错误里取 RPC 码；`ErrorNote` 用它区分失败种类。 */
function codeOf(error: unknown): string | undefined {
  return error instanceof RpcError ? error.code : undefined
}

interface TicketRow {
  node: string
  expiresMs: number
  relay: boolean
  data: boolean
  state: 'valid' | 'expiring' | 'expired'
}

const HEX64 = /^[0-9a-f]{64}$/i
const DECIMAL = /^[0-9]+$/

const claimsSchema = z
  .object({
    authority_ref: z.string().regex(HEX64, 'authority_ref 必须是 64 位十六进制'),
    network: z.string().regex(HEX64, 'network 必须是 64 位十六进制'),
    subject: z.string().regex(HEX64, 'subject 必须是 64 位十六进制'),
    revision: z.string().regex(/^[1-9][0-9]*$/, 'revision 必须是非零十进制'),
    valid_from: z.string().regex(DECIMAL, 'valid_from 必须是 Unix 秒'),
    expires: z.string().regex(DECIMAL, 'expires 必须是 Unix 秒'),
    relay: z.boolean(),
    data: z.boolean(),
  })
  // 服务端的硬边界（`admin_artifacts::issuance`）：窗口必须为正且不超过 3600 秒。
  .refine((value) => Number(value.expires) > Number(value.valid_from), {
    message: '到期必须晚于生效',
    path: ['expires'],
  })
  .refine((value) => Number(value.expires) - Number(value.valid_from) <= 3600, {
    message: '有效期不能超过 3600 秒',
    path: ['expires'],
  })

type ClaimsInput = z.infer<typeof claimsSchema>

/**
 * 票据 tab：本地 API 不枚举票据正本，只提供签发/撤销/检查。
 * 已有票据窗口从成员声明的 expires 推导，并在界面上明确口径。
 *
 * `realm` 不参与票据；`authorityRef` 由本机配置的 Authority 公钥决定，前端读不到，
 * 必须由运维填一次——但填过之后签发就是一个正常的日常动作，所以走表单而不是 CLI。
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
  const [issueSubject, setIssueSubject] = useState('')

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
      cell: ({ row }) => <span className="font-mono">{shortHex(row.original.node, 6, 6)}</span>,
    },
    {
      id: 'expires',
      header: '到期',
      meta: { width: '160px' },
      cell: ({ row }) => (
        <span className="font-mono text-[12.5px] text-[var(--muted-fg)]">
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
        <span className="text-[var(--muted-fg)]">
          {row.original.relay ? 'relay' : '—'} · {row.original.data ? 'data' : '—'}
        </span>
      ),
    },
    {
      id: 'state',
      header: '状态',
      meta: { width: '96px' },
      cell: ({ row }) => (
        <span className="flex items-center gap-1.5">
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
            <Button
              variant="secondary"
              size="sm"
              icon={<FileSearch size={16} strokeWidth={1.75} />}
              onClick={() => setInspectOpen(true)}
            >
              检查票据
            </Button>
            <Button
              variant="primary"
              size="sm"
              title="签发一张有效期不超过 3600 秒的票据；需要 MANAGE_MEMBERS 与本机 Authority"
              icon={<Ticket size={16} strokeWidth={1.75} />}
              onClick={() => {
                setIssueSubject('')
                setIssueOpen(true)
              }}
            >
              签发票据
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
                className="flex min-h-11 items-center gap-3"
              >
                <Dot tone="warning" />
                <span className="font-mono">{shortHex(row.node, 6, 6)}</span>
                <span className="ml-auto text-[var(--warning-text)]">
                  还剩 {formatRemaining(row.expiresMs - now)}
                </span>
                <Button
                  variant="text"
                  size="sm"
                  title="以该成员为 subject 起草一张新票据"
                  onClick={() => {
                    setIssueSubject(row.node)
                    setIssueOpen(true)
                  }}
                >
                  续签
                </Button>
              </li>
            ))}
          </ul>
        )}
      </Section>

      <Section
        title="全部票据"
        icon={<Ticket size={16} strokeWidth={1.75} />}
        meta="TTL 上限 3600s · 窗口来自成员声明，不是票据正本"
      >
        {rows.length === 0 ? (
          <Empty>没有成员声明，因此没有可展示的票据窗口。</Empty>
        ) : (
          <DataTable columns={columns} data={rows} empty="没有成员声明。" />
        )}
      </Section>

      <InspectDrawer
        open={inspectOpen}
        onClose={() => setInspectOpen(false)}
        network={network}
      />
      <IssueDrawer
        open={issueOpen}
        onClose={() => setIssueOpen(false)}
        network={network}
        now={now}
        defaultSubject={issueSubject}
      />
    </>
  )
}

function InspectDrawer({
  open,
  onClose,
  network,
}: {
  open: boolean
  onClose: () => void
  network: string
}) {
  const [ticket, setTicket] = useState('')
  const [result, setResult] = useState<TicketInspect | null>(null)
  const inspect = useMutation({
    mutationFn: (value: string) => api.inspectTicket(value),
    onSuccess: (data) => setResult(data),
  })
  const looksBase64 = result !== null && TICKET_BASE64.test(ticket.trim())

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
            icon={<FileSearch size={16} strokeWidth={1.75} />}
            disabled={ticket.trim().length === 0 || inspect.isPending}
            onClick={() => inspect.mutate(ticket.trim())}
          >
            {inspect.isPending ? '检查中…' : '检查'}
          </Button>
        </div>
      }
    >
      <div className="flex flex-col gap-4">
        <label className="flex flex-col gap-1">
          <span className="text-[15px]">票据正本</span>
          <textarea
            value={ticket}
            onChange={(event) => setTicket(event.target.value)}
            rows={6}
            spellCheck={false}
            className="w-full rounded-[var(--radius-control)] border border-[var(--border-strong)] bg-[var(--surface)] p-2 font-mono text-[12.5px]"
            placeholder="TCKT…"
          />
        </label>

        {inspect.isError ? (
          <ErrorNote message={inspect.error.message} code={codeOf(inspect.error)} />
        ) : null}

        {result ? (
          <Section title="检查结果" meta={looksBase64 ? '正本已提交服务端' : '正本格式可疑'}>
            <div className="flex flex-col">
              <FactRow label="subject" mono labelWidth="104px">
                {result.subject}
              </FactRow>
              <FactRow label="network" mono labelWidth="104px">
                {result.network}
              </FactRow>
              <FactRow label="revision" labelWidth="104px">
                {result.revision}
              </FactRow>
              <FactRow label="生效" labelWidth="104px">
                {formatUnixSeconds(result.valid_from)}
              </FactRow>
              <FactRow label="到期" labelWidth="104px">
                {formatUnixSeconds(result.expires)}
              </FactRow>
              <FactRow label="撤销" labelWidth="104px">
                {result.revoked ? '已撤销' : '未撤销'}
              </FactRow>
              <FactRow label="验签" labelWidth="104px">
                {result.verified ? '通过' : '未通过'}
              </FactRow>
              <FactRow label="本机网络" mono labelWidth="104px">
                {network || '—'}
              </FactRow>
            </div>
          </Section>
        ) : null}
      </div>
    </Drawer>
  )
}

const TICKET_BASE64 = /^[A-Za-z0-9+/]+={0,2}$/

function IssueDrawer({
  open,
  onClose,
  network,
  now,
  defaultSubject,
}: {
  open: boolean
  onClose: () => void
  network: string
  now: number
  defaultSubject: string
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
  const revoke = useMutation({
    mutationFn: (claims: ClaimsInput) =>
      api.revokeTicket(claims.authority_ref, toClaims(claims)),
  })

  // 抽屉每次打开（或本机网络迟到）都用最新网络与本机时间重置一段合法窗口；subject
  // 可来自「续签」。依赖只有 open/network/defaultSubject，输入本身不会触发重置。
  const reset = (subject: string) => {
    const base = Math.floor(Date.now() / 1000)
    setValues({
      authority_ref: '',
      network,
      subject,
      revision: '1',
      valid_from: String(base),
      expires: String(base + 3600),
      relay: false,
      data: false,
    })
  }
  useEffect(() => {
    if (!open) return
    reset(defaultSubject)
  }, [open, network, defaultSubject])

  return (
    <Drawer
      open={open}
      onClose={() => {
        onClose()
        issue.reset()
        revoke.reset()
        setError(null)
      }}
      title="签发票据"
      subtitle="有效期 1–3600 秒；撤销只改签发账本"
      footer={
        <div className="flex items-center justify-end gap-2">
          <Button variant="text" size="sm" onClick={onClose}>
            取消
          </Button>
          <Button
            variant="secondary"
            size="sm"
            disabled={issue.isPending || revoke.isPending}
            onClick={() => {
              const parsedResult = claimsSchema.safeParse(values)
              if (!parsedResult.success) {
                setError(parsedResult.error.issues[0]?.message ?? '字段不合法')
                return
              }
              setError(null)
              revoke.mutate(parsedResult.data)
            }}
          >
            {revoke.isPending ? '撤销中…' : '撤销这张票据'}
          </Button>
          <Button
            variant="primary"
            size="sm"
            icon={<Ticket size={16} strokeWidth={1.75} />}
            disabled={issue.isPending || revoke.isPending || network === ''}
            onClick={() => {
              const parsedResult = claimsSchema.safeParse(values)
              if (!parsedResult.success) {
                setError(parsedResult.error.issues[0]?.message ?? '字段不合法')
                return
              }
              setError(null)
              issue.mutate(parsedResult.data)
            }}
          >
            {issue.isPending ? '签发中…' : '签发'}
          </Button>
        </div>
      }
    >
      <div className="flex flex-col gap-4">
        <InfoBar tone="info" title="authority_ref 必须是本机配置的 Authority 公钥">
          bee 只接受本机 <span className="font-mono">[admin_authority].signer_file</span> 对应的
          公钥；取不到时签发会回 <span className="font-mono">SIGNER_UNAVAILABLE</span>。同一
          subject 的 revision 只能前进，撤销后要再签发必须用更大的 revision。
        </InfoBar>

        <FormStack>
          <Field label="authority_ref" source="手填">
            <HexInput
              value={values.authority_ref}
              bytes={32}
              onChange={(value) => setValues((current) => ({ ...current, authority_ref: value }))}
            />
          </Field>
          <Field label="network" source="派生" hint="取自本机 head；票据只能签发给本机网络。">
            {network ? (
              <span className="break-all font-mono text-[15px]">{network}</span>
            ) : (
              <span className="text-[15px] text-[var(--destructive-text)]">
                尚未读到本机网络标识，暂不能签发
              </span>
            )}
          </Field>
          <Field label="subject" source="手填" hint="目标设备的 32 字节公钥，不是 NodeID。">
            <HexInput
              value={values.subject}
              bytes={32}
              onChange={(value) => setValues((current) => ({ ...current, subject: value }))}
            />
          </Field>
          <Field label="revision" source="手填" hint="同一 subject 必须严格递增，否则 REVISION_CONFLICT。">
            <Input
              value={values.revision}
              inputMode="numeric"
              onChange={(event) =>
                setValues((current) => ({ ...current, revision: event.target.value.trim() }))
              }
              className="w-[160px] font-mono"
            />
          </Field>
          <TermField
            label="有效至"
            source="手填"
            value={values.expires}
            onChange={(value) => setValues((current) => ({ ...current, expires: value }))}
            nowSeconds={Math.floor(now / 1000)}
          />
          <Field
            label="生效"
            source="手填"
            hint="服务端要求 生效 < 到期，且窗口不超过 3600 秒。"
          >
            <Input
              type="datetime-local"
              value={secondsToLocalInput(values.valid_from)}
              onChange={(event) => {
                const seconds = localInputToSeconds(event.target.value)
                if (seconds !== null) {
                  setValues((current) => ({ ...current, valid_from: seconds }))
                }
              }}
            />
          </Field>
          <div className="flex flex-wrap gap-6">
            <Toggle
              label="relay"
              checked={values.relay}
              onChange={(checked) => setValues((current) => ({ ...current, relay: checked }))}
            />
            <Toggle
              label="data"
              checked={values.data}
              onChange={(checked) => setValues((current) => ({ ...current, data: checked }))}
            />
          </div>
        </FormStack>

        <div className="flex flex-wrap gap-2">
          <Button variant="text" size="sm" onClick={() => reset(defaultSubject)}>
            用当前网络与时间重置窗口
          </Button>
        </div>

        {error ? <ErrorNote message={error} /> : null}
        {issue.isError ? (
          <ErrorNote message={issue.error.message} code={codeOf(issue.error)} />
        ) : null}
        {revoke.isError ? (
          <ErrorNote message={revoke.error.message} code={codeOf(revoke.error)} />
        ) : null}

        {issue.isSuccess ? (
          <Section title="已签发" meta={`revision ${issue.data.revision}`}>
            <div className="flex flex-col gap-2">
              <FactRow label="sha256" mono labelWidth="104px">
                {issue.data.ticket_sha256}
              </FactRow>
              <FactRow label="state" labelWidth="104px">
                {issue.data.state}
              </FactRow>
              <textarea
                readOnly
                value={issue.data.ticket}
                rows={5}
                className="w-full rounded-[var(--radius-control)] border border-[var(--border)] bg-[var(--surface)] p-2 font-mono text-[12.5px]"
              />
            </div>
          </Section>
        ) : null}

        {revoke.isSuccess ? (
          <Section title="已撤销" meta={`revision ${revoke.data.revision}`}>
            <div className="flex flex-col">
              <FactRow label="sha256" mono labelWidth="104px">
                {revoke.data.ticket_sha256}
              </FactRow>
              <FactRow label="state" labelWidth="104px">
                {revoke.data.state}
              </FactRow>
            </div>
          </Section>
        ) : null}
      </div>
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
