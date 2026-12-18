import { PenLine, ShieldCheck, Signature } from 'lucide-react'
import { useMemo, useState } from 'react'
import { useMutation } from '@tanstack/react-query'
import { api } from '../../api/client'
import { useCapabilities, useConfig, useManagementHead } from '../../api/queries'
import { useManagementSelf } from '../../state/connection'
import type { PrepareOpResult } from '../../api/types'
import { formatUnixSeconds, shortHex } from '../../lib/format'
import { Button } from '../../shell/controls'
import { Dot, Empty, Section } from '../../shell/primitives'
import { cn } from '../../lib/cn'
import { failureOf } from '../../lib/query'
import { QueryFallback } from '../../shell/queryState'

const PERMISSIONS: ReadonlyArray<{ name: string; bit: number }> = [
  { name: 'MANAGE_MEMBERS', bit: 1 },
  { name: 'MANAGE_ACL', bit: 2 },
  { name: 'ALLOCATE_ADDRESSES', bit: 4 },
  { name: 'MANAGE_IP_POOLS', bit: 8 },
  { name: 'PUBLISH_SERVICES', bit: 16 },
  { name: 'MANAGE_PEERING', bit: 32 },
  { name: 'DELEGATE_ADMIN', bit: 64 },
  { name: 'ALLOCATE_OWN_ADDRESS', bit: 128 },
]

const ACTION_TYPES = [
  'add_member',
  'remove_member',
  'grant_capability',
  'revoke_capability',
  'put_path_policy',
  'remove_path_policy',
] as const

/** 能力 tab：授权列表、权限位对照，以及“准备并签名”的离机签名输入。 */
export function CapabilitiesTab({ network }: { network: string | null }) {
  const capabilities = useCapabilities()
  const config = useConfig()
  const head = useManagementHead()
  const self = useManagementSelf()
  // 三份读取各自失败都会让本页画出假事实：空授权列表、假「未配置」密钥、静默禁用的提交。
  const grantsFailure = failureOf(capabilities)
  const headFailure = failureOf(head)
  const selfFailure = failureOf(self)
  const configFailure = failureOf(config)
  const grants = capabilities.data?.items ?? []
  const [subject, setSubject] = useState<string>('')
  const activeSubject = subject || grants[0]?.subject || ''
  const grant = grants.find((item) => item.subject === activeSubject)

  const signingKeyConfigured = Boolean(config.data?.config.admin_public_key)

  const prepare = useMutation({
    mutationFn: (input: {
      authorPublic: string
      actionType: string
      actionParams: Record<string, unknown>
    }) => {
      if (!head.data) throw new Error('读不到网络配置版本')
      if (!self.data) throw new Error('读不到本机身份与作者序号')
      // 作者序号与 proof 都取自本机：猜一个值会触发 MANAGEMENT_AUTHOR_EQUIVOCATION，
      // 代价是作者被永久隔离，所以缺任何一项都直接拒绝。
      const root = self.data.root
      const owners = self.data.grants.filter((grant) => grant.active)
      const proof = root ? '0'.repeat(64) : owners[0]?.grant
      if (!proof) throw new Error('非管理根身份没有可用授权，无法准备签名材料')
      return api.prepareOp({
        claims: {
          network: head.data.network,
          epoch: head.data.epoch,
          author_seq: self.data.next_author_seq,
          issued: String(Math.floor(Date.now() / 1000)),
          expires: '18446744073709551615',
          capability_proof: proof,
          parents: proof === '0'.repeat(64) ? [] : [proof],
        },
        author_public: input.authorPublic,
        action: { type: input.actionType, ...input.actionParams },
      })
    },
  })
  const [authorPublic, setAuthorPublic] = useState('')
  const [actionType, setActionType] = useState<string>(ACTION_TYPES[0])
  const [paramsText, setParamsText] = useState('{\n  "node": "",\n  "expires": "0",\n  "relay": false,\n  "data": false\n}')
  const [formError, setFormError] = useState<string | null>(null)

  const subjects = useMemo(() => {
    const unique = new Map<string, string>()
    for (const item of grants) unique.set(item.subject, shortHex(item.subject, 6, 6))
    return [...unique.entries()]
  }, [grants])

  // 三份读取任一失败都不继续画：授权列表为空、签名密钥「未配置」、提交按钮静默禁用
  // 都会变成假事实，用户会以为「确实没有 / 确实不能」。
  if (grantsFailure !== 'ready') {
    return (
      <QueryFallback
        failure={grantsFailure}
        error={capabilities.error}
        capability="DELEGATE_ADMIN"
        loading="读取能力授权…"
      />
    )
  }
  if (selfFailure !== 'ready') {
    return (
      <QueryFallback
        failure={selfFailure}
        error={self.error}
        capability="admin 认证"
        loading="读取本机签名者…"
      />
    )
  }
  if (headFailure !== 'ready') {
    return (
      <QueryFallback
        failure={headFailure}
        error={head.error}
        capability="DELEGATE_ADMIN"
        loading="读取管理 head…"
      />
    )
  }

  return (
    <>
      <Section title="权限概览" icon={<ShieldCheck size={16} strokeWidth={1.75} />}>
        <div className="flex flex-wrap items-center gap-x-4 gap-y-1">
          <span>{grants.length} 个能力授权</span>
          <span className={cn('flex items-center gap-1.5')}>
            <Dot tone={configFailure === 'ready' && signingKeyConfigured ? 'success' : 'idle'} />
            {configFailure === 'ready'
              ? `本机签名密钥 ${signingKeyConfigured ? '已配置' : '未配置'}`
              : '本机签名密钥读不到（config.get 失败）'}
          </span>
          <span className="text-[var(--muted-fg)]">
            网络 {network ? shortHex(network) : '—'}
          </span>
        </div>
        {grants.length === 0 ? (
          <Empty>没有能力授权记录。</Empty>
        ) : (
          <div className="flex flex-col gap-1">
            <label className="flex flex-wrap items-center gap-2">
              <span className="text-[12.5px] text-[var(--muted-fg)]">主体</span>
              <select
                value={activeSubject}
                onChange={(event) => setSubject(event.target.value)}
                className="h-[34px] rounded-[var(--radius-control)] border border-[var(--border-strong)] bg-[var(--surface)] px-2 font-mono text-[12.5px]"
              >
                {subjects.map(([id, label]) => (
                  <option key={id} value={id}>
                    {label}
                  </option>
                ))}
              </select>
              {grant ? (
                <span className="text-[var(--muted-fg)]">
                  mask {grant.mask} · {grant.scope.kind === 'network' ? '全网' : shortHex(grant.scope.kind === 'resource' ? grant.scope.resource_id : '')} ·
                  到期 {formatUnixSeconds(grant.expires)}
                </span>
              ) : null}
            </label>

            <div className="mt-1 flex flex-col">
              {PERMISSIONS.map((permission) => {
                const held = grant ? (grant.mask & permission.bit) !== 0 : false
                return (
                  <div
                    key={permission.name}
                    className="flex min-h-8 items-center gap-3"
                  >
                    <span className="w-[180px] shrink-0 font-mono text-[12.5px]">
                      {permission.name}
                    </span>
                    <span className="min-w-0 flex-1 text-[var(--muted-fg)]">
                      {describePermission(permission.name)}
                    </span>
                    <span
                      className={cn(
                        'w-10 shrink-0 text-right',
                        held ? 'text-[var(--success-text)]' : 'text-[var(--muted-fg)]',
                      )}
                    >
                      {held ? '是' : '否'}
                    </span>
                  </div>
                )
              })}
            </div>
          </div>
        )}
      </Section>

      <Section title="提交变更" icon={<Signature size={16} strokeWidth={1.75} />} meta="权限位固定 7 个 · 地址池与票据需各自权限">
        <span className="text-[15px] text-[var(--muted-fg)]">
          只准备签名材料；签名与 <span className="font-mono">management.submit_op</span> 由外部完成
        </span>
        <div className="grid gap-2 md:grid-cols-2">
          <label className="flex flex-col gap-1">
            <span className="text-[12.5px] text-[var(--muted-fg)]">动作</span>
            <select
              value={actionType}
              onChange={(event) => setActionType(event.target.value)}
              className="h-[34px] rounded-[var(--radius-control)] border border-[var(--border-strong)] bg-[var(--surface)] px-2"
            >
              {ACTION_TYPES.map((type) => (
                <option key={type} value={type}>
                  {type}
                </option>
              ))}
            </select>
          </label>
          <label className="flex flex-col gap-1">
            <span className="text-[12.5px] text-[var(--muted-fg)]">作者公钥 · 64 hex</span>
            <input
              value={authorPublic}
              onChange={(event) => setAuthorPublic(event.target.value)}
              className="h-[34px] rounded-[var(--radius-control)] border border-[var(--border-strong)] bg-[var(--surface)] px-2 font-mono text-[12.5px]"
            />
          </label>
        </div>
        <label className="flex flex-col gap-1">
          <span className="text-[12.5px] text-[var(--muted-fg)]">动作参数 · JSON</span>
          <textarea
            value={paramsText}
            onChange={(event) => setParamsText(event.target.value)}
            rows={5}
            spellCheck={false}
            className="w-full rounded-[var(--radius-control)] border border-[var(--border-strong)] bg-[var(--surface)] p-2 font-mono text-[12.5px]"
          />
        </label>
        <div className="flex items-center justify-end gap-2">
          <Button
            variant="primary"
            size="sm"
            icon={<PenLine size={16} strokeWidth={1.75} />}
            disabled={prepare.isPending || !head.data || !self.data}
            onClick={() => {
              if (!/^[0-9a-fA-F]{64}$/.test(authorPublic)) {
                setFormError('作者公钥必须是 64 位十六进制')
                return
              }
              let params: unknown
              try {
                params = JSON.parse(paramsText)
              } catch {
                setFormError('动作参数不是合法 JSON')
                return
              }
              if (typeof params !== 'object' || params === null) {
                setFormError('动作参数必须是 JSON 对象')
                return
              }
              setFormError(null)
              prepare.mutate({
                authorPublic: authorPublic.toLowerCase(),
                actionType,
                actionParams: params as Record<string, unknown>,
              })
            }}
          >
            {prepare.isPending ? '准备中…' : '准备并签名'}
          </Button>
        </div>
        {formError ? (
          <p className="text-[var(--destructive-text)]">{formError}</p>
        ) : null}
        {prepare.isError ? (
          <p className="text-[var(--destructive-text)]">{prepare.error.message}</p>
        ) : null}
        {prepare.data ? <SigningMaterial result={prepare.data} /> : null}
      </Section>
    </>
  )
}

function SigningMaterial({ result }: { result: PrepareOpResult }) {
  return (
    <div className="flex flex-col gap-2 pt-3">
      <p className="text-[var(--success-text)]">
        签名输入已生成；有效期至 {formatUnixSeconds(result.expires_at)}
      </p>
      <textarea
        readOnly
        value={result.signing_input_base64}
        rows={4}
        className="w-full rounded-[var(--radius-control)] border border-[var(--border)] bg-[var(--surface)] p-2 font-mono text-[12.5px]"
      />
      <p className="font-mono text-[12.5px] text-[var(--subtle-fg)]">
        prepare_token {result.prepare_token}
      </p>
    </div>
  )
}

function describePermission(name: string): string {
  switch (name) {
    case 'MANAGE_MEMBERS':
      return '增删成员与票据'
    case 'MANAGE_ACL':
      return '规则与 Guest 策略'
    case 'ALLOCATE_ADDRESSES':
      return '分配地址与 Guest 地址'
    case 'MANAGE_IP_POOLS':
      return '地址池定义'
    case 'PUBLISH_SERVICES':
      return '服务定义与实例'
    case 'MANAGE_PEERING':
      return '连通性与路径策略'
    case 'DELEGATE_ADMIN':
      return '读取配置与提交'
    case 'ALLOCATE_OWN_ADDRESS':
      return '成员申请自身动态地址'
    default:
      return ''
  }
}
