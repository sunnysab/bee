import { CheckCircle2, History, PenLine, RefreshCw, RotateCcw, Server } from 'lucide-react'
import { useMemo, useState } from 'react'
import { useMutation } from '@tanstack/react-query'
import { api } from '../../api/client'
import { useConfig, useNodeLifecycle } from '../../api/queries'
import { useNodeStatus } from '../../state/connection'
import type { ConfigValidateResult } from '../../api/types'
import { parseToml, stringifyToml, topLevelPatch } from '../../lib/toml'
import type { TomlObject } from '../../lib/toml'
import { Button, TextButton } from '../../shell/controls'
import {
  Dot,
  Empty,
  Section,
  PageHeader,
  FactRow,
} from '../../shell/primitives'
import { ActionError } from '../../shell/ActionError'
import { rpcCode } from '../../lib/query'
import { ReadGate } from '../../shell/queryState'

/** 可热重载的顶层字段，与 config.reload 接受的 patch 一致。 */
const HOT_FIELDS: Record<string, true> = {
  bootstraps: true,
  packet_acl: true,
  path_policy: true,
  'connectivity.stun': true,
  'connectivity.mapping': true,
  'connectivity.dht': true,
  'connectivity.seeds': true,
}

const READ_ONLY_FIELDS = [
  'identity_file',
  'ticket_file',
  'roots',
  'state_dir',
  'bind',
  'listen_port',
  'admin_public_key',
  'admin_local_operator',
  'admin_socket',
  'control_socket',
  'management',
]

/** 配置：本机事实、等宽编辑、变更对比、热重载/重启字段清单。 */
export function ConfigPage() {
  const config = useConfig()
  const lifecycle = useNodeLifecycle()
  const node = useNodeStatus()
  const start = useMutation({ mutationFn: () => api.nodeStart(), onSuccess: () => void lifecycle.refetch() })
  const [draft, setDraft] = useState<string | null>(null)
  const [parseError, setParseError] = useState<string | null>(null)
  const [validation, setValidation] = useState<ConfigValidateResult | null>(null)

  const currentText = useMemo(() => {
    if (!config.data) return ''
    try {
      return stringifyToml(config.data.config as TomlObject)
    } catch {
      return ''
    }
  }, [config.data])

  const text = draft ?? currentText

  const validate = useMutation({
    mutationFn: async () => {
      if (!config.data) throw new Error('配置尚未读取')
      const parsed = parseToml(text)
      const { patch } = topLevelPatch(config.data.config, parsed)
      return api.configValidate(config.data.generation, patch)
    },
    onSuccess: (result) => {
      setValidation(result)
      setParseError(null)
    },
    onError: (error) => {
      setValidation(null)
      setParseError(rpcCode(error) ? null : error.message)
    },
  })

  const reload = useMutation({
    mutationFn: async () => {
      if (!config.data) throw new Error('配置尚未读取')
      const parsed = parseToml(text)
      const { patch } = topLevelPatch(config.data.config, parsed)
      return api.configReload(config.data.generation, patch, true)
    },
    onError: (error) => setParseError(rpcCode(error) ? null : error.message),
  })

  const diff = useMemo(() => {
    if (!config.data) return { changed: [] as string[], patch: {} as Record<string, unknown> }
    try {
      const parsed = parseToml(text)
      const result = topLevelPatch(config.data.config, parsed)
      return result
    } catch {
      return { changed: [], patch: {} }
    }
  }, [config.data, text])

  const generation = config.data?.generation ?? null
  const state = config.data?.effective.state ?? null

  return (
    <>
      <PageHeader
        title="设置"
        actions={
          <>
            {(lifecycle.data?.active_state === 'inactive' || lifecycle.data?.active_state === 'failed') ? <Button variant="primary" size="sm" disabled={start.isPending} onClick={() => start.mutate()}>{start.isPending ? '启动中…' : '启动节点'}</Button> : null}
            <Button
              variant="secondary"
              size="sm"
              icon={<CheckCircle2 size={16} strokeWidth={1.75} />}
              disabled={!config.data || validate.isPending}
              onClick={() => {
                setDraft(text)
                validate.mutate()
              }}
            >
              {validate.isPending ? '验证中…' : '验证'}
            </Button>
            <Button
              variant="primary"
              size="sm"
              icon={<RefreshCw size={16} strokeWidth={1.75} />}
              disabled={!config.data || reload.isPending || diff.changed.length === 0}
              onClick={() => reload.mutate()}
            >
              {reload.isPending ? '重载中…' : '重载'}
            </Button>
          </>
        }
      />
      {node.data ? <div className="flex flex-wrap gap-4 text-base"><span className="break-all">网络 {node.data.network_id}</span><span className="break-all">地址 {node.data.node_ipv6 ?? node.data.node_ipv4 ?? '—'}</span></div> : null}
      {start.isError ? <p className="text-[var(--destructive-text)]">{start.error.message}</p> : null}

      <ReadGate
        query={config}
        method="config.get"
        loading="读取本机配置…"
      >
        <>
          <Section title="本机配置" icon={<Server size={16} strokeWidth={1.75} />} meta={state ? `状态 ${state}` : undefined}>
            <div className="grid grid-cols-1 gap-x-8 md:grid-cols-2">
              <div>
                <FactRow label="generation" mono>
                  {generation ?? '—'}
                </FactRow>
                <FactRow label="来源格式">{config.data?.source_format ?? '—'}</FactRow>
                <FactRow label="持久化">
                  {config.data?.effective.durable ? '已与磁盘一致' : '未落盘 / 待应用'}
                </FactRow>
                <FactRow label="源文件变更">
                  {config.data?.effective.source_changed ? '外部编辑待处理' : '无'}
                </FactRow>
                <FactRow label="head" mono>
                  {config.data?.head ? `${config.data.head.seq} · ${config.data.head.commit_id.slice(0, 8)}…` : '—'}
                </FactRow>
                <FactRow label="control_socket" mono>
                  {readString(config.data?.config.control_socket)}
                </FactRow>
              </div>
              <div>
                <FactRow label="admin_socket" mono>
                  {readString(config.data?.config.admin_socket)}
                </FactRow>
                <FactRow label="admin_public_key" mono>
                  {readString(config.data?.config.admin_public_key)}
                </FactRow>
                <FactRow label="state_dir" mono>
                  {readString(config.data?.config.state_dir)}
                </FactRow>
                <FactRow label="listen_port">
                  {readNumber(config.data?.config.listen_port)}
                </FactRow>
                <FactRow label="path_mode">{readString(config.data?.config.path_mode)}</FactRow>
                <FactRow label="exposure_enabled">
                  {readBoolean(config.data?.config.exposure_enabled)}
                </FactRow>
              </div>
            </div>
          </Section>

          <Section
            title="编辑"
            meta={parseError ? undefined : `${diff.changed.length} 个顶层字段有改动`}
            actions={
              <TextButton
                onClick={() => {
                  setDraft(currentText)
                  setValidation(null)
                  setParseError(null)
                  reload.reset()
                }}
              >
                还原
              </TextButton>
            }
          >
            <textarea
              value={text}
              onChange={(event) => {
                setDraft(event.target.value)
                setValidation(null)
              }}
              rows={12}
              spellCheck={false}
              className="w-full rounded-[var(--radius-control)] border border-[var(--border-strong)] bg-[var(--surface)] p-2 font-mono text-[12.5px] leading-[1.5]"
            />
            {parseError ? (
              <p className="flex items-center gap-2 text-[var(--destructive-text)]">
                <Dot tone="destructive" />
                {parseError}
              </p>
            ) : null}
            {validate.isError && rpcCode(validate.error) ? <ActionError error={validate.error} /> : null}
            {validation ? (
              <p className="flex items-center gap-2">
                <Dot tone={validation.valid ? 'success' : 'destructive'} />
                {validation.valid ? '校验通过' : '校验失败'}
                <span className="text-[var(--muted-fg)]">
                  变更字段 {validation.changes.length > 0 ? validation.changes.join('、') : '无'}
                </span>
                {validation.warnings.length > 0 ? (
                  <span className="text-[var(--warning-text)]">
                    警告 {validation.warnings.join('、')}
                  </span>
                ) : null}
              </p>
            ) : null}
            {reload.data ? (
              <p className="flex items-center gap-2">
                <Dot
                  tone={
                    reload.data.state === 'active'
                      ? 'success'
                      : reload.data.state === 'degraded'
                        ? 'destructive'
                        : 'warning'
                  }
                />
                重载 {reload.data.state} · generation {reload.data.generation}
                {reload.data.error ? (
                  <span className="text-[var(--destructive-text)]">{reload.data.error}</span>
                ) : null}
              </p>
            ) : null}
            {reload.isError ? (
              <ActionError error={reload.error} />
            ) : null}
          </Section>

          <Section title="变更对比" icon={<History size={16} strokeWidth={1.75} />} meta={generation ? `base_generation ${generation} → ${Number(generation) + 1}` : undefined}>
            {diff.changed.length === 0 ? (
              <Empty>编辑区与当前声明一致。</Empty>
            ) : (
              <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
                <DiffColumn title="当前" changed={diff.changed} source={config.data?.config ?? {}} />
                <DiffColumn title="待应用" changed={diff.changed} source={diff.patch} />
              </div>
            )}
          </Section>

          <Section title="可热重载" icon={<RotateCcw size={16} strokeWidth={1.75} />}>
            <div className="flex flex-col">
              {Object.keys(HOT_FIELDS).map((field) => (
                <div
                  key={field}
                  className="flex min-h-8 items-center gap-3"
                >
                  <span className="w-[280px] shrink-0 font-mono text-[12.5px] text-[var(--muted-fg)]">
                    {field}
                  </span>
                  <span className="min-w-0 flex-1 truncate font-mono text-[12.5px] text-[var(--subtle-fg)]">
                    {readField(config.data?.config, field)}
                  </span>
                  <span className="shrink-0 text-[12.5px] text-[var(--success-text)]">可热重载</span>
                </div>
              ))}
            </div>
          </Section>

          <Section title="需重启" icon={<PenLine size={16} strokeWidth={1.75} />} meta="patch 只接受上表字段 · 需提交 base_generation">
            {READ_ONLY_FIELDS.map((field) => (
              <div key={field} className="flex min-h-8 items-center gap-2 py-0.5">
                <Dot tone="warning" />
                <span className="font-mono text-[12.5px]">{field}</span>
                <span className="ml-auto text-[12.5px] text-[var(--muted-fg)]">需重启节点</span>
              </div>
            ))}
          </Section>

        </>
      </ReadGate>
    </>
  )
}

function DiffColumn({
  title,
  changed,
  source,
}: {
  title: string
  changed: readonly string[]
  source: Record<string, unknown>
}) {
  return (
    <div className="min-w-0">
      <p className="text-[12.5px] mb-1 text-[var(--muted-fg)]">{title}</p>
      <div className="flex flex-col rounded-[var(--radius-control)] border border-[var(--border)]">
        {changed.slice(0, 6).map((field) => (
          <div
            key={field}
            className="flex min-h-10 items-center gap-2 px-2"
          >
            <span
              aria-hidden
              className={
                title === '当前'
                  ? 'h-4 w-0.5 shrink-0 bg-[var(--destructive)]'
                  : 'h-4 w-0.5 shrink-0 bg-[var(--success)]'
              }
            />
            <span className="w-[132px] shrink-0 truncate font-mono text-[12.5px] text-[var(--muted-fg)]">
              {field}
            </span>
            <span className="min-w-0 flex-1 truncate font-mono text-[12.5px]">
              {compactValue(readField(source, field))}
            </span>
          </div>
        ))}
      </div>
    </div>
  )
}

function readString(value: unknown): string {
  return typeof value === 'string' ? value : '—'
}

function readNumber(value: unknown): string {
  return typeof value === 'number' ? String(value) : '—'
}

function readBoolean(value: unknown): string {
  return typeof value === 'boolean' ? (value ? '是' : '否') : '—'
}

function readField(source: Record<string, unknown> | undefined, path: string): string {
  if (!source) return '—'
  let cursor: unknown = source
  for (const key of path.split('.')) {
    if (typeof cursor !== 'object' || cursor === null) return '—'
    cursor = Reflect.get(cursor, key)
  }
  if (cursor === undefined) return '—'
  return JSON.stringify(cursor)
}

function compactValue(value: string): string {
  if (value.length <= 48) return value
  return `${value.slice(0, 24)}…${value.slice(-16)}`
}
