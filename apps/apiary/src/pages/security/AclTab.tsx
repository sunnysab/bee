import { useState } from 'react'
import { ListTree, ScanSearch } from 'lucide-react'
import { useMutation } from '@tanstack/react-query'
import { api } from '../../api/client'
import type { AclRule } from '../../api/types'
import { formatUnixSeconds, shortHex } from '../../lib/format'
import { PERMANENT } from '../../governance/model'
import { DataTable } from '../../shell/DataTable'
import type { ApiColumn } from '../../shell/DataTable'
import { Button, Input, TextButton } from '../../shell/controls'
import { Dot, Empty, Section } from '../../shell/primitives'

const columns: ReadonlyArray<ApiColumn<AclRule>> = [
  {
    id: 'seq',
    header: '序号',
    meta: { width: '56px', align: 'right' },
    cell: ({ row }) => (
      <span className="font-mono text-[12.5px] text-[var(--muted-fg)]">
        {shortHex(row.original.rule, 2, 2)}
      </span>
    ),
  },
  {
    id: 'subject',
    header: '主体',
    meta: { width: '200px' },
    cell: ({ row }) => <span className="font-mono text-[12.5px]">{shortHex(row.original.subject, 6, 4)}</span>,
  },
  {
    id: 'resource',
    header: '资源',
    meta: { width: '200px' },
    cell: ({ row }) => <span className="font-mono text-[12.5px]">{shortHex(row.original.resource, 6, 4)}</span>,
  },
  {
    id: 'action',
    header: '动作',
    meta: { width: '80px' },
    cell: ({ row }) => (
      <span
        style={{
          color:
            row.original.effect === 'allow'
              ? 'var(--success-text)'
              : row.original.effect === 'deny'
                ? 'var(--destructive-text)'
                : undefined,
        }}
      >
        {row.original.effect === 'allow' ? '允许' : row.original.effect === 'deny' ? '拒绝' : row.original.effect}
      </span>
    ),
  },
  {
    id: 'condition',
    header: '条件',
    cell: ({ row }) => (
      <span className="font-mono text-[12.5px] text-[var(--muted-fg)]">
        {row.original.kind === 'packet' ? 'packet' : 'node'} · 有效至{' '}
        {row.original.valid_until === PERMANENT ? '永久' : formatUnixSeconds(row.original.valid_until)}
      </span>
    ),
  },
  {
    id: 'source',
    header: '来源',
    meta: { width: '96px' },
    cell: ({ row }) => (
      <span className="font-mono text-[12.5px] text-[var(--muted-fg)]">
        {shortHex(row.original.op, 4, 4)}
      </span>
    ),
  },
  {
    id: 'actions',
    header: '操作',
    meta: { width: '72px', align: 'right' },
    cell: ({ row }) => (
      <button
        type="button"
        onClick={() => {
          void navigator.clipboard.writeText(row.original.rule)
        }}
        className="text-[var(--muted-fg)] hover:text-[var(--fg)]"
      >
        复制
      </button>
    ),
  },
]

/** ACL：规则表 + 可展开的求值区；动作不用胶囊。 */
export function AclTab({ rules }: { rules: readonly AclRule[] }) {
  const [query, setQuery] = useState('')
  const [kind, setKind] = useState<'all' | 'node' | 'packet'>('all')
  const [evaluateOpen, setEvaluateOpen] = useState(false)
  const [subject, setSubject] = useState('')
  const [resource, setResource] = useState('')
  const evaluate = useMutation({
    mutationFn: () => api.aclEvaluate(subject, resource),
  })

  const filtered = rules.filter((rule) => {
    if (kind !== 'all' && rule.kind !== kind) return false
    if (!query) return true
    const needle = query.toLowerCase()
    return (
      rule.subject.toLowerCase().includes(needle) ||
      rule.resource.toLowerCase().includes(needle) ||
      rule.rule.toLowerCase().includes(needle)
    )
  })

  return (
    <>
      <div className="flex flex-wrap items-center gap-3">
        <input
          value={query}
          onChange={(event) => setQuery(event.target.value)}
          placeholder="搜索主体或资源"
          className="h-[34px] w-full min-w-0 rounded-[var(--radius-control)] border border-[var(--border-strong)] bg-[var(--surface)] px-2 placeholder:text-[var(--subtle-fg)] sm:w-60"
        />
        <select
          value={kind}
          onChange={(event) => setKind(event.target.value as 'all' | 'node' | 'packet')}
          className="h-[34px] rounded-[var(--radius-control)] border border-[var(--border-strong)] bg-[var(--surface)] px-2"
        >
          <option value="all">全部类型</option>
          <option value="node">成员</option>
          <option value="packet">packet</option>
        </select>
        <TextButton className="ml-auto" onClick={() => setEvaluateOpen((open) => !open)}>
          {evaluateOpen ? '收起求值' : '求值'}
        </TextButton>
      </div>

      {evaluateOpen ? (
        <Section title="求值" icon={<ListTree size={16} strokeWidth={1.75} />} className="pb-3">
          <div className="flex flex-wrap items-end gap-2">
            <Input
              value={subject}
              onChange={(event) => setSubject(event.target.value)}
              placeholder="主体 principal · 64 hex"
              className="w-full font-mono sm:w-[240px]"
            />
            <Input
              value={resource}
              onChange={(event) => setResource(event.target.value)}
              placeholder="资源 ID · 32 hex"
              className="w-full font-mono sm:w-[240px]"
            />
            <Button
              variant="secondary"
              size="sm"
              icon={<ScanSearch size={16} strokeWidth={1.75} />}
              disabled={evaluate.isPending}
              onClick={() => evaluate.mutate()}
            >
              {evaluate.isPending ? '求值中…' : '求值'}
            </Button>
          </div>
          {evaluate.isError ? (
            <p className="text-[var(--destructive-text)]">{evaluate.error.message}</p>
          ) : null}
          {evaluate.data ? (
            <p className="flex items-center gap-2">
              <Dot tone={evaluate.data.verdict === 'allow' ? 'success' : evaluate.data.verdict === 'deny' ? 'destructive' : 'idle'} />
              {evaluate.data.verdict === 'allow'
                ? '允许'
                : evaluate.data.verdict === 'deny'
                  ? '拒绝'
                  : '无匹配规则'}
              <span className="text-[var(--muted-fg)]">
                head {evaluate.data.head.seq} · {shortHex(evaluate.data.head.commit_id)}
              </span>
            </p>
          ) : null}
        </Section>
      ) : null}

      {filtered.length === 0 ? (
        <Empty>{rules.length === 0 ? '没有 ACL 规则。' : '没有匹配的规则。'}</Empty>
      ) : (
        <DataTable columns={columns} data={filtered} empty="没有匹配的规则。" />
      )}

      
    </>
  )
}
