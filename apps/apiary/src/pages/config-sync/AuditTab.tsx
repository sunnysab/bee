import { ListChecks, MoreHorizontal } from 'lucide-react'
import { useMemo, useState } from 'react'
import { useAudit } from '../../api/queries'
import { formatUnixSeconds, shortHex } from '../../lib/format'
import { DataTable } from '../../shell/DataTable'
import type { ApiColumn } from '../../shell/DataTable'
import { Button } from '../../shell/controls'
import { Dot, Empty, Section } from '../../shell/primitives'
import { failureOf } from '../../lib/query'
import { QueryFallback } from '../../shell/queryState'

interface AuditRow {
  seq: string
  wall: string
  principal: string
  method: string
  outcome: string
  reason: string | null
  attempt: string | null
}

const FAILED: Record<string, true> = { failed: true, cancelled: true, unknown: true }

export function AuditTab() {
  const audit = useAudit()
  const [method, setMethod] = useState('all')
  const [failureOnly, setFailureOnly] = useState(false)
  const [query, setQuery] = useState('')

  const pages = audit.data?.pages ?? []
  const rows: AuditRow[] = pages.flatMap((page) =>
    page.items.map((record) => ({
      seq: record.seq,
      wall: record.wall,
      principal: record.principal,
      method: record.method,
      outcome: record.outcome,
      reason: record.reason,
      attempt: record.attempt,
    })),
  )

  const methods = useMemo(() => {
    const set = new Set<string>()
    for (const row of rows) set.add(row.method)
    return [...set].sort()
  }, [rows])

  const filtered = rows.filter((row) => {
    if (method !== 'all' && row.method !== method) return false
    if (failureOnly && !FAILED[row.outcome] === true) return false
    if (query) {
      const needle = query.toLowerCase()
      if (
        !row.method.toLowerCase().includes(needle) &&
        !row.principal.toLowerCase().includes(needle) &&
        !(row.reason ?? '').toLowerCase().includes(needle)
      ) {
        return false
      }
    }
    return true
  })

  const columns: ReadonlyArray<ApiColumn<AuditRow>> = [
    {
      id: 'time',
      header: '时间',
      meta: { width: '128px' },
      cell: ({ row }) => (
        <span className="font-mono text-[12.5px] text-[var(--muted-fg)]">
          {formatUnixSeconds(row.original.wall)}
        </span>
      ),
    },
    {
      id: 'principal',
      header: '主体',
      meta: { width: '140px' },
      cell: ({ row }) => (
        <span className="font-mono text-[12.5px] text-[var(--muted-fg)]">
          {shortHex(row.original.principal)}
        </span>
      ),
    },
    {
      id: 'method',
      header: '方法',
      meta: { width: '220px' },
      cell: ({ row }) => <span className="font-mono text-[12.5px]">{row.original.method}</span>,
    },
    {
      id: 'outcome',
      header: '结果',
      meta: { width: '104px' },
      cell: ({ row }) => {
        const failed = FAILED[row.original.outcome] === true
        return (
          <span className="flex items-center gap-1.5">
            <Dot tone={failed ? 'destructive' : 'success'} />
            {row.original.outcome}
          </span>
        )
      },
    },
    {
      id: 'reason',
      header: '原因',
      cell: ({ row }) => (
        <span className="text-[var(--muted-fg)]">{row.original.reason ?? '—'}</span>
      ),
    },
    {
      id: 'attempt',
      header: 'attempt',
      meta: { width: '88px', align: 'right' },
      cell: ({ row }) => (
        <span className="font-mono text-[12.5px] text-[var(--subtle-fg)]">
          {row.original.attempt ?? '—'}
        </span>
      ),
    },
  ]

  // 读不到审计日志与「日志为空/未启用」是两件事：先分清读取中、权限拒绝与读取失败。
  const failure = failureOf(audit)
  if (failure !== 'ready') {
    return (
      <QueryFallback
        failure={failure}
        error={audit.error}
        capability="DELEGATE_ADMIN"
        loading="读取本机审计日志…"
      />
    )
  }

  return (
    <>
      <div className="flex flex-wrap items-center gap-3">
        <input
          value={query}
          onChange={(event) => setQuery(event.target.value)}
          placeholder="搜索主体、方法、原因"
          className="h-[34px] w-full min-w-0 rounded-[var(--radius-control)] border border-[var(--border-strong)] bg-[var(--surface)] px-2 placeholder:text-[var(--subtle-fg)] sm:w-60"
        />
        <select
          value={method}
          onChange={(event) => setMethod(event.target.value)}
          className="h-[34px] rounded-[var(--radius-control)] border border-[var(--border-strong)] bg-[var(--surface)] px-2"
        >
          <option value="all">全部方法</option>
          {methods.map((value) => (
            <option key={value} value={value}>
              {value}
            </option>
          ))}
        </select>
        <label className="flex items-center gap-2 text-[var(--muted-fg)]">
          <input
            type="checkbox"
            checked={failureOnly}
            onChange={(event) => setFailureOnly(event.target.checked)}
            className="size-3.5 accent-[var(--honey)]"
          />
          仅失败
        </label>
        <span className="ml-auto text-[12.5px] text-[var(--subtle-fg)]">
          本机审计窗口 {rows.length} 条
        </span>
      </div>

      <Section title="审计日志" icon={<ListChecks size={16} strokeWidth={1.75} />} meta="不保存请求原文">
        {filtered.length === 0 ? (
          <Empty>{rows.length === 0 ? '本机审计日志为空或未启用。' : '没有匹配的审计记录。'}</Empty>
        ) : (
          <DataTable columns={columns} data={filtered} empty="没有匹配的审计记录。" />
        )}
      </Section>

      <div className="flex flex-wrap items-center justify-between gap-2">
        <span className="text-[12.5px] text-[var(--muted-fg)]">
          {filtered.length === 0 ? '0' : `1–${filtered.length}`} / {rows.length}
        </span>
        {audit.hasNextPage ? (
          <Button
            variant="secondary"
            size="sm"
            icon={<MoreHorizontal size={16} strokeWidth={1.75} />}
            disabled={audit.isFetchingNextPage}
            onClick={() => void audit.fetchNextPage()}
          >
            {audit.isFetchingNextPage ? '加载中…' : '加载更多'}
          </Button>
        ) : null}
      </div>
    </>
  )
}
