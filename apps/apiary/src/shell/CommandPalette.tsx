import { useLocation, useNavigate } from '@tanstack/react-router'
import { Search } from 'lucide-react'
import { useEffect, useMemo, useRef, useState } from 'react'
import { cn } from '../lib/cn'
import { shortHex } from '../lib/format'
import { useTopology } from '../api/queries'
import type { TopologyNodeItem } from '../api/types'
import { ALL_NAV_ITEMS } from './nav'
import { Dot } from './primitives'

interface CommandEntry {
  id: string
  label: string
  hint?: string
  kind: 'page' | 'node'
  to: string
  tab?: string
}

/** ⌘K 命令面板：页面跳转与本机可见拓扑节点；没有桥时如实说明。 */
export function CommandPalette({ open, onClose }: { open: boolean; onClose: () => void }) {
  const navigate = useNavigate()
  const pathname = useLocation({ select: (location) => location.pathname })
  const inputRef = useRef<HTMLInputElement>(null)
  const [query, setQuery] = useState('')
  const [index, setIndex] = useState(0)
  const topology = useTopology()

  useEffect(() => {
    if (!open) return
    setQuery('')
    setIndex(0)
    inputRef.current?.focus()
  }, [open])

  const entries = useMemo<CommandEntry[]>(() => {
    const pages: CommandEntry[] = ALL_NAV_ITEMS.map((item) => ({
      id: `page:${item.id}`,
      label: item.label,
      hint: item.path,
      kind: 'page',
      to: item.path,
    }))
    const nodes: CommandEntry[] = (topology.data?.items ?? [])
      .filter((item): item is TopologyNodeItem => item.kind === 'node')
      .map((item) => ({
        id: `node:${item.node}`,
        label: shortHex(item.node, 6, 6),
        hint: item.relay ? 'relay 节点' : '节点',
        kind: 'node' as const,
        to: '/topology',
      }))
    return [...pages, ...nodes]
  }, [topology.data])

  const results = useMemo(() => {
    const needle = query.trim().toLowerCase()
    if (!needle) return entries
    return entries.filter(
      (entry) =>
        entry.label.toLowerCase().includes(needle) ||
        (entry.hint ?? '').toLowerCase().includes(needle),
    )
  }, [entries, query])

  useEffect(() => {
    setIndex((current) => Math.min(current, Math.max(0, results.length - 1)))
  }, [results.length])

  if (!open) return null

  const go = (entry: CommandEntry | undefined) => {
    if (!entry) return
    if (entry.kind === 'page') navigate({ to: entry.to })
    else navigate({ to: '/topology' })
    onClose()
  }

  return (
    <div className="fixed inset-0 z-50 flex items-start justify-center px-4 pt-[12vh]">
      <button
        type="button"
        aria-label="关闭命令面板"
        className="absolute inset-0 bg-black/20"
        onClick={onClose}
      />
      <div
        role="dialog"
        aria-label="命令面板"
        className="relative w-full max-w-lg overflow-hidden rounded-[var(--radius-overlay)] border border-[var(--border)] bg-[var(--panel)] shadow-[var(--overlay-shadow)]"
      >
        <div className="flex h-10 items-center gap-2 border-b border-[var(--border)] px-3">
          <Search size={18} className="text-[var(--subtle-fg)]" />
          <input
            ref={inputRef}
            value={query}
            onChange={(event) => setQuery(event.target.value)}
            onKeyDown={(event) => {
              if (event.key === 'Escape') onClose()
              if (event.key === 'ArrowDown') {
                event.preventDefault()
                setIndex((current) => Math.min(current + 1, results.length - 1))
              }
              if (event.key === 'ArrowUp') {
                event.preventDefault()
                setIndex((current) => Math.max(0, current - 1))
              }
              if (event.key === 'Enter') go(results[index])
            }}
            placeholder="搜索节点、路径、方法…"
            className="h-full min-w-0 flex-1 bg-transparent text-[15px] outline-none placeholder:text-[var(--subtle-fg)]"
          />
          <kbd className="rounded-[3px] border border-[var(--border-strong)] px-1 font-mono text-[12.5px] text-[var(--subtle-fg)]">
            esc
          </kbd>
        </div>
        <ul className="max-h-[50vh] overflow-y-auto p-1">
          {results.length === 0 ? (
            <li className="px-3 py-4 text-center text-[15px] text-[var(--muted-fg)]">
              没有匹配的页面或节点。
            </li>
          ) : (
            results.slice(0, 30).map((entry, entryIndex) => (
              <li key={entry.id}>
                <button
                  type="button"
                  onMouseEnter={() => setIndex(entryIndex)}
                  onClick={() => go(entry)}
                  className={cn(
                    'flex w-full items-center gap-2 rounded-[var(--radius-control)] px-2 py-2 text-left text-[15px]',
                    entryIndex === index ? 'bg-[var(--selected)]' : '',
                  )}
                >
                  {entry.kind === 'node' ? <Dot tone="success" /> : <span className="w-1.5" />}
                  <span className="min-w-0 flex-1 truncate">{entry.label}</span>
                  <span className="truncate font-mono text-[12.5px] text-[var(--subtle-fg)]">
                    {entry.hint}
                  </span>
                </button>
              </li>
            ))
          )}
        </ul>
        <div className="flex items-center justify-between border-t border-[var(--border)] px-3 py-1.5">
          <span className="text-[12.5px] text-[var(--subtle-fg)]">
            {topology.data ? `${topology.data.items.length} 条拓扑项` : '未连接节点时只搜索页面'}
          </span>
          <span className="font-mono text-[12.5px] text-[var(--subtle-fg)]">{pathname}</span>
        </div>
      </div>
    </div>
  )
}
