import { useNavigate } from '@tanstack/react-router'
import { Search } from 'lucide-react'
import { useEffect, useMemo, useRef, useState } from 'react'
import { useIpamClaims, useMembers, useNeighbors } from '../api/queries'
import { useNodeStatus } from '../state/connection'
import { cn } from '../lib/cn'
import { shortHex } from '../lib/format'
import { ALL_NAV_ITEMS } from './nav'

interface CommandEntry {
  id: string
  label: string
  hint: string
  keywords: string
  to: string
  tab: string
  member?: string
}

export function CommandPalette({ open, onClose }: { open: boolean; onClose: () => void }) {
  const navigate = useNavigate()
  const inputRef = useRef<HTMLInputElement>(null)
  const [query, setQuery] = useState('')
  const [index, setIndex] = useState(0)
  const members = useMembers()
  const neighbors = useNeighbors()
  const claims = useIpamClaims()
  const local = useNodeStatus()

  useEffect(() => {
    if (!open) return
    setQuery('')
    setIndex(0)
    inputRef.current?.focus()
  }, [open])

  const entries = useMemo<CommandEntry[]>(() => {
    const pages = ALL_NAV_ITEMS.flatMap((item) => [
      { id: `page:${item.id}`, label: item.label, hint: '页面', keywords: item.label, to: item.path, tab: item.tabs?.[0]?.id ?? '' },
      ...(item.tabs ?? []).map((tab) => ({ id: `tab:${item.id}:${tab.id}`, label: tab.label, hint: item.label, keywords: `${item.label} ${tab.label}`, to: item.path, tab: tab.id })),
    ])
    const people = (members.data?.items ?? []).map((member) => {
      const neighbor = neighbors.data?.items.find((item) => item.node === member.node)
      const isLocal = local.data?.node_id === member.node
      const alias = isLocal ? local.data?.alias : neighbor?.alias
      const addresses = [isLocal ? local.data?.node_ipv6 : neighbor?.node_ipv6, isLocal ? local.data?.node_ipv4 : neighbor?.node_ipv4, ...(claims.data?.items.filter((claim) => claim.node === member.node).map((claim) => claim.address) ?? [])].filter(Boolean)
      return { id: `member:${member.node}`, label: alias || shortHex(member.node), hint: addresses[0] || '成员', keywords: `${alias ?? ''} ${addresses.join(' ')} ${member.node}`, to: '/members', tab: 'members', member: member.node }
    })
    return [...pages, ...people]
  }, [members.data, neighbors.data, claims.data, local.data])

  const needle = query.trim().toLowerCase()
  const results = entries.filter((entry) => `${entry.label} ${entry.hint} ${entry.keywords}`.toLowerCase().includes(needle)).slice(0, 30)
  useEffect(() => { setIndex((current) => Math.min(current, Math.max(0, results.length - 1))) }, [results.length])
  if (!open) return null
  const go = (entry: CommandEntry | undefined) => {
    if (!entry) return
    void navigate({ to: entry.to, search: { tab: entry.tab, ...(entry.member ? { member: entry.member } : {}) } })
    onClose()
  }
  return <div className="fixed inset-0 z-50 flex items-start justify-center px-4 pt-[12vh]">
    <button type="button" aria-label="关闭搜索" className="absolute inset-0 bg-black/20" onClick={onClose} />
    <div role="dialog" aria-label="搜索" className="relative w-full max-w-lg overflow-hidden rounded-[var(--radius-overlay)] border border-[var(--border)] bg-[var(--panel)] shadow-[var(--overlay-shadow)]">
      <div className="flex h-12 items-center gap-2 border-b border-[var(--border)] px-3"><Search size={18} /><input ref={inputRef} value={query} onChange={(event) => setQuery(event.target.value)} onKeyDown={(event) => {
        if (event.key === 'Escape') onClose()
        if (event.key === 'ArrowDown') { event.preventDefault(); setIndex((current) => Math.min(current + 1, results.length - 1)) }
        if (event.key === 'ArrowUp') { event.preventDefault(); setIndex((current) => Math.max(0, current - 1)) }
        if (event.key === 'Enter') go(results[index])
      }} placeholder="搜索成员或页面" className="h-full min-w-0 flex-1 bg-transparent text-base outline-none" /></div>
      <ul className="max-h-[50vh] overflow-y-auto p-1">{results.length === 0 ? <li className="p-4 text-center">没有匹配的成员或页面。</li> : results.map((entry, entryIndex) => <li key={entry.id}><button type="button" onMouseEnter={() => setIndex(entryIndex)} onClick={() => go(entry)} className={cn('flex w-full items-center gap-3 rounded-lg px-3 py-3 text-left text-base', entryIndex === index && 'bg-[var(--selected)]')}><span className="min-w-0 flex-1 truncate">{entry.label}</span><span className="truncate text-[var(--muted-fg)]">{entry.hint}</span></button></li>)}</ul>
    </div>
  </div>
}
