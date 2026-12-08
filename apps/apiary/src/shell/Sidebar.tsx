import { Link, useLocation } from '@tanstack/react-router'
import { Monitor, Moon, PanelLeftClose, PanelLeftOpen, Sun } from 'lucide-react'
import { useState } from 'react'
import { cn } from '../lib/cn'
import { useConnection, useNodeStatus } from '../state/connection'
import { applyTheme, useTheme } from '../state/theme'
import { activeNavItem, NAV_GROUPS } from './nav'

export function Sidebar() {
  const pathname = useLocation({ select: (location) => location.pathname })
  const active = activeNavItem(pathname)
  const [collapsed, setCollapsed] = useState(false)
  const node = useNodeStatus()
  const status = useConnection((state) => state.status)
  return <aside aria-label="主导航" className={cn('flex h-full shrink-0 flex-col bg-[var(--panel)] transition-[width]', collapsed ? 'w-20' : 'w-56')}>
    <div className="flex h-16 items-center gap-2 px-4">
      {!collapsed ? <Link to="/overview" className="flex-1 text-xl font-semibold">apiary</Link> : null}
      <button type="button" aria-label={collapsed ? '展开侧栏' : '收起侧栏'} onClick={() => setCollapsed(!collapsed)} className="flex size-10 items-center justify-center rounded-lg text-[var(--muted-fg)] hover:bg-[var(--hover)]">{collapsed ? <PanelLeftOpen size={20} /> : <PanelLeftClose size={20} />}</button>
    </div>
    <nav className="min-h-0 flex-1 overflow-y-auto px-3 pb-4">
      {NAV_GROUPS.map((group) => <div key={group.id} className="mb-4">
        {collapsed ? <div className="mx-2 my-3 border-t border-[var(--border)]" /> : <div className="px-3 pb-2 pt-3 text-sm text-[var(--muted-fg)]">{group.label}</div>}
        <div className="flex flex-col gap-1">{group.items.map((item) => {
          const Icon = item.icon
          const selected = active?.id === item.id
          return <Link key={item.id} to={item.path} title={item.label} aria-current={selected ? 'page' : undefined} className={cn('flex h-11 items-center gap-3 rounded-lg px-3 text-base', collapsed && 'justify-center', selected ? 'bg-[var(--selected)] font-semibold text-[var(--fg)]' : 'text-[var(--muted-fg)] hover:bg-[var(--hover)] hover:text-[var(--fg)]')}><Icon size={20} aria-hidden />{!collapsed ? <span>{item.label}</span> : null}</Link>
        })}</div>
      </div>)}
    </nav>
    <div className={cn('flex shrink-0 items-center gap-3 px-4 py-4', collapsed && 'justify-center px-2')}>
      {collapsed ? <span title="本机节点" className={cn('size-2 rounded-full', status === 'connected' ? 'bg-[var(--success)]' : 'bg-[var(--idle)]')} /> : <div className="min-w-0 flex-1"><div className="font-medium">本机节点</div><div className="flex items-center gap-2 text-[var(--muted-fg)]"><span className={cn('size-2 shrink-0 rounded-full', status === 'connected' ? 'bg-[var(--success)]' : 'bg-[var(--idle)]')} /><span className="break-all">{node.data?.node_ipv6 ?? node.data?.node_ipv4 ?? '—'}</span></div></div>}
      {!collapsed ? <ThemeCycle /> : null}
    </div>
  </aside>
}

function ThemeCycle() {
  const mode = useTheme((state) => state.mode)
  const setMode = useTheme((state) => state.setMode)
  const next = mode === 'system' ? 'light' : mode === 'light' ? 'dark' : 'system'
  const Icon = mode === 'system' ? Monitor : mode === 'light' ? Sun : Moon
  return <button type="button" title="切换主题" aria-label="切换主题" onClick={() => { setMode(next); applyTheme(next) }} className="flex size-9 items-center justify-center rounded-lg text-[var(--muted-fg)] hover:bg-[var(--hover)]"><Icon size={18} /></button>
}
