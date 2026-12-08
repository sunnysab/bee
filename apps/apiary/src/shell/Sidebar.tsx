import { Link, useLocation } from '@tanstack/react-router'
import { ChevronDown, Monitor, Moon, PanelLeftClose, PanelLeftOpen, Sun } from 'lucide-react'
import { useEffect, useState } from 'react'
import { useIsMutating } from '@tanstack/react-query'
import { cn } from '../lib/cn'
import { useConnection, useNodeStatus } from '../state/connection'
import type { Upstream } from '../api/bridge'
import { canSwitchUpstream, enabledUpstreams } from '../state/upstream'
import { applyTheme, useTheme } from '../state/theme'
import { activeNavItem, NAV_GROUPS } from './nav'

export function Sidebar() {
  const pathname = useLocation({ select: (location) => location.pathname })
  const active = activeNavItem(pathname)
  const [collapsed, setCollapsed] = useState(false)
  const node = useNodeStatus()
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
      <NetworkSelector collapsed={collapsed} subtitle={node.data?.node_ipv6 ?? node.data?.node_ipv4 ?? '—'} />
      {!collapsed ? <ThemeCycle /> : null}
    </div>
  </aside>
}

function statusText(status: string): string {
  switch (status) {
    case 'reachable': return '可达'
    case 'ready': return '就绪'
    case 'unreachable': return '不可达'
    case 'unavailable': return '不可用'
    default: return '未知'
  }
}

function NetworkStatus({ upstream }: { upstream: Upstream }) {
  return <span className="block text-xs text-[var(--muted-fg)]">成员 {statusText(upstream.status.member)} · 管理 {statusText(upstream.status.admin)} · 签名 {statusText(upstream.status.signer)}</span>
}

export function NetworkSelector({ collapsed = false, subtitle, mobile = false }: { collapsed?: boolean; subtitle?: string; mobile?: boolean }) {
  const upstreams = useConnection((state) => state.upstreams)
  const activeId = useConnection((state) => state.activeUpstreamId)
  const errors = useConnection((state) => state.errors)
  const select = useConnection((state) => state.setActiveUpstream)
  const switchBlocked = useConnection((state) => state.switchBlocked)
  const mutating = useIsMutating()
  const [open, setOpen] = useState(false)
  const enabled = enabledUpstreams(upstreams)
  const current = enabled.find((upstream) => upstream.id === activeId)
  const switchable = canSwitchUpstream(upstreams)

  useEffect(() => {
    if (!open) return
    const escape = (event: KeyboardEvent) => { if (event.key === 'Escape') setOpen(false) }
    window.addEventListener('keydown', escape)
    return () => window.removeEventListener('keydown', escape)
  }, [open])

  const summary = <>
    <span className={cn('size-2 shrink-0 rounded-full', current?.status.member === 'reachable' ? 'bg-[var(--success)]' : 'bg-[var(--idle)]')} />
    {!collapsed ? <span className="min-w-0 flex-1 text-left"><span className="block truncate font-medium">{current?.label ?? '本机节点'}</span>{subtitle ? <span className="block truncate text-xs text-[var(--muted-fg)]">{subtitle}</span> : null}</span> : null}
    {switchable ? <ChevronDown size={16} aria-hidden /> : null}
  </>

  return <div className={cn('relative min-w-0 flex-1', collapsed && 'flex-none')}>
    {switchable ? <button type="button" aria-label="切换网络" aria-expanded={open} disabled={switchBlocked || mutating > 0} title={switchBlocked || mutating > 0 ? '操作进行中，暂不能切换网络' : undefined} onClick={() => setOpen(!open)} className="flex w-full items-center gap-2 rounded-lg p-1 hover:bg-[var(--hover)] disabled:opacity-50">{summary}</button> : <div className="flex items-center gap-2 p-1">{summary}</div>}
    {errors.length > 0 && !collapsed ? <div className="truncate text-xs text-[var(--destructive-text)]" title={errors.map((error) => `${error.instance ?? error.path}: ${error.message}`).join('\n')}>配置错误 {errors.length} 项</div> : null}
    {errors.length > 0 && collapsed ? <span role="status" aria-label={`配置错误 ${errors.length} 项`} title={errors.map((error) => `${error.instance ?? error.path}: ${error.message}`).join('\n')} className="absolute -right-1 -top-1 size-2 rounded-full bg-[var(--destructive)]" /> : null}
    {open && switchable ? <>
      <button type="button" aria-label="关闭网络列表" className="fixed inset-0 z-30 cursor-default" onClick={() => setOpen(false)} />
      <div role="menu" aria-label="选择网络" className={cn('absolute left-0 z-40 max-h-[60dvh] w-80 max-w-[calc(100vw-2rem)] overflow-y-auto rounded-[var(--radius-overlay)] border border-[var(--border)] bg-[var(--panel)] p-2 shadow-[var(--overlay-shadow)]', mobile ? 'top-full mt-2' : 'bottom-full mb-2')}>
        {enabled.map((upstream) => <button key={upstream.id} type="button" role="menuitemradio" aria-checked={upstream.id === activeId} onClick={() => { select(upstream.id); setOpen(false) }} className={cn('flex w-full items-start gap-2 rounded-lg p-2 text-left hover:bg-[var(--hover)]', upstream.id === activeId && 'bg-[var(--selected)]')}>
          <span className={cn('mt-1.5 size-2 shrink-0 rounded-full', upstream.status.member === 'reachable' ? 'bg-[var(--success)]' : 'bg-[var(--idle)]')} />
          <span className="min-w-0"><span className="block break-words font-medium">{upstream.label}</span><NetworkStatus upstream={upstream} /></span>
        </button>)}
        {errors.map((error) => <div key={`${error.path}:${error.message}`} className="border-t border-[var(--border)] p-2 text-sm text-[var(--destructive-text)]">{error.instance ?? error.path}：{error.message}</div>)}
      </div>
    </> : null}
  </div>
}

function ThemeCycle() {
  const mode = useTheme((state) => state.mode)
  const setMode = useTheme((state) => state.setMode)
  const next = mode === 'system' ? 'light' : mode === 'light' ? 'dark' : 'system'
  const Icon = mode === 'system' ? Monitor : mode === 'light' ? Sun : Moon
  return <button type="button" title="切换主题" aria-label="切换主题" onClick={() => { setMode(next); applyTheme(next) }} className="flex size-9 items-center justify-center rounded-lg text-[var(--muted-fg)] hover:bg-[var(--hover)]"><Icon size={18} /></button>
}
