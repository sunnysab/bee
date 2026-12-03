import { useQueryClient } from '@tanstack/react-query'
import { Link, useLocation } from '@tanstack/react-router'
import { Bell, ChevronDown, RefreshCw } from 'lucide-react'
import { useEffect, useState } from 'react'
import { cn } from '../lib/cn'
import { shortHex } from '../lib/format'
import { useConnection, useNodeStatus } from '../state/connection'
import { useAttention } from './attention'
import { DISCONNECTED_LABEL } from '../lib/labels'
import { Dot } from './primitives'
import { ALL_NAV_ITEMS, activeNavItem } from './nav'
import { CommandPalette } from './CommandPalette'

/** 顶栏 44：上游切换、面包屑、搜索、本机标识、连接状态、刷新、铃。 */
export function Topbar() {
  const pathname = useLocation({ select: (location) => location.pathname })
  const current = activeNavItem(pathname)
  const status = useConnection((state) => state.status)
  const reason = useConnection((state) => state.reason)
  const probe = useConnection((state) => state.probe)
  const attached = status === 'connected'
  const upstream = useConnection((state) =>
    state.upstreams.find((item) => item.id === state.activeUpstreamId),
  )
  const node = useNodeStatus()
  const queryClient = useQueryClient()
  const [paletteOpen, setPaletteOpen] = useState(false)
  const [bellOpen, setBellOpen] = useState(false)
  const attention = useAttention()

  useEffect(() => {
    const onKeyDown = (event: KeyboardEvent) => {
      if ((event.metaKey || event.ctrlKey) && event.key.toLowerCase() === 'k') {
        event.preventDefault()
        setPaletteOpen((open) => !open)
      }
    }
    window.addEventListener('keydown', onKeyDown)
    return () => window.removeEventListener('keydown', onKeyDown)
  }, [])

  const alias = node.data?.alias

  return (
    <header className="relative flex h-11 shrink-0 items-center gap-3 border-b border-[var(--border)] bg-[var(--bg)] px-3 md:px-4">
      <div className="flex min-w-0 items-center gap-2">
        <UpstreamMenu />
        <span className="hidden text-[13px] text-[var(--subtle-fg)] sm:inline">/</span>
        <span className="truncate text-[13px] text-[var(--muted-fg)]">
          {current?.label ?? 'apiary'}
        </span>
      </div>

      <button
        type="button"
        onClick={() => setPaletteOpen(true)}
        className="mx-auto hidden h-7 w-60 items-center gap-2 rounded-[var(--radius-control)] border border-[var(--border-strong)] bg-[var(--surface)] px-2 text-left text-[12px] text-[var(--subtle-fg)] transition-colors hover:border-[var(--border-strong)] md:flex"
      >
        <span className="flex-1 truncate">搜索节点、路径、方法…</span>
        <kbd className="rounded-[3px] border border-[var(--border-strong)] px-1 font-mono text-[10px] text-[var(--subtle-fg)]">
          ⌘K
        </kbd>
      </button>

      <div className="ml-auto flex shrink-0 items-center gap-1 md:gap-2">
        {upstream?.readOnly ? (
          <span className="hidden text-[11px] text-[var(--warning-text)] sm:inline">只读</span>
        ) : null}
        <CopyNodeId nodeId={node.data?.node_id} />
        <button
          type="button"
          title={status === 'connected' ? '已连接本机特权桥；点击重新探测' : (reason ?? '点击重新探测')}
          onClick={() => {
            void probe()
          }}
          className="flex items-center gap-1.5 rounded-[var(--radius-control)] px-1 text-[11px] text-[var(--muted-fg)] transition-colors hover:bg-[var(--hover)]"
        >
          <Dot tone={status === 'connected' ? 'success' : 'idle'} />
          <span className="hidden sm:inline">
            {status === 'connected'
              ? `已连接${alias ? ` · ${alias}` : ''}`
              : status === 'probing'
                ? '正在连接…'
                : DISCONNECTED_LABEL}
          </span>
        </button>
        <IconButton
          label="刷新"
          onClick={() => {
            void queryClient.invalidateQueries()
          }}
        >
          <RefreshCw size={14} strokeWidth={1.75} />
        </IconButton>
        <IconButton label="通知" onClick={() => setBellOpen((open) => !open)}>
          <Bell size={14} strokeWidth={1.75} />
        </IconButton>
      </div>

      {bellOpen ? (
        <>
          <button
            type="button"
            aria-label="关闭通知"
            className="fixed inset-0 z-30 cursor-default"
            onClick={() => setBellOpen(false)}
          />
          <div className="absolute right-3 top-10 z-40 w-80 rounded-[var(--radius-overlay)] border border-[var(--border)] bg-[var(--panel)] p-2 shadow-[var(--overlay-shadow)]">
            <div className="flex items-center justify-between px-1 pb-1.5">
              <span className="text-[12px] font-medium">需要关注</span>
              <Link
                to="/"
                onClick={() => setBellOpen(false)}
                className="text-[11px] text-[var(--muted-fg)] hover:text-[var(--fg)]"
              >
                概览
              </Link>
            </div>
            {attention.items.length === 0 ? (
              <p className="px-1 py-2 text-[12px] text-[var(--muted-fg)]">
                {attached ? '没有需要处理的事项。' : DISCONNECTED_LABEL}
              </p>
            ) : (
              <ul className="flex flex-col">
                {attention.items.map((item) => (
                  <li key={item.id}>
                    <Link
                      to={item.to}
                      onClick={() => setBellOpen(false)}
                      className="flex items-start gap-2 rounded-[var(--radius-control)] px-1 py-1.5 text-[12px] hover:bg-[var(--hover)]"
                    >
                      <Dot tone={item.tone} className="mt-1.5" />
                      <span className="min-w-0 flex-1">{item.text}</span>
                    </Link>
                  </li>
                ))}
              </ul>
            )}
          </div>
        </>
      ) : null}

      <CommandPalette open={paletteOpen} onClose={() => setPaletteOpen(false)} />
    </header>
  )
}

function IconButton({
  label,
  onClick,
  children,
}: {
  label: string
  onClick: () => void
  children: React.ReactNode
}) {
  return (
    <button
      type="button"
      aria-label={label}
      title={label}
      onClick={onClick}
      className="flex size-7 items-center justify-center rounded-[var(--radius-control)] text-[var(--muted-fg)] transition-colors hover:bg-[var(--hover)] hover:text-[var(--fg)]"
    >
      {children}
    </button>
  )
}

function CopyNodeId({ nodeId }: { nodeId: string | undefined }) {
  const [copied, setCopied] = useState(false)

  useEffect(() => {
    if (!copied) return
    const timer = window.setTimeout(() => setCopied(false), 1500)
    return () => window.clearTimeout(timer)
  }, [copied])

  return (
    <button
      type="button"
      disabled={!nodeId}
      title={nodeId ? `复制完整 NodeId：${nodeId}` : DISCONNECTED_LABEL}
      onClick={() => {
        if (!nodeId) return
        navigator.clipboard
          .writeText(nodeId)
          .then(() => setCopied(true))
          .catch(() => setCopied(false))
      }}
      className="hidden max-w-[120px] shrink-0 truncate px-1 font-mono text-[11px] text-[var(--subtle-fg)] transition-colors hover:text-[var(--fg)] disabled:cursor-default sm:block"
    >
      {copied ? '已复制' : nodeId ? shortHex(nodeId) : '—'}
    </button>
  )
}

function UpstreamMenu() {
  const [open, setOpen] = useState(false)
  const attached = useConnection((state) => state.attached)
  const upstreams = useConnection((state) => state.upstreams)
  const activeId = useConnection((state) => state.activeUpstreamId)
  const setActive = useConnection((state) => state.setActiveUpstream)
  const active = upstreams.find((item) => item.id === activeId) ?? upstreams[0]
  const node = useNodeStatus()

  return (
    <div className="relative">
      <button
        type="button"
        onClick={() => setOpen((value) => !value)}
        className="flex h-7 max-w-[200px] items-center gap-1.5 rounded-[var(--radius-control)] px-1.5 text-[13px] font-medium text-[var(--fg)] transition-colors hover:bg-[var(--hover)]"
      >
        <span className="truncate">
          {node.data?.alias
            ? `${node.data.alias} · ${active?.kind === 'local' ? '本机' : (active?.label ?? '上游')}`
            : (active?.label ?? '本机')}
        </span>
        <ChevronDown size={12} className="shrink-0 text-[var(--subtle-fg)]" />
      </button>
      {open ? (
        <>
          <button
            type="button"
            aria-label="关闭上游菜单"
            className="fixed inset-0 z-30 cursor-default"
            onClick={() => setOpen(false)}
          />
          <div
            role="menu"
            className="absolute left-0 top-8 z-40 w-64 rounded-[var(--radius-overlay)] border border-[var(--border)] bg-[var(--panel)] p-1 shadow-[var(--overlay-shadow)]"
          >
            {upstreams.map((upstream) => (
              <button
                key={upstream.id}
                type="button"
                role="menuitemradio"
                aria-checked={upstream.id === activeId}
                onClick={() => {
                  setActive(upstream.id)
                  setOpen(false)
                }}
                className={cn(
                  'flex w-full items-center gap-2 rounded-[var(--radius-control)] px-2 py-1.5 text-left text-[12px] transition-colors hover:bg-[var(--hover)]',
                  upstream.id === activeId && 'font-medium',
                )}
              >
                <Dot tone={upstream.id === activeId ? 'success' : 'idle'} />
                <span className="min-w-0 flex-1 truncate">{upstream.label}</span>
                {upstream.readOnly ? (
                  <span className="text-[10px] text-[var(--subtle-fg)]">只读</span>
                ) : null}
              </button>
            ))}
            {!attached ? (
              <p className="px-2 py-1.5 text-[11px] text-[var(--subtle-fg)]">
                未连接节点，只显示本机项。
              </p>
            ) : null}
            <p className="border-t border-[var(--border)] px-2 pt-1.5 pb-1 text-[10px] text-[var(--subtle-fg)]">
              远端上游经由 SSH 隧道，只读。
            </p>
          </div>
        </>
      ) : null}
    </div>
  )
}

/** 移动端底部 tab：概览 / 拓扑 / 节点 / 更多，56 + 安全区。 */
export function MobileNav({ onMore }: { onMore: () => void }) {
  const pathname = useLocation({ select: (location) => location.pathname })
  const items = [
    { label: '概览', path: '/', icon: ALL_NAV_ITEMS[0]?.icon },
    { label: '拓扑', path: '/topology', icon: ALL_NAV_ITEMS[1]?.icon },
    { label: '节点', path: '/nodes', icon: ALL_NAV_ITEMS[2]?.icon },
  ]
  return (
    <nav className="flex h-14 shrink-0 items-stretch border-t border-[var(--border)] bg-[var(--panel)] px-2 pb-[env(safe-area-inset-bottom)] md:hidden">
      {items.map((item) => {
        const Icon = item.icon
        const active =
          pathname === item.path || (item.path !== '/' && pathname.startsWith(item.path))
        return (
          <Link
            key={item.path}
            to={item.path}
            className={cn(
              'flex flex-1 flex-col items-center justify-center gap-1 text-[10px]',
              active ? 'text-[var(--honey-text)]' : 'text-[var(--muted-fg)]',
            )}
          >
            {Icon ? <Icon size={20} strokeWidth={1.75} /> : null}
            {item.label}
          </Link>
        )
      })}
      <button
        type="button"
        onClick={onMore}
        className="flex flex-1 flex-col items-center justify-center gap-1 text-[10px] text-[var(--muted-fg)]"
      >
        <span className="flex size-5 items-center justify-center rounded-full border border-[var(--border-strong)] text-[11px]">
          ···
        </span>
        更多
      </button>
    </nav>
  )
}

export function MobileMoreSheet({ open, onClose }: { open: boolean; onClose: () => void }) {
  if (!open) return null
  return (
    <div className="fixed inset-0 z-50 flex flex-col justify-end md:hidden">
      <button
        type="button"
        aria-label="关闭更多菜单"
        className="absolute inset-0 bg-black/25"
        onClick={onClose}
      />
      <div className="relative max-h-[70vh] overflow-y-auto rounded-t-[var(--radius-overlay)] border-t border-[var(--border)] bg-[var(--panel)] px-4 pt-3 pb-[calc(16px+env(safe-area-inset-bottom))] shadow-[var(--overlay-shadow)]">
        <p className="t-label mb-2 text-[var(--muted-fg)]">全部页面</p>
        <div className="grid grid-cols-3 gap-2">
          {ALL_NAV_ITEMS.map((item) => (
            <Link
              key={item.id}
              to={item.path}
              onClick={onClose}
              className="flex h-14 flex-col items-center justify-center gap-1 rounded-[var(--radius-group)] border border-[var(--border)] text-[12px]"
            >
              <item.icon size={18} strokeWidth={1.75} />
              {item.label}
            </Link>
          ))}
        </div>
      </div>
    </div>
  )
}
