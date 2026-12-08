import { useQueryClient } from '@tanstack/react-query'
import { Link, useLocation } from '@tanstack/react-router'
import {
  Bell,
  Copy,
  Monitor,
  Moon,
  Menu,
  RefreshCw,
  Search,
  Sun,
} from 'lucide-react'
import { useEffect, useState } from 'react'
import { cn } from '../lib/cn'
import { shortHex } from '../lib/format'
import { useConnection, useManagementSelf, useNodeStatus } from '../state/connection'
import { applyTheme, useTheme } from '../state/theme'
import { useAttention } from './attention'
import { attentionEmptyText } from '../lib/attention'
import { DISCONNECTED_LABEL } from '../lib/labels'
import { Dot } from './primitives'
import { ALL_NAV_ITEMS, activeNavItem } from './nav'
import { CommandPalette } from './CommandPalette'
import { CapacityChip } from './capacity'

/** 顶栏：搜索、连接状态与常用操作。 */
export function Topbar() {
  const pathname = useLocation({ select: (location) => location.pathname })
  const current = activeNavItem(pathname)
  const status = useConnection((state) => state.status)
  const failure = useConnection((state) => state.failure)
  const probe = useConnection((state) => state.probe)
  const attached = status === 'connected'
  const node = useNodeStatus()
  const queryClient = useQueryClient()
  const mode = useTheme((state) => state.mode)
  const setMode = useTheme((state) => state.setMode)
  const nextMode = mode === 'system' ? 'light' : mode === 'light' ? 'dark' : 'system'
  const ThemeIcon = mode === 'system' ? Monitor : mode === 'light' ? Sun : Moon
  const [paletteOpen, setPaletteOpen] = useState(false)
  const [bellOpen, setBellOpen] = useState(false)
  const [overflowOpen, setOverflowOpen] = useState(false)
  // 条目已在 `useAttention` 里按管理面是否停止裁过一次：横幅与铃说同一件事。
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
    <header className="relative flex shrink-0 flex-wrap items-center gap-3 border-b border-[var(--border)] bg-[var(--bg)] px-3 py-2 md:px-5">
      {/* 窄屏保留当前页名与常用操作。 */}
      <div className="flex min-w-0 items-center gap-1.5 md:gap-2">
        <span className="truncate text-[15px] font-medium text-[var(--fg)] md:hidden">
          {current?.label ?? 'apiary'}
        </span>
        <span className="hidden truncate text-[15px] text-[var(--muted-fg)] md:inline">
          {current?.label ?? 'apiary'}
        </span>
      </div>

      <button
        type="button"
        onClick={() => setPaletteOpen(true)}
        className="order-first flex h-11 w-full shrink-0 items-center gap-2 rounded-[var(--radius-control)] border border-[var(--border-strong)] bg-[var(--surface)] px-3 text-left text-[15px] text-[var(--subtle-fg)]"
      >
        <Search size={18} aria-hidden />
        <span className="flex-1 truncate">搜索成员或页面</span>
        <kbd className="hidden rounded-[3px] border border-[var(--border-strong)] px-1 font-mono text-[12.5px] text-[var(--subtle-fg)] md:block">
          ⌘K
        </kbd>
      </button>

      <div className="ml-auto flex shrink-0 items-center gap-1 md:gap-2">
        <CapacityChip />
        <CopyNodeId nodeId={node.data?.node_id} />
        <SignerChip />
        <button
          type="button"
          title={
            status === 'connected'
              ? '已连接本机特权桥；点击重新探测'
              : failure
                ? failure.message
                : '点击重新探测'
          }
          onClick={() => {
            void probe()
          }}
          className="flex size-11 items-center justify-center gap-2 rounded-[var(--radius-control)] text-[12.5px] text-[var(--muted-fg)] transition-colors hover:bg-[var(--hover)] md:h-auto md:w-auto md:px-1.5"
        >
          <Dot tone={status === 'connected' ? 'success' : 'idle'} />
          <span className="hidden md:inline">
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
          <RefreshCw size={17} strokeWidth={1.75} />
        </IconButton>
        <IconButton
          label="通知"
          onClick={() => setBellOpen((open) => !open)}
          className="max-md:hidden"
        >
          <Bell size={17} strokeWidth={1.75} />
        </IconButton>
        <IconButton label="切换主题" className="md:hidden" onClick={() => { setMode(nextMode); applyTheme(nextMode) }}>
          <ThemeIcon size={18} strokeWidth={1.75} />
        </IconButton>
        <button
          type="button"
          aria-label="导航菜单"
          aria-expanded={overflowOpen}
          onClick={() => setOverflowOpen(true)}
          className="flex size-11 items-center justify-center rounded-[var(--radius-control)] text-[var(--muted-fg)] transition-colors hover:bg-[var(--hover)] hover:text-[var(--fg)] md:hidden"
        >
          <Menu size={20} strokeWidth={1.75} />
        </button>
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
              <span className="text-[15px] font-medium">需要关注</span>
              <Link
                to="/"
                onClick={() => setBellOpen(false)}
                className="text-[12.5px] text-[var(--muted-fg)] hover:text-[var(--fg)]"
              >
                概览
              </Link>
            </div>
            {attention.items.length === 0 ? (
              <p className="px-1 py-2 text-[15px] text-[var(--muted-fg)]">
                {!attached
                  ? DISCONNECTED_LABEL
                  : attentionEmptyText({
                      loading: attention.loading,
                      governanceStopped: attention.governanceStopped,
                      unreadable: attention.unreadable,
                    })}
              </p>
            ) : (
              <ul className="flex flex-col">
                {attention.items.map((item) => (
                  <li key={item.id}>
                    <Link
                      to={item.to}
                      onClick={() => setBellOpen(false)}
                      className="flex items-start gap-2 rounded-[var(--radius-control)] px-1 py-1.5 text-[15px] hover:bg-[var(--hover)]"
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

      <MobileTopbarSheet
        open={overflowOpen}
        onClose={() => setOverflowOpen(false)}
      />

      <CommandPalette open={paletteOpen} onClose={() => setPaletteOpen(false)} />
    </header>
  )
}

function IconButton({
  label,
  onClick,
  children,
  className,
}: {
  label: string
  onClick: () => void
  children: React.ReactNode
  className?: string
}) {
  return (
    <button
      type="button"
      aria-label={label}
      title={label}
      onClick={onClick}
      className={cn(
        'flex size-11 items-center justify-center rounded-[var(--radius-control)] text-[var(--muted-fg)] transition-colors hover:bg-[var(--hover)] hover:text-[var(--fg)] md:size-9',
        className,
      )}
    >
      {children}
    </button>
  )
}

/**
 * 当前签名者：桥用哪把 admin 私钥认证，op 就必须由同一把公钥签署，所以这里显示的是
 * 「GUI 能签的身份」，不是本机节点身份。非管理根时说明只能做自己权限内的动作。
 */
function SignerChip() {
  const self = useManagementSelf()
  const identity = self.data
  if (!identity) return null
  return (
    <span
      title={
        identity.root
          ? `当前以管理根身份签署：${identity.public}`
          : `当前签名者 ${identity.public} · 非管理根，只能提交自己权限内的动作`
      }
      className="hidden shrink-0 items-center gap-1 px-1 font-mono text-[12.5px] text-[var(--subtle-fg)] md:flex"
    >
      <span>签署 {shortHex(identity.public)}</span>
      {identity.root ? (
        <span className="rounded-[3px] border border-[var(--border-strong)] px-1 text-[12.5px] not-italic text-[var(--warning-text)]">
          管理根
        </span>
      ) : null}
    </span>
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
      aria-label={copied ? '已复制 NodeId' : '复制 NodeId'}
      title={nodeId ? `复制完整 NodeId：${nodeId}` : DISCONNECTED_LABEL}
      onClick={() => {
        if (!nodeId) return
        navigator.clipboard
          .writeText(nodeId)
          .then(() => setCopied(true))
          .catch(() => setCopied(false))
      }}
      className="flex size-11 shrink-0 items-center justify-center text-[var(--subtle-fg)] disabled:opacity-45 md:block md:h-auto md:w-auto md:max-w-[140px] md:truncate md:px-1 md:font-mono md:text-[11px]"
    >
      <Copy size={18} className="md:hidden" aria-hidden />
      <span className="hidden md:inline">{copied ? '已复制' : nodeId ? shortHex(nodeId) : '—'}</span>
    </button>
  )
}


/** 移动端底部导航。 */
export function MobileNav() {
  const pathname = useLocation({ select: (location) => location.pathname })
  const active = activeNavItem(pathname)
  const tabs = ALL_NAV_ITEMS.filter((item) => ['overview', 'members', 'management', 'settings'].includes(item.id))
  const barHeight = 'h-[calc(56px_+_var(--safe-bottom))] pb-[var(--safe-bottom)]'

  return (
    <nav
      aria-label="移动导航"
      className={cn(
        'flex shrink-0 items-stretch gap-0.5 border-t border-[var(--border)] bg-[var(--panel)] px-1 md:hidden',
        barHeight,
      )}
    >
      {tabs.map((item) => {
        const Icon = item.icon
        const selected = active?.id === item.id
        return (
          <Link
            key={item.id}
            to={item.path}
            aria-current={selected ? 'page' : undefined}
            className={cn(
              'relative flex flex-1 flex-col items-center justify-center gap-1 text-[12.5px] transition-colors',
              selected ? 'text-[var(--honey-text)]' : 'text-[var(--muted-fg)]',
            )}
          >
            {selected ? (
              <span aria-hidden className="absolute inset-x-2 top-0 h-0.5 rounded-full bg-[var(--honey)]" />
            ) : null}
            <Icon size={22} strokeWidth={1.75} aria-hidden />
            {item.label}
          </Link>
        )
      })}
    </nav>
  )
}

/** 窄屏的其余页面。 */
function MobileTopbarSheet({ open, onClose }: { open: boolean; onClose: () => void }) {
  if (!open) return null
  return (
    <div className="md:hidden">
      <button type="button" aria-label="关闭导航菜单" className="fixed inset-0 z-30 cursor-default" onClick={onClose} />
      <div role="menu" className="absolute right-2 top-[calc(100%+4px)] z-40 w-[min(320px,calc(100vw-16px))] rounded-[var(--radius-overlay)] border border-[var(--border)] bg-[var(--panel)] p-1 shadow-[var(--overlay-shadow)]">
        {ALL_NAV_ITEMS.filter((item) => item.id === 'topology' || item.id === 'diagnostics').map((item) => {
          const Icon = item.icon
          return <Link key={item.id} role="menuitem" to={item.path} onClick={onClose} className="flex min-h-11 items-center gap-3 rounded-lg px-3 text-base hover:bg-[var(--hover)]"><Icon size={18} />{item.label}</Link>
        })}
      </div>
    </div>
  )
}

