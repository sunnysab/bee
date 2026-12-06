import { useQueryClient } from '@tanstack/react-query'
import { Link, useLocation } from '@tanstack/react-router'
import {
  Bell,
  Check,
  ChevronDown,
  ChevronRight,
  Copy,
  Monitor,
  Moon,
  MoreHorizontal,
  RefreshCw,
  Search,
  Sun,
  X,
} from 'lucide-react'
import { useEffect, useState } from 'react'
import { cn } from '../lib/cn'
import { shortHex } from '../lib/format'
import { useConnection, useManagementSelf, useNodeStatus } from '../state/connection'
import { applyTheme, useTheme } from '../state/theme'
import { useAttention } from './attention'
import { DISCONNECTED_LABEL } from '../lib/labels'
import { Dot } from './primitives'
import { ALL_NAV_ITEMS, activeNavItem } from './nav'
import type { NavItem } from './nav'
import { CommandPalette } from './CommandPalette'
import { CapacityChip } from './capacity'
import { isGroupPermissionFailure, requestGroupJoinFocus } from './groupJoin'

/** 顶栏 44：上游切换、面包屑、搜索、本机标识、连接状态、刷新、铃。窄屏另起一行结构，见 [`MobileTopbar`]。 */
export function Topbar() {
  const pathname = useLocation({ select: (location) => location.pathname })
  const current = activeNavItem(pathname)
  const status = useConnection((state) => state.status)
  const failure = useConnection((state) => state.failure)
  const probe = useConnection((state) => state.probe)
  const attached = status === 'connected'
  const upstream = useConnection((state) =>
    state.upstreams.find((item) => item.id === state.activeUpstreamId),
  )
  const node = useNodeStatus()
  const queryClient = useQueryClient()
  const [paletteOpen, setPaletteOpen] = useState(false)
  const [bellOpen, setBellOpen] = useState(false)
  const [overflowOpen, setOverflowOpen] = useState(false)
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
    <header className="relative flex h-14 shrink-0 items-center gap-3 border-b border-[var(--border)] bg-[var(--bg)] px-3 md:px-5">
      {/* 窄屏：当前页名 + 连接点 + 溢出菜单。NodeId、搜索、上游、刷新都收进溢出菜单。 */}
      <div className="flex min-w-0 items-center gap-1.5 md:gap-2">
        <span className="truncate text-[15px] font-medium text-[var(--fg)] md:hidden">
          {current?.label ?? 'apiary'}
        </span>
        <UpstreamMenu />
        <span className="hidden text-[15px] text-[var(--subtle-fg)] md:inline">/</span>
        <span className="hidden truncate text-[15px] text-[var(--muted-fg)] md:inline">
          {current?.label ?? 'apiary'}
        </span>
      </div>

      <button
        type="button"
        onClick={() => setPaletteOpen(true)}
        className="mx-auto hidden h-9 w-64 items-center gap-2 rounded-[var(--radius-control)] border border-[var(--border-strong)] bg-[var(--surface)] px-3 text-left text-[15px] text-[var(--subtle-fg)] transition-colors hover:border-[var(--border-strong)] md:flex"
      >
        <span className="flex-1 truncate">搜索节点、路径、方法…</span>
        <kbd className="rounded-[3px] border border-[var(--border-strong)] px-1 font-mono text-[12.5px] text-[var(--subtle-fg)]">
          ⌘K
        </kbd>
      </button>

      <div className="ml-auto flex shrink-0 items-center gap-1 md:gap-2">
        {upstream?.readOnly ? (
          <span className="hidden text-[12.5px] text-[var(--warning-text)] md:inline">只读</span>
        ) : null}
        <CapacityChip />
        <CopyNodeId nodeId={node.data?.node_id} />
        <SignerChip />
        <button
          type="button"
          title={
            status === 'connected'
              ? '已连接本机特权桥；点击重新探测'
              : failure
                ? `${failure.message}${isGroupPermissionFailure(failure) ? '（点击查看解决办法）' : ''}`
                : '点击重新探测'
          }
          onClick={() => {
            // 权限拒绝不会因为再探测一次而改变；把用户带到可操作的加入组面板。
            if (isGroupPermissionFailure(failure)) requestGroupJoinFocus()
            else void probe()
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
          className="max-md:hidden"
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
        <button
          type="button"
          aria-label="更多操作"
          aria-expanded={overflowOpen}
          onClick={() => setOverflowOpen(true)}
          className="flex size-11 items-center justify-center rounded-[var(--radius-control)] text-[var(--muted-fg)] transition-colors hover:bg-[var(--hover)] hover:text-[var(--fg)] md:hidden"
        >
          <MoreHorizontal size={20} strokeWidth={1.75} />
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
                {attached ? '没有需要处理的事项。' : DISCONNECTED_LABEL}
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
        onSearch={() => {
          setOverflowOpen(false)
          setPaletteOpen(true)
        }}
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
 * 「GUI 能签的身份」，不是本机节点身份。非治理根时说明只能做自己权限内的动作。
 */
function SignerChip() {
  const self = useManagementSelf()
  const identity = self.data
  if (!identity) return null
  return (
    <span
      title={
        identity.root
          ? `当前以治理根身份签署：${identity.public}`
          : `当前签名者 ${identity.public}（非治理根，只能提交自己权限内的动作）`
      }
      className="hidden shrink-0 items-center gap-1 px-1 font-mono text-[12.5px] text-[var(--subtle-fg)] md:flex"
    >
      <span>签署 {shortHex(identity.public)}</span>
      {identity.root ? (
        <span className="rounded-[3px] border border-[var(--border-strong)] px-1 text-[12.5px] not-italic text-[var(--warning-text)]">
          治理根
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
      title={nodeId ? `复制完整 NodeId：${nodeId}` : DISCONNECTED_LABEL}
      onClick={() => {
        if (!nodeId) return
        navigator.clipboard
          .writeText(nodeId)
          .then(() => setCopied(true))
          .catch(() => setCopied(false))
      }}
      className="hidden max-w-[140px] shrink-0 truncate px-1 font-mono text-[11px] text-[var(--subtle-fg)] opacity-70 transition-opacity hover:text-[var(--muted-fg)] hover:opacity-100 disabled:cursor-default md:block"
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

  const label = node.data?.alias
    ? `${node.data.alias} · ${active?.kind === 'local' ? '本机' : (active?.label ?? '上游')}`
    : (active?.label ?? '本机')

  // 只有一个上游时没有可切换的对象：静态文本，不给下拉箭头。
  if (upstreams.length <= 1) {
    return (
      <div className="hidden md:block">
        <span className="flex h-9 max-w-[220px] items-center px-2 text-[15px] font-medium text-[var(--fg)]">
          <span className="truncate">{label}</span>
        </span>
      </div>
    )
  }

  return (
    <div className="relative hidden md:block">
      <button
        type="button"
        onClick={() => setOpen((value) => !value)}
        className="flex h-9 max-w-[220px] items-center gap-2 rounded-[var(--radius-control)] px-2 text-[15px] font-medium text-[var(--fg)] transition-colors hover:bg-[var(--hover)]"
      >
        <span className="truncate">{label}</span>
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
                  'flex w-full items-center gap-2 rounded-[var(--radius-control)] px-2 py-2 text-left text-[15px] transition-colors hover:bg-[var(--hover)]',
                  upstream.id === activeId && 'font-medium',
                )}
              >
                <Dot tone={upstream.id === activeId ? 'success' : 'idle'} />
                <span className="min-w-0 flex-1 truncate">{upstream.label}</span>
                {upstream.readOnly ? (
                  <span className="text-[12.5px] text-[var(--subtle-fg)]">只读</span>
                ) : null}
              </button>
            ))}
            {!attached ? (
              <p className="px-2 py-1.5 text-[12.5px] text-[var(--subtle-fg)]">
                未连接节点，只显示本机项。
              </p>
            ) : null}
            {upstreams.some((upstream) => upstream.kind !== 'local') ? (
              <p className="px-2 pt-1.5 pb-1 text-[12.5px] text-[var(--subtle-fg)]">
                远端上游二选一：只读。
              </p>
            ) : null}
          </div>
        </>
      ) : null}
    </div>
  )
}

/** 底部 tab：概览 / 拓扑 / 节点 / 诊断 / 更多；56 + 安全区。 */
export function MobileNav({ onMore }: { onMore: () => void }) {
  const pathname = useLocation({ select: (location) => location.pathname })
  const active = activeNavItem(pathname)
  const tabs: NavItem[] = [
    { id: 'overview', label: '概览', path: '/', icon: ALL_NAV_ITEMS[0]!.icon },
    { id: 'topology', label: '拓扑', path: '/topology', icon: ALL_NAV_ITEMS[1]!.icon },
    { id: 'nodes', label: '节点', path: '/nodes', icon: ALL_NAV_ITEMS[2]!.icon },
    { id: 'diagnostics', label: '诊断', path: '/diagnostics', icon: ALL_NAV_ITEMS[3]!.icon },
  ]
  /* 不在前四个 tab 的页面都由「更多」承载，选中态跟着它走。 */
  const moreSelected = active !== undefined && !tabs.some((item) => item.id === active.id)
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
      <button
        type="button"
        onClick={onMore}
        aria-current={moreSelected ? 'page' : undefined}
        className={cn(
          'relative flex flex-1 flex-col items-center justify-center gap-1 text-[12.5px]',
          moreSelected ? 'text-[var(--honey-text)]' : 'text-[var(--muted-fg)]',
        )}
      >
        {moreSelected ? (
          <span aria-hidden className="absolute inset-x-2 top-0 h-0.5 rounded-full bg-[var(--honey)]" />
        ) : null}
        <MoreHorizontal size={22} strokeWidth={1.75} aria-hidden />
        更多
      </button>
    </nav>
  )
}

/** 溢出菜单：窄屏顶栏的搜索、刷新、上游、NodeId、主题。 */
function MobileTopbarSheet({
  open,
  onClose,
  onSearch,
}: {
  open: boolean
  onClose: () => void
  onSearch: () => void
}) {
  const queryClient = useQueryClient()
  const node = useNodeStatus()
  const upstreams = useConnection((state) => state.upstreams)
  const activeId = useConnection((state) => state.activeUpstreamId)
  const setActive = useConnection((state) => state.setActiveUpstream)
  const mode = useTheme((state) => state.mode)
  const setMode = useTheme((state) => state.setMode)
  const [copied, setCopied] = useState(false)

  useEffect(() => {
    if (!open) setCopied(false)
  }, [open])

  useEffect(() => {
    if (!copied) return
    const timer = window.setTimeout(() => setCopied(false), 1500)
    return () => window.clearTimeout(timer)
  }, [copied])

  if (!open) return null

  const nodeId = node.data?.node_id
  const ThemeIcon = mode === 'system' ? Monitor : mode === 'light' ? Sun : Moon
  const modeLabel = mode === 'system' ? '跟随系统' : mode === 'light' ? '亮色' : '暗色'
  const nextMode = mode === 'system' ? 'light' : mode === 'light' ? 'dark' : 'system'

  return (
    <div className="md:hidden">
      <button
        type="button"
        aria-label="关闭溢出菜单"
        className="fixed inset-0 z-30 cursor-default"
        onClick={onClose}
      />
      <div
        role="menu"
        className="absolute right-2 top-[calc(100%+4px)] z-40 w-[min(320px,calc(100vw-16px))] rounded-[var(--radius-overlay)] border border-[var(--border)] bg-[var(--panel)] p-1 shadow-[var(--overlay-shadow)]"
      >
        <SheetRow icon={<Search size={18} strokeWidth={1.75} />} label="搜索" hint="节点、路径、方法" onClick={onSearch} />
        <SheetRow
          icon={<RefreshCw size={18} strokeWidth={1.75} />}
          label="刷新"
          onClick={() => {
            void queryClient.invalidateQueries()
            onClose()
          }}
        />
        <SheetRow
          icon={<Copy size={18} strokeWidth={1.75} />}
          label={copied ? '已复制 NodeId' : '复制 NodeId'}
          hint={nodeId ? shortHex(nodeId) : '未连接'}
          disabled={!nodeId}
          onClick={() => {
            if (!nodeId) return
            navigator.clipboard
              .writeText(nodeId)
              .then(() => setCopied(true))
              .catch(() => setCopied(false))
          }}
        />
        <SheetRow
          icon={<ThemeIcon size={18} strokeWidth={1.75} />}
          label={`主题：${modeLabel}`}
          onClick={() => {
            setMode(nextMode)
            applyTheme(nextMode)
            onClose()
          }}
        />

        {upstreams.length > 1 ? (
          <p className="px-2 pt-2 pb-1 text-[12.5px] font-medium text-[var(--muted-fg)]">上游</p>
        ) : null}
        {upstreams.length > 1 ? upstreams.map((upstream) => {
          const selected = upstream.id === activeId
          return (
            <button
              key={upstream.id}
              type="button"
              role="menuitemradio"
              aria-checked={selected}
              onClick={() => {
                setActive(upstream.id)
                onClose()
              }}
              className="flex min-h-11 w-full items-center gap-2 rounded-[var(--radius-control)] px-2 text-left text-[15px] hover:bg-[var(--hover)]"
            >
              <Dot tone={selected ? 'success' : 'idle'} />
              <span className="min-w-0 flex-1 truncate">{upstream.label}</span>
              {upstream.readOnly ? (
                <span className="text-[12.5px] text-[var(--subtle-fg)]">只读</span>
              ) : null}
              {selected ? <Check size={16} className="shrink-0 text-[var(--honey-text)]" /> : null}
            </button>
          )
        }) : null}
      </div>
    </div>
  )
}

function SheetRow({
  icon,
  label,
  hint,
  disabled,
  onClick,
}: {
  icon: React.ReactNode
  label: string
  hint?: string
  disabled?: boolean
  onClick: () => void
}) {
  return (
    <button
      type="button"
      role="menuitem"
      disabled={disabled}
      onClick={onClick}
      className="flex min-h-11 w-full items-center gap-2.5 rounded-[var(--radius-control)] px-2 text-left text-[15px] text-[var(--fg)] transition-colors hover:bg-[var(--hover)] disabled:text-[var(--muted-fg)] disabled:hover:bg-transparent"
    >
      <span className="shrink-0 text-[var(--muted-fg)]">{icon}</span>
      <span className="min-w-0 flex-1 truncate">{label}</span>
      {hint ? (
        <span className="shrink-0 truncate font-mono text-[12.5px] text-[var(--subtle-fg)]">{hint}</span>
      ) : null}
    </button>
  )
}

/** 「更多」全屏抽屉：底部 4 项之外的 5 个页面。 */
export function MobileMoreSheet({ open, onClose }: { open: boolean; onClose: () => void }) {
  const pathname = useLocation({ select: (location) => location.pathname })
  const rest = ALL_NAV_ITEMS.filter(
    (item) => !['overview', 'topology', 'nodes', 'diagnostics'].includes(item.id),
  )
  if (!open) return null

  return (
    <div className="fixed inset-0 z-50 flex flex-col bg-[var(--panel)] pt-[var(--safe-top)] pb-[var(--safe-bottom)] pl-[var(--safe-left)] pr-[var(--safe-right)] md:hidden">
      <header className="flex h-14 shrink-0 items-center justify-between border-b border-[var(--border)] px-4">
        <span className="text-[20px] font-semibold tracking-tight">apiary</span>
        <button
          type="button"
          aria-label="关闭更多"
          onClick={onClose}
          className="flex size-11 items-center justify-center rounded-[var(--radius-control)] text-[var(--muted-fg)] transition-colors hover:bg-[var(--hover)] hover:text-[var(--fg)]"
        >
          <X size={20} strokeWidth={1.75} />
        </button>
      </header>
      <nav aria-label="更多页面" className="flex min-h-0 flex-1 flex-col overflow-y-auto px-4 py-3">
        {rest.map((item) => {
          const Icon = item.icon
          const selected = pathname === item.path || (item.path !== '/' && pathname.startsWith(item.path))
          return (
            <Link
              key={item.id}
              to={item.path}
              onClick={onClose}
              className={cn(
                'flex h-14 items-center gap-3 border-b border-[var(--border)] text-[15px] transition-colors last:border-b-0',
                selected ? 'font-semibold text-[var(--honey-text)]' : 'text-[var(--fg)]',
              )}
            >
              <Icon size={20} strokeWidth={1.75} aria-hidden className="shrink-0 text-[var(--muted-fg)]" />
              <span className="min-w-0 flex-1 truncate">{item.label}</span>
              <ChevronRight size={18} strokeWidth={1.75} className="shrink-0 text-[var(--subtle-fg)]" />
            </Link>
          )
        })}
      </nav>
    </div>
  )
}
