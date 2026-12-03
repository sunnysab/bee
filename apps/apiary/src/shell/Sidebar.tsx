import { Link, useLocation } from '@tanstack/react-router'
import { Monitor, Moon, Sun } from 'lucide-react'
import { useMemo } from 'react'
import { cn } from '../lib/cn'
import { useConnection } from '../state/connection'
import { applyTheme, useTheme } from '../state/theme'
import { activeNavItem, NAV_GROUPS } from './nav'
import type { NavItem } from './nav'

/** 侧栏：208 宽 / 1024 以下收成 56 图标条；底部显示实际连接的控制 socket 与版本。 */
export function Sidebar() {
  const pathname = useLocation({ select: (location) => location.pathname })
  const pathSearch = useLocation({ select: (location) => location.search })
  const socket = useConnection((state) => state.socket)
  const active = activeNavItem(pathname)

  const activeTab = useMemo(() => {
    if (typeof pathSearch === 'object' && pathSearch !== null && 'tab' in pathSearch) {
      const tab = pathSearch.tab
      if (typeof tab === 'string') return tab
    }
    return undefined
  }, [pathSearch])

  return (
    <aside
      aria-label="主导航"
      className="flex h-full w-14 shrink-0 flex-col border-r border-[var(--border)] bg-[var(--panel)] lg:w-52"
    >
      <div className="flex h-12 shrink-0 items-center gap-2 px-3 lg:px-4">
        <Link to="/" className="flex min-w-0 items-center gap-2">
          <span className="truncate text-[15px] font-semibold tracking-tight">apiary</span>
        </Link>
        <span className="ml-auto hidden size-1.5 rounded-full bg-[var(--honey)] lg:inline-block" />
      </div>

      <nav className="flex min-h-0 flex-1 flex-col overflow-y-auto px-2 pb-3">
        {NAV_GROUPS.map((group, groupIndex) => (
          <div key={group.id} className={cn('flex flex-col gap-0.5', groupIndex > 0 && 'mt-3')}>
            {groupIndex > 0 ? (
              <div className="mx-2 mb-2 h-px shrink-0 bg-[var(--border)]" aria-hidden />
            ) : null}
            {group.items.map((item) => (
              <NavEntry
                key={item.id}
                item={item}
                active={active?.id === item.id}
                activeTab={active?.id === item.id ? activeTab : undefined}
              />
            ))}
          </div>
        ))}
      </nav>

      <div className="flex h-9 shrink-0 items-center gap-2 border-t border-[var(--border)] px-2 lg:px-4">
        <span
          className="hidden min-w-0 flex-1 truncate font-mono text-[10px] text-[var(--subtle-fg)] lg:block"
          title={socket || undefined}
        >
          {socket || '未连接'}
        </span>
        <ThemeCycle />
        <span className="ml-auto hidden font-mono text-[10px] text-[var(--subtle-fg)] lg:block">
          {__APIARY_VERSION__}
        </span>
      </div>
    </aside>
  )
}

function NavEntry({
  item,
  active,
  activeTab,
}: {
  item: NavItem
  active: boolean
  activeTab?: string | undefined
}) {
  const Icon = item.icon
  return (
    <div className="flex flex-col">
      <Link
        to={item.path}
        aria-current={active ? 'page' : undefined}
        title={item.label}
        className={cn(
          'group relative flex h-7 items-center gap-2.5 rounded-[var(--radius-control)] px-2 text-[13px] transition-colors duration-150',
          'justify-center lg:justify-start lg:px-3',
          active
            ? 'bg-[var(--selected)] font-semibold text-[var(--fg)]'
            : 'text-[var(--muted-fg)] hover:bg-[var(--hover)] hover:text-[var(--fg)]',
        )}
      >
        <Icon size={15} strokeWidth={1.75} className="shrink-0" aria-hidden />
        <span className="hidden truncate lg:block">{item.label}</span>
        {active ? (
          <span
            aria-hidden
            className="absolute right-2 hidden size-1.5 rounded-full bg-[var(--honey)] lg:inline-block"
          />
        ) : null}
      </Link>
      {active && item.tabs ? (
        <div className="mt-1 ml-4 hidden flex-col gap-0.5 border-l border-[var(--border-strong)] pl-2 lg:flex">
          {item.tabs.map((tab) => (
            <Link
              key={tab.id}
              to={item.path}
              search={{ tab: tab.id }}
              className={cn(
                'flex h-6 items-center rounded-[var(--radius-control)] px-2 text-[12px] transition-colors duration-150',
                activeTab === tab.id
                  ? 'bg-[var(--selected)] font-medium text-[var(--fg)]'
                  : 'text-[var(--muted-fg)] hover:bg-[var(--hover)] hover:text-[var(--fg)]',
              )}
            >
              {tab.label}
            </Link>
          ))}
        </div>
      ) : null}
    </div>
  )
}

/** 主题：跟随系统 → 亮色 → 暗色 循环；图标即当前模式。 */
function ThemeCycle() {
  const mode = useTheme((state) => state.mode)
  const setMode = useTheme((state) => state.setMode)
  const next = mode === 'system' ? 'light' : mode === 'light' ? 'dark' : 'system'
  const Icon = mode === 'system' ? Monitor : mode === 'light' ? Sun : Moon

  return (
    <button
      type="button"
      title={`主题：${mode === 'system' ? '跟随系统' : mode === 'light' ? '亮色' : '暗色'}（点击切换）`}
      aria-label="切换主题"
      onClick={() => {
        setMode(next)
        applyTheme(next)
      }}
      className="flex size-5 shrink-0 items-center justify-center rounded-[var(--radius-control)] text-[var(--subtle-fg)] transition-colors hover:bg-[var(--hover)] hover:text-[var(--fg)]"
    >
      <Icon size={13} strokeWidth={1.75} />
    </button>
  )
}
