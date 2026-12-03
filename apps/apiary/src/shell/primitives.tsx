import type { ReactNode } from 'react'
import { cn } from '../lib/cn'
import { useConnection } from '../state/connection'
import { Button } from './controls'

export type DotTone = 'success' | 'warning' | 'destructive' | 'idle' | 'honey'

const dotClass: Record<DotTone, string> = {
  success: 'bg-[var(--success)]',
  warning: 'bg-[var(--warning)]',
  destructive: 'bg-[var(--destructive)]',
  idle: 'bg-[var(--idle)]',
  honey: 'bg-[var(--honey)]',
}

/** 6px 状态圆点：所有状态都用它 + 文字，不用胶囊。 */
export function Dot({ tone, className }: { tone: DotTone; className?: string }) {
  return (
    <span
      aria-hidden
      className={cn('inline-block size-1.5 shrink-0 rounded-full', dotClass[tone], className)}
    />
  )
}

export function StatusText({ tone, children }: { tone: DotTone; children: ReactNode }) {
  return (
    <span className="inline-flex items-center gap-1.5 text-[12px]">
      <Dot tone={tone} />
      <span className="text-[var(--fg)]">{children}</span>
    </span>
  )
}

/** 页面标题行：左标题，右侧动作与标签，底部 1px 分隔线。 */
export function PageHeader({
  title,
  meta,
  actions,
}: {
  title: ReactNode
  meta?: ReactNode
  actions?: ReactNode
}) {
  return (
    <header className="flex flex-wrap items-center justify-between gap-x-4 gap-y-2 border-b border-[var(--border)] pb-3">
      <div className="flex min-w-0 flex-wrap items-baseline gap-x-3 gap-y-1">
        <h1 className="t-title whitespace-nowrap">{title}</h1>
      </div>
      <div className="flex flex-wrap items-center gap-3">
        {meta ? <span className="t-label text-[var(--muted-fg)]">{meta}</span> : null}
        {actions}
      </div>
    </header>
  )
}

/** 内容分段：标题行 + 内容；段间靠留白与 1px 分隔线，不套卡片。 */
export function Section({
  title,
  meta,
  actions,
  children,
  className,
  divided = true,
}: {
  title?: ReactNode
  meta?: ReactNode
  actions?: ReactNode
  children: ReactNode
  className?: string
  divided?: boolean
}) {
  return (
    <section
      className={cn(
        'flex min-w-0 flex-col gap-3',
        divided && 'border-b border-[var(--border)] pb-5',
        className,
      )}
    >
      {title || actions ? (
        <div className="flex flex-wrap items-center justify-between gap-x-4 gap-y-1">
          <div className="flex min-w-0 flex-wrap items-baseline gap-x-3">
            {title ? <h2 className="t-title whitespace-nowrap">{title}</h2> : null}
            {meta ? <span className="t-label text-[var(--muted-fg)]">{meta}</span> : null}
          </div>
          {actions ? <div className="flex flex-wrap items-center gap-3">{actions}</div> : null}
        </div>
      ) : null}
      {children}
    </section>
  )
}

/** 页内 tab：下划线式，当前项 600 且 2px honey 下划线。 */
export function Tabs<T extends string>({
  items,
  value,
  onChange,
}: {
  items: ReadonlyArray<{ value: T; label: string; count?: number }>
  value: T
  onChange: (value: T) => void
}) {
  return (
    <div role="tablist" className="flex items-center gap-6 border-b border-[var(--border)]">
      {items.map((item) => {
        const active = item.value === value
        return (
          <button
            key={item.value}
            role="tab"
            type="button"
            aria-selected={active}
            onClick={() => onChange(item.value)}
            className={cn(
              'relative -mb-px flex items-center gap-1.5 border-b-2 pb-2 text-[13px] transition-colors duration-150',
              active
                ? 'border-[var(--honey)] font-semibold text-[var(--fg)]'
                : 'border-transparent text-[var(--muted-fg)] hover:text-[var(--fg)]',
            )}
          >
            {item.label}
            {item.count === undefined ? null : (
              <span className="text-[11px] tabular-nums text-[var(--subtle-fg)]">{item.count}</span>
            )}
          </button>
        )
      })}
    </div>
  )
}

/** 指标格：label 在上、数字在下、副行最后；分隔线由父级控制。 */
export function Metric({
  label,
  value,
  sub,
  aside,
}: {
  label: ReactNode
  value: ReactNode
  sub?: ReactNode
  aside?: ReactNode
}) {
  return (
    <div className="flex min-w-0 flex-col gap-1">
      <span className="t-label text-[var(--muted-fg)]">{label}</span>
      <div className="flex items-end gap-2">
        <span className="t-metric truncate tabular-nums">{value}</span>
        {aside}
      </div>
      {sub ? <span className="t-label truncate text-[var(--muted-fg)]">{sub}</span> : null}
    </div>
  )
}

export function MetricRow({ children }: { children: ReactNode }) {
  return (
    <div className="grid grid-cols-2 gap-y-4 md:grid-cols-4 md:divide-x md:divide-[var(--border)]">
      {children}
    </div>
  )
}

export function MetricCell({ children }: { children: ReactNode }) {
  return <div className="min-w-0 md:px-4 md:first:pl-0 md:last:pr-0">{children}</div>
}

/** 只读事实行：左 11px 灰标签，右值。 */
export function FactRow({
  label,
  children,
  mono = false,
}: {
  label: ReactNode
  children: ReactNode
  mono?: boolean
}) {
  return (
    <div className="flex min-h-8 items-center gap-4 border-b border-[var(--border)] py-1 last:border-b-0">
      <span className="t-label w-[140px] shrink-0 text-[var(--muted-fg)]">{label}</span>
      <span className={cn('min-w-0 flex-1 text-[12px] text-[var(--fg)]', mono && 'font-mono')}>
        {children}
      </span>
    </div>
  )
}

/** 页脚 caption：11px 灰，贴在内容底部。 */
export function Caption({ children, className }: { children: ReactNode; className?: string }) {
  return <p className={cn('t-label text-[var(--subtle-fg)]', className)}>{children}</p>
}

/**
 * 未连接 / 正在连接：所有页面共用的只读提示，不画假数据。
 *
 * 三种状态由 [`useConnection`] 直接决定，页面调用点不必传参：
 * - `probing`：只有一行居中的「正在连接…」，探测通常几百毫秒内完成，不做骨架避免闪烁。
 * - `unavailable`：显示可读原因（优先用 Rust 侧写清 socket 与下一步的那句）与重试入口。
 * - `connected`：正常页面不会走到这里；真遇到时按未连接处理，仍然不画数据。
 */
export function NotConnected({ method }: { method?: string }) {
  const status = useConnection((state) => state.status)
  const reason = useConnection((state) => state.reason)
  const probe = useConnection((state) => state.probe)

  if (status === 'probing') {
    return <p className="py-6 text-center text-[12px] text-[var(--muted-fg)]">正在连接…</p>
  }

  return (
    <div className="flex flex-col gap-2 rounded-[var(--radius-group)] border border-[var(--border)] bg-[var(--panel)] px-4 py-3">
      <div className="flex items-center gap-2 text-[13px]">
        <Dot tone="idle" />
        <span className="font-medium">未连接节点</span>
      </div>
      <p className="text-[12px] text-[var(--muted-fg)]">{reason ?? '本机的节点桥不可达。'}</p>
      <div className="flex items-center gap-3">
        <Button variant="text" size="sm" className="text-[12px]" onClick={() => void probe()}>
          重新检测
        </Button>
        {method ? (
          <span className="t-label text-[var(--subtle-fg)]">
            待调用方法 <span className="font-mono text-[11.5px]">{method}</span>
          </span>
        ) : null}
      </div>
    </div>
  )
}

/** 空结果：不画 0 线，只说明没有数据。 */
export function Empty({ children }: { children: ReactNode }) {
  return <p className="py-6 text-center text-[12px] text-[var(--muted-fg)]">{children}</p>
}

/** 数据区失败：错误码与重试。 */
export function ErrorNote({ message, code }: { message: string; code?: string }) {
  return (
    <div className="flex items-start gap-2 py-2 text-[12px] text-[var(--destructive-text)]">
      <Dot tone="destructive" className="mt-1.5" />
      <span>
        {message}
        {code ? <span className="ml-2 font-mono text-[11px] text-[var(--subtle-fg)]">{code}</span> : null}
      </span>
    </div>
  )
}

/** 表格滚动容器：窄屏只在本区域内横向滚动，页面本身不横滚。 */
export function TableScroll({ children }: { children: ReactNode }) {
  return (
    <div className="-mx-px overflow-x-auto">
      <div className="min-w-[720px]">{children}</div>
    </div>
  )
}

/** 横向条形：左 200 文案、中间 1.5px 轨道、右侧计数。 */
export function BarRow({
  label,
  value,
  max,
  suffix,
}: {
  label: ReactNode
  value: number
  max: number
  suffix?: ReactNode
}) {
  const ratio = max > 0 ? Math.min(1, value / max) : 0
  return (
    <div className="flex min-h-8 items-center gap-3">
      <span className="w-[140px] shrink-0 truncate text-[12px] text-[var(--muted-fg)] md:w-[200px]">
        {label}
      </span>
      <span className="relative h-[2px] min-w-0 flex-1 bg-[var(--border)]">
        <span
          className="absolute inset-y-0 left-0 bg-[var(--honey)]"
          style={{ width: `${(ratio * 100).toFixed(1)}%` }}
        />
      </span>
      <span className="w-16 shrink-0 text-right text-[12px] tabular-nums text-[var(--fg)]">
        {suffix ?? value}
      </span>
    </div>
  )
}
