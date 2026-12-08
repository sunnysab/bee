import type { CSSProperties, ReactNode } from 'react'
import { Info } from 'lucide-react'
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
export function ReadDenied(_: { capability: string }) {
  return (
    <div className="flex flex-col gap-1 rounded-[var(--radius-group)] border-l-2 border-[var(--warning)] bg-[var(--surface)] px-4 py-3">
      <div className="flex items-center gap-3"><Info size={16} aria-hidden /><span>没有权限查看</span></div>
      <div>需要管理员授权。</div>
    </div>
  )
}


export function StatusText({ tone, children }: { tone: DotTone; children: ReactNode }) {
  return (
    <span className="inline-flex items-center gap-1.5">
      <Dot tone={tone} />
      <span className="text-[var(--fg)]">{children}</span>
    </span>
  )
}

/** 页面标题行：左标题，右侧动作与标签。不画分隔线，层级靠字号与留白。 */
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
    <header className="flex flex-wrap items-center justify-between gap-x-4 gap-y-3">
      <div className="flex min-w-0 flex-wrap items-baseline gap-x-3 gap-y-1">
        <h1 className="t-title whitespace-nowrap">{title}</h1>
      </div>
      <div className="flex flex-wrap items-center gap-3">
        {meta ? <span className="text-[12.5px] text-[var(--muted-fg)]">{meta}</span> : null}
        {actions}
      </div>
    </header>
  )
}

/** 内容分段：标题行 + 内容。段间只有留白，不用横贯分隔线。 */
export function Section({
  title,
  meta,
  actions,
  icon,
  children,
  className,
}: {
  title?: ReactNode
  meta?: ReactNode
  actions?: ReactNode
  icon?: ReactNode
  children: ReactNode
  className?: string
}) {
  return (
    <section className={cn('flex min-w-0 flex-col gap-3', className)}>
      {title || actions ? (
        <div className="flex flex-wrap items-center justify-between gap-x-4 gap-y-1">
          <div className="flex min-w-0 flex-wrap items-center gap-x-3">
            {icon ? <span className="shrink-0 text-[var(--muted-fg)]">{icon}</span> : null}
            {title ? <h2 className="t-section whitespace-nowrap">{title}</h2> : null}
            {meta ? <span className="text-[12.5px] text-[var(--muted-fg)]">{meta}</span> : null}
          </div>
          {actions ? <div className="flex flex-wrap items-center gap-3">{actions}</div> : null}
        </div>
      ) : null}
      {children}
    </section>
  )
}

/** 页内 tab：下划线式，当前项 600 且 2px honey 下划线。 */
/**
 * 页内 tab。
 *
 * 带子项的页面在侧栏里已经列出同一组 tab（`Sidebar` 的 `hidden … lg:flex`）。从该
 * 断点起侧栏展开、子项可见，再画一遍就是同一份内容出现两次，所以页面显式声明
 * `hideFrom`，把「谁在哪个宽度已有子项」这条知识集中在这里，而不是各页各写一个
 * 响应式 class。
 */
export function Tabs<T extends string>({
  items,
  value,
  onChange,
  hideFrom,
}: {
  items: ReadonlyArray<{ value: T; label: string; count?: number }>
  value: T
  onChange: (value: T) => void
  /** 从该断点起隐藏自身；侧栏正是在 `lg` 起显示同一组子项。 */
  hideFrom?: 'lg'
}) {
  return (
    <div
      role="tablist"
      className={cn('flex items-center gap-8', hideFrom === 'lg' && 'lg:hidden')}
    >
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
              'flex shrink-0 items-center gap-2 whitespace-nowrap border-b-2 pb-2 text-[15px] transition-colors duration-150',
              active
                ? 'border-[var(--honey)] font-semibold text-[var(--fg)]'
                : 'border-transparent text-[var(--muted-fg)] hover:text-[var(--fg)]',
            )}
          >
            {item.label}
            {item.count === undefined ? null : (
              <span className="text-[12.5px] tabular-nums text-[var(--subtle-fg)]">{item.count}</span>
            )}
          </button>
        )
      })}
    </div>
  )
}

/** 指标格：label 在上、数字在下、副行最后。 */
export function Metric({
  label,
  value,
  sub,
  aside,
  icon,
  compact = false,
}: {
  label: ReactNode
  value: ReactNode
  sub?: ReactNode
  aside?: ReactNode
  icon?: ReactNode
  /** 窄屏降一档字号；配合 [`MetricRow`] 的三列布局，避免值撑破 98px 列宽。 */
  compact?: boolean
}) {
  return (
    <div className="flex min-w-0 flex-col gap-1">
      <span className="flex items-center gap-2 text-[12.5px] font-medium text-[var(--muted-fg)]">
        {icon ? <span className="text-[var(--subtle-fg)]">{icon}</span> : null}
        {label}
      </span>
      <div className="flex items-end gap-2">
        <span
          className={cn(
            'truncate tabular-nums',
            compact ? 't-metric max-md:text-[28px]' : 't-metric',
          )}
        >
          {value}
        </span>
        {aside}
      </div>
      {sub ? (
        <span
          className={cn(
            'text-[12.5px] text-[var(--muted-fg)]',
            // 三列窄屏下截断会吞掉半句话，宁可换行也不丢信息；`t-metric` 的值仍截断。
            compact ? 'text-balance max-md:whitespace-normal' : 'truncate',
          )}
        >
          {sub}
        </span>
      ) : null}
    </div>
  )
}

/**
 * 指标格容器。
 *
 * 默认窄屏两列、`md` 起一行平分。`compact` 用于只有三格的页面：窄屏改三列，避免
 * 第三格独落一行留下大片空白。值在窄屏降到 28px，否则 34px 的单字（如「是」）在
 * 98px 列宽里会与 12.5px 的副行视觉失衡。
 */
export function MetricRow({
  children,
  compact = false,
}: {
  children: ReactNode
  compact?: boolean
}) {
  return (
    <div
      className={cn(
        'grid gap-8 md:flex md:flex-wrap',
        compact ? 'grid-cols-3' : 'grid-cols-2',
      )}
    >
      {children}
    </div>
  )
}

/** 宽屏四格平分并左对齐；窄屏回落到两列。 */
export function MetricCell({ children }: { children: ReactNode }) {
  return <div className="min-w-0 md:flex-1 md:basis-0">{children}</div>
}

/** 只读事实行：左灰标签，右值。 */
export function FactRow({
  label,
  children,
  mono = false,
  labelWidth = '160px',
}: {
  label: ReactNode
  children: ReactNode
  mono?: boolean
  labelWidth?: string
}) {
  return (
    <div className="flex min-h-10 items-center gap-4 py-1">
      {/* 宽度走自定义属性：调用方可以覆盖，窄屏仍收窄到 104px。 */}
      <span
        className="w-[var(--fact-label-width)] shrink-0 text-[12.5px] text-[var(--muted-fg)] max-md:w-[104px]"
        style={{ '--fact-label-width': labelWidth } as CSSProperties}
      >
        {label}
      </span>
      <span
        className={cn(
          'min-w-0 flex-1 break-words text-[15px] text-[var(--fg)]',
          mono && 'font-mono',
          mono && 'max-md:break-all',
        )}
      >
        {children}
      </span>
    </div>
  )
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
  const failure = useConnection((state) => state.failure)
  const probe = useConnection((state) => state.probe)

  if (status === 'probing') {
    return <p className="py-6 text-center text-[15px] text-[var(--muted-fg)]">正在连接…</p>
  }

  return (
    <div className="flex flex-col gap-2 rounded-[var(--radius-group)] bg-[var(--panel)] px-4 py-3">
      <div className="flex items-center gap-2 text-[15px]">
        <Dot tone="idle" />
        <span className="font-medium">未连接节点</span>
      </div>
      <p className="text-[15px]">{failure?.message ?? '本机的节点桥不可达。'}</p>
      <div className="flex items-center gap-3">
        <Button variant="text" size="sm" className="text-[15px]" onClick={() => void probe()}>
          重新检测
        </Button>
        {method ? (
          <span className="text-[12.5px] text-[var(--subtle-fg)]">
            待调用方法 <span className="font-mono">{method}</span>
          </span>
        ) : null}
      </div>
    </div>
  )
}

/** 空结果：不画 0 线，只说明没有数据。 */
export function Empty({ children }: { children: ReactNode }) {
  return <p className="py-6 text-center text-[15px] text-[var(--muted-fg)]">{children}</p>
}

/** 数据区失败：错误码与重试。 */
export function ErrorNote({ message, code }: { message: string; code?: string | undefined }) {
  return (
    <div className="flex items-start gap-2 py-2 text-[15px] text-[var(--destructive-text)]">
      <Dot tone="destructive" className="mt-1.5" />
      <span>
        {message}
        {code ? <span className="ml-2 font-mono text-[12.5px] text-[var(--subtle-fg)]">{code}</span> : null}
      </span>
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
      <span className="w-[140px] shrink-0 truncate text-[15px] text-[var(--muted-fg)] md:w-[200px]">
        {label}
      </span>
      <span className="relative h-[2px] min-w-0 flex-1 bg-[var(--border)]">
        <span
          className="absolute inset-y-0 left-0 bg-[var(--honey)]"
          style={{ width: `${(ratio * 100).toFixed(1)}%` }}
        />
      </span>
      <span className="w-16 shrink-0 text-right text-[15px] tabular-nums text-[var(--fg)]">
        {suffix ?? value}
      </span>
    </div>
  )
}
