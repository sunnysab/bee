import type { ReactNode } from 'react'
import { X } from 'lucide-react'

/** 右侧抽屉：只用于详情，使用弹层圆角与阴影；有遮罩、可 Esc 关闭。 */
export function Drawer({
  open,
  title,
  subtitle,
  onClose,
  children,
  footer,
}: {
  open: boolean
  title: ReactNode
  subtitle?: ReactNode
  onClose: () => void
  children: ReactNode
  footer?: ReactNode
}) {
  if (!open) return null
  return (
    <div className="fixed inset-0 z-40 flex justify-end">
      <button
        type="button"
        aria-label="关闭详情"
        className="absolute inset-0 bg-black/20"
        onClick={onClose}
      />
      <aside
        role="dialog"
        aria-label="详情"
        onKeyDown={(event) => {
          if (event.key === 'Escape') onClose()
        }}
        className="relative flex h-full w-[380px] max-w-[92vw] flex-col border-l border-[var(--border)] bg-[var(--panel)] shadow-[var(--overlay-shadow)]"
      >
        <header className="flex items-start gap-3 border-b border-[var(--border)] px-4 py-3">
          <div className="min-w-0 flex-1">
            <p className="truncate text-[15px] font-semibold">{title}</p>
            {subtitle ? (
              <p className="t-label mt-0.5 text-[var(--muted-fg)]">{subtitle}</p>
            ) : null}
          </div>
          <button
            type="button"
            aria-label="关闭"
            onClick={onClose}
            className="flex size-6 shrink-0 items-center justify-center rounded-[var(--radius-control)] text-[var(--muted-fg)] hover:bg-[var(--hover)] hover:text-[var(--fg)]"
          >
            <X size={14} />
          </button>
        </header>
        <div className="min-h-0 flex-1 overflow-y-auto px-4 py-3">{children}</div>
        {footer ? (
          <footer className="border-t border-[var(--border)] px-4 py-3">{footer}</footer>
        ) : null}
      </aside>
    </div>
  )
}
