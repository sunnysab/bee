import { Hexagon } from 'lucide-react'
import { cn } from '../lib/cn'

/**
 * 应用标识：蜂蜜色六边形 + `apiary` 字标 + 一个同色圆点。
 *
 * 两处整屏门禁（[`ConnectionGate`](./ConnectionGate.tsx) 与
 * [`ManagedGate`](./ManagedGate.tsx)）必须在同尺寸、同颜色、同字重下出现：
 * 用户切换场景时看到的应当是同一个程序的两张卡片，而不是两套外壳。
 */
export function Brandmark({ className }: { className?: string }) {
  return (
    <div className={cn('flex items-center gap-2', className)}>
      <Hexagon size={20} strokeWidth={2} aria-hidden className="text-[var(--honey)]" />
      <span className="text-[20px] font-semibold tracking-tight">apiary</span>
      <span className="ml-1 size-1.5 rounded-full bg-[var(--honey)]" />
    </div>
  )
}
