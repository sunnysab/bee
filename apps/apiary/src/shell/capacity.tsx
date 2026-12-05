import { TriangleAlert } from 'lucide-react'
import { useState } from 'react'
import { useManagementHead } from '../api/queries'
import { useNodeStatus } from '../state/connection'
import { capacityOf, formatOps, REASON_TEXT } from '../lib/capacity'
import type { CapacityState } from '../lib/capacity'
import { formatBytes } from '../lib/format'
import { cn } from '../lib/cn'
import { Button } from './controls'
import { Drawer } from './Drawer'
import { FactRow, Section } from './primitives'

/** 从任意错误里读 RPC 错误码；桥与 Node 的错误对象都带 `code`。 */
function codeOf(error: unknown): string | null {
  if (typeof error !== 'object' || error === null) return null
  const code = Reflect.get(error, 'code')
  return typeof code === 'string' ? code : null
}

/**
 * 当前治理容量。
 *
 * 只读本机 `node.status.management.capacity`：它与写入闸门 `State::admits` 同源，
 * 且 `node.status` 免授权、冻结后仍可读。不再从 `management.head` 的 seq 推算——
 * `management.head` 需要 DELEGATE_ADMIN，而 op 数本来也换算不出剩余字节。
 */
export function useCapacity(): CapacityState | null {
  return capacityOf(useNodeStatus().data?.management?.capacity)
}

/**
 * `unconfigured`：本机根本没配治理面（`management.enabled === false`）。这不是故障，
 * 也没有可处置的动作——所有管理读取都会被拒，但没有东西坏掉。
 * `node-unreadable` / `reason`：配了，但停了或坏了。
 */
export type ManagementStopKind = 'node-unreadable' | 'reason' | 'unconfigured'

export interface ManagementStop {
  kind: ManagementStopKind
  /** 横幅第二行：为什么管理面停了。 */
  reason: string
}

export const MANAGEMENT_STOP_TITLE: Record<ManagementStopKind, string> = {
  unconfigured: '治理面未配置',
  'node-unreadable': '治理状态不可用',
  reason: '治理状态不可用',
}

/**
 * 治理面是否已停止。
 *
 * 判定仍要求 `management.head` 报 `MANAGEMENT_UNAVAILABLE`：只有这一条能证明管理
 * 读取真的停了（`node.status` 的 `ready` 只描述本机视图）。原因则直接取
 * `node.status.management`，不再靠 `management_ready` 猜：
 *
 * - `enabled === false` 是「没配」，与「配了但坏了」处置完全不同；
 * - `capacity` 与 `fork` 都是终态，处置方式也不同，必须分开说。
 *
 * 其他错误（例如 PERMISSION_DENIED）不是「停止」，交给各页面自己的错误处理，
 * 不画全局横幅——否则一个没有 DELEGATE_ADMIN 的签署者会看到假警报。
 */
export function useManagementStop(): ManagementStop | null {
  const head = useManagementHead()
  const node = useNodeStatus()
  if (codeOf(head.error) !== 'MANAGEMENT_UNAVAILABLE') return null
  if (!node.data) {
    return {
      kind: 'node-unreadable',
      reason: '本机节点状态（node.status）也不可达，无法判断本机治理视图是否仍在。',
    }
  }
  const status = node.data.management
  if (!status) {
    // 旧节点没有 management 块：只能退回顶层布尔值，说明局限。
    return {
      kind: 'reason',
      reason: node.data.management_ready
        ? '本机节点报告治理视图就绪，但 management.head 仍被拒绝。'
        : '本机节点在线，但本机治理视图不可用。',
    }
  }
  if (!status.enabled) {
    return {
      kind: 'unconfigured',
      reason:
        '本机没有配置治理面（node.status.management.enabled = false）。成员、ACL、IPAM、提交日志都读不到，也没有可以提交的写操作；修配置或重新入网后才能使用这些页面。',
    }
  }
  return {
    kind: 'reason',
    reason: `${REASON_TEXT[status.unavailable_reason]}（${status.unavailable_reason}）`,
  }
}

/**
 * 顶栏容量指示：低于 73% 不渲染，避免日常噪音。
 *
 * 只在 ≥1400 出现：1400 以下顶栏右侧（NodeId、签署者、连接状态、刷新、铃）加搜索框
 * 已经排满，任何宽度都会把面包屑或上游名截断（实测 1280 下 34px 就压掉 8px）。
 * 更窄的窗口由概览页的 [`CapacityBrief`] 承担，两者互斥。
 */
export function CapacityChip() {
  const capacity = useCapacity()
  const [open, setOpen] = useState(false)
  if (!capacity || capacity.level === 'calm') return null

  const danger = capacity.level === 'danger'
  const percent = (capacity.ratio * 100).toFixed(1)

  return (
    <>
      <button
        type="button"
        aria-haspopup="dialog"
        aria-expanded={open}
        aria-label={`治理容量已用 ${percent}%，查看详情`}
        title={`治理容量：material ${formatBytes(capacity.used)} / ${formatBytes(capacity.limit)}（${percent}%）· ${formatOps.format(capacity.ops)} op；点击查看详情`}
        onClick={() => setOpen(true)}
        className={cn(
          'hidden h-9 shrink-0 items-center gap-1.5 rounded-[var(--radius-control)] px-1.5 transition-colors hover:bg-[var(--hover)] min-[1400px]:flex',
          danger ? 'text-[var(--destructive-text)]' : 'text-[var(--warning-text)]',
        )}
      >
        <TriangleAlert size={14} strokeWidth={2} aria-hidden />
        <span className="text-[12.5px] font-medium tabular-nums">
          {formatBytes(capacity.used)} / {formatBytes(capacity.limit)}
        </span>
      </button>
      <CapacityDrawer open={open} onClose={() => setOpen(false)} capacity={capacity} />
    </>
  )
}

/**
 * 概览页的容量条目：窄屏顶栏放不下指示时的落点。
 *
 * 只在 warning / danger 出现，与顶栏指示互斥（`min-[1400px]:hidden`），同一时刻只有一处。
 */
export function CapacityBrief() {
  const capacity = useCapacity()
  const [open, setOpen] = useState(false)
  if (!capacity || capacity.level === 'calm') return null

  const danger = capacity.level === 'danger'
  return (
    <Section
      title="治理容量"
      className="min-[1400px]:hidden"
      icon={
        <TriangleAlert
          size={16}
          strokeWidth={2}
          className={danger ? 'text-[var(--destructive-text)]' : 'text-[var(--warning-text)]'}
        />
      }
      meta={`${(capacity.ratio * 100).toFixed(1)}% material`}
      actions={
        <Button variant="text" size="sm" className="text-[15px]" onClick={() => setOpen(true)}>
          查看详情
        </Button>
      }
    >
      <div className="flex flex-col">
        <FactRow label="material 已用">
          {`${formatBytes(capacity.used)} / ${formatBytes(capacity.limit)}`}
        </FactRow>
        <FactRow label="已提交 op">{formatOps.format(capacity.ops)}</FactRow>
        <FactRow label="撞顶后果">全网永久冻结，只能由治理根换 epoch</FactRow>
      </div>
      <CapacityDrawer open={open} onClose={() => setOpen(false)} capacity={capacity} />
    </Section>
  )
}

function CapacityDrawer({
  open,
  onClose,
  capacity,
}: {
  open: boolean
  onClose: () => void
  capacity: CapacityState
}) {
  const percent = (capacity.ratio * 100).toFixed(1)
  return (
    <Drawer
      open={open}
      title="治理容量"
      subtitle={`material ${formatBytes(capacity.used)} / ${formatBytes(capacity.limit)}（${percent}%）`}
      onClose={onClose}
    >
      <div className="flex flex-col gap-6">
        <Section title="已用与上限">
          <div className="flex flex-col gap-3">
            <div aria-hidden className="h-[2px] w-full overflow-hidden bg-[var(--border)]">
              <span
                className="block h-full"
                style={{
                  width: `${(Math.min(1, capacity.ratio) * 100).toFixed(1)}%`,
                  background:
                    capacity.level === 'danger' ? 'var(--destructive)' : 'var(--warning)',
                }}
              />
            </div>
            <div className="flex flex-col">
              <FactRow label="material 预算">
                {`${formatBytes(capacity.used)} / ${formatBytes(capacity.limit)}（${percent}%）`}
              </FactRow>
              <FactRow label="image 预算">
                {`${formatBytes(capacity.imageUsed)} / ${formatBytes(capacity.imageLimit)}`}
              </FactRow>
              <FactRow label="已提交 op">{formatOps.format(capacity.ops)}</FactRow>
              <FactRow label="写入闸门">material 先于 image 耗尽，按它计</FactRow>
              <FactRow label="数据来源">node.status 的 management.capacity</FactRow>
            </div>
          </div>
        </Section>

        <Section title="上限由什么决定">
          <div className="flex flex-col gap-2 text-[15px] text-[var(--muted-fg)]">
            <p>
              上面的四个数与写入闸门 State::admits 同源。治理状态是两个 8 MiB 槽，写入按编码后的镜像字节判定，不是按提交条数。
              镜像（8 MiB）与 material（4 MiB）两套预算同时生效，material 的每 op 成本
              总高于 image 的一半，所以 material 先耗尽——它是真正的闸门。
            </p>
            <p>
              material 每条 op 的成本是 120 + 98 + action_len 字节，所以能装多少取决于
              动作大小：短动作可容纳更多，长动作更少。这也是为什么这里只报字节，不报
              「还能提交几个」。每提交一个 op 就消耗一格，没有批量打包——一次提交就是
              一个 commit。
            </p>
          </div>
        </Section>

        <Section title="撞顶以后">
          <div className="flex flex-col gap-2 text-[15px] text-[var(--muted-fg)]">
            <p>
              治理链不再接受任何 op，全网一致：所有管理读取与提交返回
              MANAGEMENT_UNAVAILABLE。节点进程本身不会因此退出。
            </p>
            <p>
              这是永久状态：重启只是重新读到同一份已满的治理状态，不释放任何容量；
              compact 只释放 image 预算，而 image 预算永远不会先耗尽。
            </p>
            <p>
              唯一的恢复路径是换 epoch：由治理根发布新的 epoch，全部成员按新 epoch
              重建。删除旧提交或状态文件不能恢复，反而会让本机失去与网络的绑定。
            </p>
          </div>
        </Section>
      </div>
    </Drawer>
  )
}

/**
 * 全局横幅：`management.head` 报 MANAGEMENT_UNAVAILABLE 时常驻在顶栏下方。
 *
 * 挂在 AppShell 而不是各页面里，所以任何页面都看得到。它不是「加载失败」，
 * 而是治理面已经停止的持久状态。
 */
export function ManagementBanner() {
  const stop = useManagementStop()
  const [expanded, setExpanded] = useState(false)
  if (!stop) return null

  return (
    <div
      role="status"
      className="shrink-0 border-b border-[var(--border)] bg-[var(--surface)] px-3 py-2 md:px-5"
    >
      {/* 窄屏：标题与按钮一行，原因另起一行整宽；宽屏三者同排。 */}
      <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
        <span
          className={cn(
            'flex min-w-0 flex-1 items-center gap-2 text-[15px] font-medium md:flex-none',
            stop.kind === 'unconfigured'
              ? 'text-[var(--warning-text)]'
              : 'text-[var(--destructive-text)]',
          )}
        >
          <TriangleAlert size={18} strokeWidth={2} aria-hidden className="shrink-0" />
          {stop.kind === 'unconfigured'
            ? '治理面未配置：管理读取与写入都不可用'
            : '治理状态不可用：所有管理读取与提交已停止'}
        </span>
        <Button
          variant="text"
          size="sm"
          className="ml-auto text-[15px] text-[var(--honey-text)]"
          aria-expanded={expanded}
          onClick={() => setExpanded((value) => !value)}
        >
          {expanded ? '收起' : '查看原因'}
        </Button>
        <span className="w-full text-[15px] text-[var(--muted-fg)] md:w-auto md:min-w-0 md:flex-1">
          {stop.reason}
        </span>
      </div>

      {expanded && stop.kind === 'unconfigured' ? (
        <div className="mt-2 flex max-w-[80ch] flex-col gap-2 text-[15px] text-[var(--muted-fg)]">
          <p>
            本机节点没有治理面：<span className="font-mono">node.status.management.enabled</span>
            为 <span className="font-mono">false</span>。这不是故障，也没有需要清理的终态——
            成员、ACL、IPAM 与提交日志在本机都没有可读的来源。
          </p>
          <p>
            恢复方式是让这个节点进入受管网络（写好
            <span className="mx-1 font-mono">[management]</span>
            并重新启动），而不是重启当前的 bee.service 或换 epoch。
          </p>
        </div>
      ) : expanded ? (
        <div className="mt-2 flex max-w-[80ch] flex-col gap-2 text-[15px] text-[var(--muted-fg)]">
          <p>
            停止的是治理面：head、提交、op 状态与成员、ACL 等管理读取全部返回
            <span className="mx-1 font-mono">MANAGEMENT_UNAVAILABLE</span>
            。节点进程本身仍在运行，重启不会恢复管理接口。
          </p>
          <p>
            如果原因是治理容量耗尽，那么它是永久的：重启只是重新读到同一份已满的治理
            状态，不释放任何容量。唯一的恢复路径是换 epoch——由治理根发布新的 epoch，
            全部成员按新 epoch 重建；删除旧提交、compact 或安装快照都不能减少 material
            占用。
          </p>
          <p>
            如果这是「写入进行中」，稍等即可，横幅会在写入完成后消失。其他原因（分叉、
            状态文件损坏、治理面被宿主停止）需要人工处置，重启同样无效。
          </p>
        </div>
      ) : null}
    </div>
  )
}
