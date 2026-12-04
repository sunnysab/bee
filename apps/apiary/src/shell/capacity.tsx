import { TriangleAlert } from 'lucide-react'
import { useState } from 'react'
import { useManagementHead } from '../api/queries'
import { useNodeStatus } from '../state/connection'
import { capacityOf, formatOps, MANAGEMENT_OP_CEILING } from '../lib/capacity'
import type { CapacityState } from '../lib/capacity'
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
 * `management.head` 只有授权管理员能读；没有 DELEGATE_ADMIN 的签署者会拿到 DENIED。
 * 这种情况下退回本机 `node.status.head.seq`：它是同一份本机视图、免认证，冻结后
 * 仍可读。两个来源都没有数字时返回 null。
 */
export function useCapacity(): CapacityState | null {
  const head = useManagementHead(60_000)
  const node = useNodeStatus()
  const raw = head.data?.seq ?? node.data?.head?.seq
  if (raw === undefined) return null
  return capacityOf(Number(raw), head.data ? 'head' : 'node')
}

export type ManagementStopKind = 'local-view' | 'node-unreadable' | 'head-refused'

export interface ManagementStop {
  kind: ManagementStopKind
  /** 横幅第二行：为什么管理面停了。 */
  reason: string
}

/**
 * 治理面是否已停止。
 *
 * 判定只看 `management.head` 的错误码：冻结后所有 `management.*` 都回
 * `MANAGEMENT_UNAVAILABLE`，而 `node.status` 仍然可读，正好用来区分原因。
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
  if (node.data.management_ready !== true) {
    return {
      kind: 'local-view',
      reason: '本机节点在线，但本机治理视图不可用（management_ready = false）。',
    }
  }
  return {
    kind: 'head-refused',
    reason: '本机节点报告治理视图就绪，但 management.head 仍被拒绝。',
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
  const percent = Math.round(capacity.ratio * 100)

  return (
    <>
      <button
        type="button"
        aria-haspopup="dialog"
        aria-expanded={open}
        aria-label={`治理容量已用 ${percent}%，查看详情`}
        title={`治理容量：已用 ${formatOps.format(capacity.used)} / 约 ${formatOps.format(capacity.limit)} op（${percent}%）；点击查看详情`}
        onClick={() => setOpen(true)}
        className={cn(
          'hidden h-9 shrink-0 items-center gap-1.5 rounded-[var(--radius-control)] px-1.5 transition-colors hover:bg-[var(--hover)] min-[1400px]:flex',
          danger ? 'text-[var(--destructive-text)]' : 'text-[var(--warning-text)]',
        )}
      >
        <TriangleAlert size={14} strokeWidth={2} aria-hidden />
        {/* 分母带「约」：14,363 是 74 字节动作的实测值，不是上限。 */}
        <span className="text-[12.5px] font-medium tabular-nums">
          {formatOps.format(capacity.used)} / 约 {formatOps.format(capacity.limit)}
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
      meta={`约 ${(capacity.ratio * 100).toFixed(0)}%`}
      actions={
        <Button variant="text" size="sm" className="text-[15px]" onClick={() => setOpen(true)}>
          查看详情
        </Button>
      }
    >
      <div className="flex flex-col">
        <FactRow label="已用 op（seq）">{formatOps.format(capacity.used)}</FactRow>
        <FactRow label="上限（保守下界）">{`约 ${formatOps.format(capacity.limit)}`}</FactRow>
        <FactRow label="撞顶后果">全网永久冻结，只能由治理根换 epoch</FactRow>
        <FactRow label="动作大小">
          上限取决于动作大小：短动作可容纳更多，长动作更少。保守按 14,363 计。
        </FactRow>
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
  return (
    <Drawer
      open={open}
      title="治理容量"
      subtitle={`已用 ${formatOps.format(capacity.used)} / 约 ${formatOps.format(capacity.limit)} op`}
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
              <FactRow label="已用 op（seq）">{formatOps.format(capacity.used)}</FactRow>
              <FactRow label="上限（保守下界）">
                {`约 ${formatOps.format(capacity.limit)}（最短动作最多约 ${formatOps.format(MANAGEMENT_OP_CEILING)}）`}
              </FactRow>
              <FactRow label="占比">{`${(capacity.ratio * 100).toFixed(1)}%（按保守下界计）`}</FactRow>
              <FactRow label="数据来源">
                {capacity.source === 'head'
                  ? 'management.head 的 seq'
                  : 'node.status.head 的 seq（management.head 不可读时的本机快照）'}
              </FactRow>
              <FactRow label="动作大小">
                上限取决于动作大小：短动作可容纳更多，长动作更少。保守按 14,363 计。
              </FactRow>
            </div>
          </div>
        </Section>

        <Section title="上限由什么决定">
          <div className="flex flex-col gap-2 text-[15px] text-[var(--muted-fg)]">
            <p>
              治理状态是两个 8 MiB 槽，写入按编码后的镜像字节判定，不是按提交条数。
              镜像（8 MiB）与 material（4 MiB）两套预算同时生效，而每条 op 的 material
              成本总高于 image 成本的一半，所以 material 先耗尽。
            </p>
            <p>
              14,363 不是上限，是「74 字节动作」这一点的实测值：material 每 op 的成本是
              120 + 98 + action_len，动作越短能装的越多，1 字节的最小动作约能装 19,000 个。
              界面拿 14,363 当保守下界——百分比只会偏高，警告来得早，不会因为按乐观值算
              而撞顶。
            </p>
            <p>
              每提交一个 op 就消耗一格，没有批量打包——一次提交就是一个 commit。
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
        <span className="flex min-w-0 flex-1 items-center gap-2 text-[15px] font-medium text-[var(--destructive-text)] md:flex-none">
          <TriangleAlert size={18} strokeWidth={2} aria-hidden className="shrink-0" />
          治理状态不可用：所有管理读取与提交已停止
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

      {expanded ? (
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
            如果这不是容量耗尽（例如治理状态尚未同步完成），先确认 node.status；本机
            治理视图恢复就绪后，这条横幅会自动消失。
          </p>
        </div>
      ) : null}
    </div>
  )
}
