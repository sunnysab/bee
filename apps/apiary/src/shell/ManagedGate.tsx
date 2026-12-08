import { TriangleAlert } from 'lucide-react'
import { Link } from '@tanstack/react-router'
import { useState } from 'react'
import type { ManagementStop } from '../lib/capacity'
import { useCapacity } from './capacity'
import { CapacityDrawer } from './capacity'
import { Button } from './controls'
import { FactRow } from './primitives'
import { Brandmark } from './Brandmark'
import { NetworkSelector } from './Sidebar'
import type { ReactNode } from 'react'

/** 五种终态的卡片文案；措辞取 `REASON_TEXT`，不另造一套。 */
export interface ManagedStopCopy {
  title: string
  /** 「原因」事实行。 */
  cause: string
  /** 「影响」事实行。 */
  impact: string
  /** 是否有可查看的容量详情。 */
  capacity: boolean
}

const COPY: Record<ManagementStop['cause'], ManagedStopCopy | null> = {
  capacity: {
    title: '管理面已停止：容量耗尽',
    cause: 'material 或 image 预算用尽',
    impact: '全网永久冻结，所有管理读取与提交都被拒绝',
    capacity: true,
  },
  fork: {
    title: '管理面已停止：分叉',
    cause: '本机提交日志与检查点不一致',
    impact: '所有管理读取与提交都被拒绝，需要人工处置',
    capacity: true,
  },
  corrupt: {
    title: '管理面已停止：数据损坏',
    cause: '本机管理数据无法读取',
    impact: '所有管理读取与提交都被拒绝，需要从备份恢复',
    capacity: false,
  },
  disabled: {
    title: '管理面已停止',
    cause: '管理员显式停用',
    impact: '所有管理读取与提交都被拒绝',
    capacity: false,
  },
  unconfigured: {
    title: '本机未配置管理面',
    cause: '这一节点没有启用成员、ACL、IPAM',
    impact: '这些页面没有可读的数据来源；配置后重新启动 bee.service',
    capacity: false,
  },
  // 非终态不该走到整屏门禁；保留一条兜底以免空白。
  busy: null,
  late: null,
  unknown: null,
}

/** 门禁卡片的外壳：与连接门禁同一套视觉，但内容各自排版。 */
function GateCard({
  title,
  children,
}: {
  title: string
  children: ReactNode
}) {
  return (
    <div
      className="flex min-h-dvh w-full items-center justify-center overflow-x-hidden bg-[var(--bg)] px-4 py-8 text-[var(--fg)]"
      style={{
        paddingTop: 'calc(var(--safe-top) + 32px)',
        paddingBottom: 'calc(var(--safe-bottom) + 32px)',
      }}
    >
      <div className="flex w-full max-w-[520px] min-w-0 flex-col gap-6 rounded-[var(--radius-group)] border border-[var(--border)] bg-[var(--panel)] p-5 md:p-7">
        <Brandmark />
        <h1 className="flex items-start gap-2 text-[20px] font-semibold">
          <TriangleAlert
            size={20}
            strokeWidth={2}
            aria-hidden
            className="mt-1 shrink-0 text-[var(--destructive-text)]"
          />
          <span className="min-w-0">{title}</span>
        </h1>
        {children}
      </div>
    </div>
  )
}

/**
 * 管理面终态停止时的整屏门禁。
 *
 * 只有 `terminal` 的停止才走到这里：此时 9 个路由的读都返回
 * `MANAGEMENT_UNAVAILABLE`，照常渲染只会让每页画一张假空表。`busy` 与读不到
 * `node.status` 都不是终态，只保留横幅。
 */
export function ManagedGate({ stop }: { stop: ManagementStop }) {
  const [capacityOpen, setCapacityOpen] = useState(false)
  const [retried, setRetried] = useState(false)
  const capacity = useCapacity()
  const copy = COPY[stop.cause] ?? {
    title: '管理面已停止',
    cause: stop.reason,
    impact: '所有管理读取与提交都被拒绝',
    capacity: false,
  }

  return (
    <GateCard title={copy.title}>
      <div className="flex flex-col">
        <FactRow label="原因" labelWidth="72px">
          {copy.cause}
        </FactRow>
        <FactRow label="影响" labelWidth="72px">
          {copy.impact}
        </FactRow>
      </div>

      <div className="flex flex-wrap items-center gap-3">
        {copy.capacity && capacity ? (
          <Button variant="secondary" onClick={() => setCapacityOpen(true)}>
            查看容量
          </Button>
        ) : null}
        <Button variant="text" className="text-[var(--honey-text)]" onClick={() => setRetried(true)}>
          重新检测
        </Button>
      </div>
      <NetworkSelector />
      <Link to="/topology" className="font-semibold text-[var(--honey-text)] underline">查看全部网络拓扑</Link>

      {retried ? (
        <FactRow label="结果" labelWidth="72px">
          仍是同一个停止原因；这一状态不会自行恢复
        </FactRow>
      ) : null}

      {capacity ? (
        <CapacityDrawer
          open={capacityOpen}
          onClose={() => setCapacityOpen(false)}
          capacity={capacity}
        />
      ) : null}
    </GateCard>
  )
}
