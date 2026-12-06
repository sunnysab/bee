import { Boxes, GitCommitHorizontal, Layers, PieChart, Server } from 'lucide-react'
import { useMemo } from 'react'
import { useCommits } from '../../api/queries'
import type { ManagementCommit } from '../../api/types'
import { useConfig } from '../../api/queries'
import { useNodeStatus } from '../../state/connection'
import { formatUnixSeconds, shortHex } from '../../lib/format'
import { DataTable } from '../../shell/DataTable'
import type { ApiColumn } from '../../shell/DataTable'
import {
  Dot,
  Empty,
  FactRow,
  Metric,
  MetricCell,
  MetricRow,
  Section,
} from '../../shell/primitives'
import { cn } from '../../lib/cn'
import { failureOf } from '../../lib/query'
import { QueryFallback } from '../../shell/queryState'

const ACTION_LABELS: Record<string, string> = {
  add_member: '添加成员',
  remove_member: '移除成员',
  grant_capability: '授权能力',
  revoke_capability: '撤销能力',
  put_acl_rule: '写入 ACL 规则',
  remove_acl_rule: '删除 ACL 规则',
  set_ip_pool: '设置地址池',
  reserve_address: '预留地址',
  release_address: '释放地址',
  set_guest_policy: '设置 Guest 策略',
  set_connectivity_policy: '设置连通性策略',
  put_packet_acl_rule: '写入 packet ACL',
  remove_packet_acl_rule: '删除 packet ACL',
  put_path_policy: '写入路径策略',
  remove_path_policy: '删除路径策略',
}

const columns: ReadonlyArray<ApiColumn<ManagementCommit>> = [
  {
    id: 'seq',
    header: 'seq',
    meta: { width: '64px', align: 'right' },
    cell: ({ row }) => <span className="tabular-nums">{row.original.seq}</span>,
  },
  {
    id: 'op',
    header: 'op_id',
    meta: { width: '120px' },
    cell: ({ row }) => (
      <span className="font-mono text-[12.5px] text-[var(--muted-fg)]">
        {shortHex(row.original.commit_id, 6, 4)}
      </span>
    ),
  },
  {
    id: 'action',
    header: '动作',
    meta: { width: '220px' },
    cell: ({ row }) => (
      <span className="text-[12.5px]">
        {ACTION_LABELS[row.original.op.action.type] ?? row.original.op.action.type}
      </span>
    ),
  },
  {
    id: 'author',
    header: '作者',
    meta: { width: '120px' },
    cell: ({ row }) => (
      <span className="font-mono text-[12.5px] text-[var(--muted-fg)]">
        {shortHex(row.original.op.author_public, 6, 4)}
      </span>
    ),
  },
  {
    id: 'state',
    header: '状态',
    meta: { width: '96px' },
    cell: () => (
      <span className="flex items-center gap-1.5">
        <Dot tone="success" />
        已提交
      </span>
    ),
  },
  {
    id: 'time',
    header: '时间',
    meta: { width: '128px', align: 'right' },
    cell: ({ row }) => (
      <span className="font-mono text-[12.5px] text-[var(--muted-fg)]">
        {formatUnixSeconds(row.original.committed_at)}
      </span>
    ),
  },
]

/** 提交 tab：只表示本机保留的提交，不声称是全网完整历史。 */
export function CommitsTab() {
  const commits = useCommits()
  const config = useConfig()
  const node = useNodeStatus()
  const failure = failureOf(commits)
  const items = commits.data?.items ?? []
  // `retained_from > 1` 说明本机日志被压缩过：空表不是「读失败」，也不是「从未提交」。
  const retainedFrom = Number(commits.data?.view?.retained_from ?? '1')
  const compacted = retainedFrom > 1
  const headSeq = Number(commits.data?.view?.head_seq ?? node.data?.head?.seq ?? '0')

  const actionCounts = useMemo(() => {
    const counts = new Map<string, number>()
    for (const commit of items) {
      const type = commit.op.action.type
      counts.set(type, (counts.get(type) ?? 0) + 1)
    }
    return [...counts.entries()].sort((a, b) => b[1] - a[1]).slice(0, 3)
  }, [items])

  // 读不到时绝不落到「本机没有保留提交」：先区分读取中、权限拒绝与读取失败。
  if (failure !== 'ready') {
    return (
      <QueryFallback
        failure={failure}
        error={commits.error}
        capability="DELEGATE_ADMIN"
        loading="读取本机提交记录…"
      />
    )
  }

  return (
    <>
      <MetricRow compact>
        <MetricCell>
          <Metric
            compact
            label="保留提交"
            icon={<Layers size={16} strokeWidth={1.75} />}
            value={items.length}
            sub="本机保留，不保证完整"
          />
        </MetricCell>
        <MetricCell>
          <Metric
            compact
            label="配置代次"
            icon={<Server size={16} strokeWidth={1.75} />}
            value={config.data?.generation ?? '—'}
            sub={config.data ? config.data.effective.state : '—'}
          />
        </MetricCell>
        <MetricCell>
          <Metric
            compact
            label="业务物化"
            icon={<Boxes size={16} strokeWidth={1.75} />}
            value={node.data?.business_materialized ? '是' : '否'}
            sub="由本机视图报告"
          />
        </MetricCell>
      </MetricRow>

      <Section
        title="提交记录"
        icon={<GitCommitHorizontal size={16} strokeWidth={1.75} />}
        meta={compacted ? `保留窗口从 seq ${retainedFrom} 起` : '写操作需 Ed25519 签名'}
      >
        {items.length === 0 ? (
          <div className="flex flex-col gap-3">
            <p className="text-[15px] text-[var(--muted-fg)]">
              {compacted
                ? `本机已压缩至 seq ${retainedFrom - 1}，更早的提交不再保留原始记录。压缩只清本机日志与 image 预算，不释放 material 额度；治理事实（成员、ACL、池、声明）仍以检查点为基线生效。`
                : '本机没有保留提交。'}
            </p>
            {compacted ? (
              <div className="flex flex-col">
                <FactRow label="已压缩至" mono>
                  seq {retainedFrom - 1}
                </FactRow>
                <FactRow label="保留起点" mono>
                  seq {retainedFrom}
                </FactRow>
                <FactRow label="当前 head" mono>
                  seq {headSeq}
                </FactRow>
              </div>
            ) : null}
          </div>
        ) : (
          <DataTable
            columns={columns}
            data={items}
            empty={compacted ? '压缩后还没有新提交。' : '本机没有保留提交。'}
          />
        )}
      </Section>

      <Section title="动作分布" icon={<PieChart size={16} strokeWidth={1.75} />} meta="本机保留窗口">
        {actionCounts.length === 0 ? (
          <Empty>没有提交动作。</Empty>
        ) : (
          <div className="flex flex-wrap items-center gap-x-6 gap-y-1">
            {actionCounts.map(([type, count]) => (
              <span key={type} className="flex items-center gap-2">
                <span className={cn('text-[var(--muted-fg)]')}>
                  {ACTION_LABELS[type] ?? type}
                </span>
                <span className="font-mono tabular-nums">{count}</span>
              </span>
            ))}
          </div>
        )}
      </Section>
    </>
  )
}
