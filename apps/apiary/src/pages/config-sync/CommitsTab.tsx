import { Boxes, GitCommitHorizontal, Layers, PieChart, Server } from 'lucide-react'
import { useMemo } from 'react'
import { useCommits } from '../../api/queries'
import type { ManagementCommit } from '../../api/types'
import { useConfig } from '../../api/queries'
import { useNodeStatus } from '../../state/connection'
import { formatUnixSeconds, shortHex } from '../../lib/format'
import { DataTable } from '../../shell/DataTable'
import type { ApiColumn } from '../../shell/DataTable'
import { Dot, Empty, Metric, MetricCell, MetricRow, Section } from '../../shell/primitives'
import { cn } from '../../lib/cn'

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
export function CommitsTab({ epoch, network }: { epoch: string | null; network: string | null }) {
  const commits = useCommits()
  const config = useConfig()
  const node = useNodeStatus()
  const items = commits.data?.items ?? []

  const actionCounts = useMemo(() => {
    const counts = new Map<string, number>()
    for (const commit of items) {
      const type = commit.op.action.type
      counts.set(type, (counts.get(type) ?? 0) + 1)
    }
    return [...counts.entries()].sort((a, b) => b[1] - a[1]).slice(0, 3)
  }, [items])

  return (
    <>
      <MetricRow>
        <MetricCell>
          <Metric label="epoch" icon={<GitCommitHorizontal size={16} strokeWidth={1.75} />} value={epoch ?? '—'} sub={network ? shortHex(network) : '本机'} />
        </MetricCell>
        <MetricCell>
          <Metric label="保留提交" icon={<Layers size={16} strokeWidth={1.75} />} value={items.length} sub="本机保留，不保证完整" />
        </MetricCell>
        <MetricCell>
          <Metric
            label="配置代次"
            icon={<Server size={16} strokeWidth={1.75} />}
            value={config.data?.generation ?? '—'}
            sub={config.data ? config.data.effective.state : '—'}
          />
        </MetricCell>
        <MetricCell>
          <Metric
            label="业务物化"
            icon={<Boxes size={16} strokeWidth={1.75} />}
            value={node.data?.business_materialized ? '是' : '否'}
            sub="由本机视图报告"
          />
        </MetricCell>
      </MetricRow>

      <Section title="提交记录" icon={<GitCommitHorizontal size={16} strokeWidth={1.75} />} meta="写操作需 Ed25519 签名">
        {items.length === 0 ? (
          <Empty>本机没有保留提交。</Empty>
        ) : (
          <DataTable columns={columns} data={items} empty="本机没有保留提交。" />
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
