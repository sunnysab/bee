import { useIpamAddresses, useIpamClaims } from '../../api/queries'
import type { IpamClaim, IpamPool } from '../../api/types'
import { formatUnixSeconds, shortHex } from '../../lib/format'
import { DataTable } from '../../shell/DataTable'
import type { ApiColumn } from '../../shell/DataTable'
import { Button } from '../../shell/controls'
import { Caption, Dot, Empty, Section } from '../../shell/primitives'

const claimColumns: ReadonlyArray<ApiColumn<IpamClaim>> = [
  {
    id: 'address',
    header: '地址',
    meta: { width: '180px' },
    cell: ({ row }) => <span className="font-mono text-[11.5px]">{row.original.address}</span>,
  },
  {
    id: 'node',
    header: '归属',
    meta: { width: '140px' },
    cell: ({ row }) => (
      <span className="font-mono text-[11px] text-[var(--muted-fg)]">
        {shortHex(row.original.node, 6, 4)}
      </span>
    ),
  },
  {
    id: 'kind',
    header: '类型',
    meta: { width: '88px' },
    cell: ({ row }) => <span className="text-[12px]">{row.original.kind}</span>,
  },
  {
    id: 'state',
    header: '状态',
    meta: { width: '96px' },
    cell: ({ row }) => (
      <span className="flex items-center gap-1.5 text-[12px]">
        <Dot tone={Number(row.original.valid_until) * 1000 > Date.now() ? 'success' : 'idle'} />
        {Number(row.original.valid_until) * 1000 > Date.now() ? '有效' : '已过期'}
      </span>
    ),
  },
  {
    id: 'allocated',
    header: '有效至',
    meta: { width: '140px' },
    cell: ({ row }) => (
      <span className="font-mono text-[11px] text-[var(--muted-fg)]">
        {formatUnixSeconds(row.original.valid_until)}
      </span>
    ),
  },
  {
    id: 'claim',
    header: '操作',
    meta: { width: '96px', align: 'right' },
    cell: ({ row }) => (
      <Button
        variant="text"
        size="sm"
        disabled
        title={`释放需要签名治理操作：${row.original.claim}`}
      >
        释放
      </Button>
    ),
  },
]

/** IPAM：地址池进度与已分配声明。 */
export function IpamTab({ pools }: { pools: readonly IpamPool[] }) {
  const claims = useIpamClaims()
  const addresses = useIpamAddresses()
  const claimItems = claims.data?.items ?? []
  const addressItems = addresses.data?.items ?? []

  const usageFor = (pool: IpamPool) =>
    claimItems.filter((claim) => claim.pool === pool.pool).length
  const capacity = (pool: IpamPool) => 2 ** Math.max(0, 128 - pool.prefix_len)

  return (
    <>
      <Section title="地址池">
        {pools.length === 0 ? (
          <Empty>没有治理地址池。</Empty>
        ) : (
          <ul className="flex flex-col">
            {pools.map((pool) => {
              const used = usageFor(pool)
              const total = capacity(pool)
              const ratio = total > 0 ? Math.min(1, used / total) : 0
              return (
                <li
                  key={pool.pool}
                  className="flex min-h-10 flex-wrap items-center gap-3 border-b border-[var(--border)] py-2 last:border-b-0"
                >
                  <span className="font-mono text-[12px]">
                    {pool.address}/{pool.prefix_len}
                  </span>
                  <span className="text-[11px] text-[var(--muted-fg)]">
                    已用 {used} / {total > 1_000_000 ? '很大' : total}
                  </span>
                  <span className="relative h-[2px] min-w-30 flex-1 bg-[var(--border)]">
                    <span
                      className="absolute inset-y-0 left-0 bg-[var(--honey)]"
                      style={{ width: `${(ratio * 100).toFixed(1)}%` }}
                    />
                  </span>
                  <span className="text-[11px] text-[var(--muted-fg)]">{pool.kind}</span>
                  <Button variant="text" size="sm" disabled title="地址池编辑需要签名治理操作">
                    编辑
                  </Button>
                </li>
              )
            })}
          </ul>
        )}
      </Section>

      <Section title="已分配地址" divided={false}>
        {claimItems.length === 0 ? (
          <Empty>本机阅读到的声明为空。</Empty>
        ) : (
          <>
            <DataTable columns={claimColumns} data={claimItems} empty="没有地址声明。" />
            <p className="text-[11px] text-[var(--subtle-fg)]">
              本机地址视图 {addressItems.length} 条；声明不代表全网状态或业务可用。
            </p>
          </>
        )}
      </Section>

      <Caption>地址池上限与槽位见成员配置 · 释放需要签名治理操作。</Caption>
    </>
  )
}
