import { useIpamAddresses, useIpamClaims } from '../../api/queries'
import { Boxes, Network } from 'lucide-react'
import type { IpamClaim, IpamPool } from '../../api/types'
import { formatUnixSeconds, shortHex } from '../../lib/format'
import { DataTable } from '../../shell/DataTable'
import type { ApiColumn } from '../../shell/DataTable'
import { Button } from '../../shell/controls'
import { Dot, Empty, Section } from '../../shell/primitives'
import { failureOf } from '../../lib/query'

/** 行内「编辑 / 释放」把动作交给页脚的管理表单，而不是各自再开一套写路径。 */
export interface IpamRequest {
  mode: 'pool' | 'release'
  pool?: string
  claim?: string
}

function claimColumns(
  onRelease: (request: IpamRequest) => void,
): ReadonlyArray<ApiColumn<IpamClaim>> {
  return [
    {
      id: 'address',
      header: '地址',
      meta: { width: '180px' },
      cell: ({ row }) => <span className="font-mono text-[12.5px]">{row.original.address}</span>,
    },
    {
      id: 'node',
      header: '归属',
      meta: { width: '140px' },
      cell: ({ row }) => (
        <span className="font-mono text-[12.5px] text-[var(--muted-fg)]">
          {shortHex(row.original.node, 6, 4)}
        </span>
      ),
    },
    {
      id: 'kind',
      header: '类型',
      meta: { width: '88px' },
      cell: ({ row }) => <span>{row.original.kind}</span>,
    },
    {
      id: 'state',
      header: '状态',
      meta: { width: '96px' },
      cell: ({ row }) => (
        <span className="flex items-center gap-1.5">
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
        <span className="font-mono text-[12.5px] text-[var(--muted-fg)]">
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
          title="把这条声明加入「释放地址」草稿"
          onClick={() => onRelease({ mode: 'release', claim: row.original.claim })}
        >
          释放
        </Button>
      ),
    },
  ]
}

/** IPAM：地址池进度与已分配声明。写入都走同一页里的管理表单。 */
export function IpamTab({
  pools,
  onRequest,
}: {
  pools: readonly IpamPool[]
  /** 行内动作把目标交给同一页的管理表单，不在列表里各开一套写路径。 */
  onRequest: (request: IpamRequest) => void
}) {
  const claims = useIpamClaims()
  const addresses = useIpamAddresses()
  const claimItems = claims.data?.items ?? []
  const addressItems = addresses.data?.items ?? []
  // 地址视图读不到时计数保持未知，不写成 0。
  const addressesFailure = failureOf(addresses)

  const usageFor = (pool: IpamPool) =>
    claimItems.filter((claim) => claim.pool === pool.pool).length
  // 位宽按地址族取：IPv4 是 32 位，IPv6 才是 128。之前一律用 128 会把 /24 算成天文数字。
  const capacity = (pool: IpamPool) =>
    2 ** Math.max(0, (pool.address.includes(':') ? 128 : 32) - pool.prefix_len)

  return (
    <>
      <Section
        title="地址池"
        icon={<Boxes size={16} strokeWidth={1.75} />}
        meta="上限 16 个池 · 同一 realm 不允许重叠"
      >
        {pools.length === 0 ? (
          <Empty>没有地址池。用下方的「设置地址池」起草。</Empty>
        ) : (
          <ul className="flex flex-col">
            {pools.map((pool) => {
              const used = usageFor(pool)
              const total = capacity(pool)
              const ratio = total > 0 ? Math.min(1, used / total) : 0
              return (
                <li key={pool.pool} className="flex min-h-10 flex-wrap items-center gap-3">
                  <span className="font-mono">
                    {pool.address}/{pool.prefix_len}
                  </span>
                  <span className="text-[12.5px] text-[var(--muted-fg)]">
                    已用 {used} / {total > 1_000_000 ? '很大' : total}
                  </span>
                  <span className="relative h-[2px] min-w-30 flex-1 bg-[var(--border)]">
                    <span
                      className="absolute inset-y-0 left-0 bg-[var(--honey)]"
                      style={{ width: `${(ratio * 100).toFixed(1)}%` }}
                    />
                  </span>
                  <span className="text-[12.5px] text-[var(--muted-fg)]">{pool.kind}</span>
                  <Button
                    variant="text"
                    size="sm"
                    title="把该池的现值载入「设置地址池」草稿"
                    onClick={() => onRequest({ mode: 'pool', pool: pool.pool })}
                  >
                    编辑
                  </Button>
                </li>
              )
            })}
          </ul>
        )}
      </Section>

      <Section
        title="已分配地址"
        meta={
          addressesFailure === 'ready'
            ? `${addressItems.length} 条本机地址视图 · 声明不代表业务可用`
            : '读不到本机地址视图'
        }
        icon={<Network size={16} strokeWidth={1.75} />}
      >
        {claimItems.length === 0 ? (
          <Empty>本机阅读到的声明为空。</Empty>
        ) : (
          <DataTable
            columns={claimColumns((request) => onRequest(request))}
            data={claimItems}
            empty="没有地址声明。"
          />
        )}
      </Section>
    </>
  )
}
