import { useInfiniteQuery, useQuery } from '@tanstack/react-query'
import type { InfiniteData, UseQueryResult } from '@tanstack/react-query'
import { useEffect, useState } from 'react'
import { api } from './client'
import { loadAllPages } from './paging'
import type {
  AclRule,
  AuditRecord,
  CapabilityGrant,
  ConfigView,
  ConnectivityStatus,
  IpamAddress,
  IpamClaim,
  IpamPool,
  ManagementCommit,
  MemberRecord,
  NeighborRecord,
  ObservabilityNode,
  Page,
  PageView,
  PathRecord,
  RoutingObservation,
  Head,
  StatisticsSnapshot,
  StatisticsView,
  TopologyItem,
  UnitState,
} from './types'
import { useConnection } from '../state/connection'

/**
 * `management.head` 的完整返回。`realm` 只在本机配置了 realm 时非空，是声明地址池
 * 唯一可读的 realm 来源。
 */
export type HeadState = Head & {
  network: string
  epoch: string
  governance_public?: string
  realm?: string | null
  digest?: string
  ready?: boolean
  local_root?: boolean
}

/** 未连接时不发请求；桥注入后自动开始。 */
function useAttached(): boolean {
  return useConnection((state) => state.attached)
}

/**
 * 一个列表方法的查询。
 *
 * `all` 为真时按 `next_cursor` 聚合全部页；成员、路径和拓扑用于完整列表与计数，
 * 不能把未读取的后续页当成不存在。
 */
function usePaged<T>(
  key: string,
  load: (cursor?: string | null) => Promise<Page<T>>,
  interval: number | false,
  all = false,
) {
  const attached = useAttached()
  return useQuery<Page<T>>({
    queryKey: ['rpc', key],
    queryFn: () => (all ? loadAllPages(load) : load(null)),
    enabled: attached,
    refetchInterval: attached ? interval : false,
    retry: false,
  })
}

export function usePaths() {
  return usePaged<PathRecord>('observability.paths', api.paths, 5_000, true)
}

export function useNeighbors() {
  return usePaged<NeighborRecord>('observability.neighbors', api.neighbors, 5_000, true)
}

export function useObservabilityNodes() {
  return usePaged<ObservabilityNode>('observability.nodes', api.observabilityNodes, 10_000)
}

export function useTopology() {
  return usePaged<TopologyItem>('observability.topology', api.topology, 10_000, true)
}

export function useMembers() {
  return usePaged<MemberRecord>('members.list', api.members, 10_000, true)
}

export function useAclRules() {
  return usePaged<AclRule>('acl.rules', api.aclRules, 30_000, true)
}

export function useIpamPools() {
  return usePaged<IpamPool>('ipam.pools', api.ipamPools, 30_000, true)
}

export function useIpamClaims() {
  return usePaged<IpamClaim>('ipam.claims', api.ipamClaims, 30_000, true)
}

export function useIpamAddresses() {
  return usePaged<IpamAddress>('ipam.addresses', api.ipamAddresses, 10_000)
}

export function useCommits() {
  return usePaged<ManagementCommit>('management.commits', api.commits, false)
}

export function useCapabilities() {
  return usePaged<CapabilityGrant>('management.capabilities', api.capabilities, false)
}

export function useAudit() {
  const attached = useAttached()
  return useInfiniteQuery<
    Page<AuditRecord>,
    Error,
    InfiniteData<Page<AuditRecord>>,
    readonly unknown[],
    string | null
  >({
    queryKey: ['rpc', 'audit.list'],
    queryFn: ({ pageParam }) => api.audit(pageParam),
    initialPageParam: null,
    getNextPageParam: (last) => last.next_cursor,
    enabled: attached,
    retry: false,
  })
}

/**
 * 管理 head。`refetchInterval` 只在顶栏容量指示这类需要持续观察 seq 的地方传入：
 * seq 只在提交 op 时变化，页面按刷新按钮即可，不必各自轮询。
 */
export function useManagementHead(refetchInterval: number | false = false) {
  const attached = useAttached()
  return useQuery<HeadState>({
    queryKey: ['rpc', 'management.head'],
    queryFn: api.managementHead,
    enabled: attached,
    refetchInterval: attached ? refetchInterval : false,
    retry: false,
  })
}

export function useConfig() {
  const attached = useAttached()
  return useQuery<ConfigView>({
    queryKey: ['rpc', 'config.get'],
    queryFn: api.configGet,
    enabled: attached,
    retry: false,
  })
}

/** 本机单元状态：桥直连 systemd，轮询代价低，5 秒刷新一次即可。 */
export function useNodeLifecycle() {
  const attached = useAttached()
  return useQuery<UnitState>({
    queryKey: ['bridge', 'apiary.node.lifecycle'],
    queryFn: api.nodeLifecycle,
    enabled: attached,
    refetchInterval: attached ? 5_000 : false,
    retry: false,
  })
}

/** 路由运行时观察与 topology 同档，10 秒。 */
export function useRoutingObservation() {
  const attached = useAttached()
  return useQuery<Page<{ routing: RoutingObservation | null }>>({
    queryKey: ['rpc', 'observability.routing'],
    queryFn: () => api.routingObservation(),
    enabled: attached,
    refetchInterval: attached ? 10_000 : false,
    retry: false,
  })
}

export function useConnectivity() {
  const attached = useAttached()
  return useQuery<ConnectivityStatus>({
    queryKey: ['rpc', 'connectivity.status'],
    queryFn: api.connectivityStatus,
    enabled: attached,
    refetchInterval: attached ? 5_000 : false,
    retry: false,
  })
}

/** 页面共用的分页视图信息：数量与刷新时刻。 */
export function usePageView(page: Page<unknown> | undefined): PageView | null {
  return page?.view ?? null
}

export interface TelemetrySample {
  snapshot: StatisticsSnapshot
  receivedAt: number
  counterNames: readonly string[]
}
export type TelemetryQuery = UseQueryResult<StatisticsView> & { samples: TelemetrySample[] }

/**
 * 观测数据没有历史接口，速率必须由本进程内两次快照差分得到。
 * 保留最近 1 小时的 2 秒采样，重置由 null 点表示。
 */
export function useTelemetry(intervalMs = 2_000) {
  const attached = useAttached()
  const query = useQuery<StatisticsView>({
    queryKey: ['rpc', 'observability.statistics'],
    queryFn: api.statistics,
    enabled: attached,
    refetchInterval: attached ? intervalMs : false,
    retry: false,
  })
  const [samples, setSamples] = useState<TelemetrySample[]>([])

  useEffect(() => {
    const snapshot = query.data?.snapshot
    if (!snapshot) return
    const counterNames = query.data?.counter_names ?? []
    setSamples((previous) => {
      const last = previous[previous.length - 1]
      if (last && last.snapshot.monotonic_ms === snapshot.monotonic_ms) return previous
      const next = [...previous, { snapshot, receivedAt: Date.now(), counterNames }]
      const cutoff = next[next.length - 1]?.receivedAt ?? 0
      const kept = next.filter((sample) => cutoff - sample.receivedAt <= 60 * 60 * 1000)
      return kept.length > 900 ? kept.slice(kept.length - 900) : kept
    })
  }, [query.data])

  return { ...query, samples }
}

/** 计数器的差分速率；计数回退视为重置，该点记 null。 */
export function counterRate(
  previous: TelemetrySample | undefined,
  current: TelemetrySample,
  index: number,
): number | null {
  if (!previous) return null
  const before = previous.snapshot.counters[index]
  const after = current.snapshot.counters[index]
  if (before === undefined || after === undefined || after < before) return null
  const seconds = (current.snapshot.monotonic_ms - previous.snapshot.monotonic_ms) / 1000
  if (!Number.isFinite(seconds) || seconds <= 0) return null
  return (after - before) / seconds
}
