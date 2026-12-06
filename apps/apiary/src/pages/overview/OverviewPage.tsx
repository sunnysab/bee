import { Link } from '@tanstack/react-router'
import { cn } from '../../lib/cn'
import { ArrowUpDown, ChevronRight, Gauge, Users, Waypoints } from 'lucide-react'
import { useMemo } from 'react'
import { useMembers, usePaths, useTelemetry, useTopology } from '../../api/queries'
import { useNodeStatus } from '../../state/connection'
import { formatMicros, formatRate, formatSince, shortHex } from '../../lib/format'
import { counterTotal, dropRatio, histogramPercentile } from '../../lib/telemetry'
import { useMediaQuery, useNow } from '../../lib/hooks'
import { REFRESH_INTERVALS } from '../../lib/labels'
import { Dot, Metric, MetricCell, MetricRow, Section, Empty } from '../../shell/primitives'
import { TextButton } from '../../shell/controls'
import { useAttention } from '../../shell/attention'
import { CapacityBrief, useManagementStop } from '../../shell/capacity'
import { failureOf } from '../../lib/query'
import { ReadGate } from '../../shell/queryState'
import { TopologyCanvas } from '../topology/TopologyCanvas'
import { Sparkline } from './Sparkline'

/**
 * 概览：需要关注 → 本机身份 → 四指标 → 拓扑缩略 → 本机治理视图。
 * 不放吞吐大图与计数器列表。
 */
export function OverviewPage() {
  const node = useNodeStatus()
  const members = useMembers()
  const paths = usePaths()
  const topology = useTopology()
  const telemetry = useTelemetry()
  const attention = useAttention()
  /* 治理面停止时，全局横幅已经把「写操作不可用」说清楚了；这里不再重复同一条。 */
  const managementStopped = useManagementStop() !== null
  const attentionItems = managementStopped
    ? attention.items.filter(
        (item) => item.id !== 'management-unready' && item.id !== 'management-disabled',
      )
    : attention.items
  const now = useNow(1000)
  const compactCanvas = useMediaQuery('(max-width: 767px)')

  const memberItems = members.data?.items ?? []
  const pathItems = paths.data?.items ?? []
  const directCount = pathItems.filter((path) => path.kind === 'direct').length
  const relayCount = pathItems.filter((path) => path.kind === 'relay').length
  const online = memberItems.filter((member) => Number(member.expires) * 1000 > now).length
  const nodeItems = topology.data?.items ?? []
  // 「读不到」与「确实是 0」必须分开：指标位显示 `—`，不画 `0 / 0`。
  const membersFailure = failureOf(members)
  const pathsFailure = failureOf(paths)
  const topologyFailure = failureOf(topology)

  const ratePoints = useMemo(() => {
    const latest = telemetry.samples[telemetry.samples.length - 1]
    const previous = telemetry.samples[telemetry.samples.length - 2]
    if (!latest || !previous) return []
    const seconds = (latest.snapshot.monotonic_ms - previous.snapshot.monotonic_ms) / 1000
    if (seconds <= 0) return []
    return latest.counterNames.map((name, index) => {
      const before = previous.snapshot.counters[index] ?? 0
      const after = latest.snapshot.counters[index] ?? 0
      return { name, rate: after < before ? null : (after - before) / seconds }
    })
  }, [telemetry.samples])

  const sendRate =
    ratePoints.find((point) => point.name === 'bytes_sent_total')?.rate ??
    null
  const receiveRate =
    ratePoints.find((point) => point.name === 'bytes_received_total')?.rate ?? null
  const totalRate =
    sendRate !== null || receiveRate !== null
      ? (sendRate ?? 0) + (receiveRate ?? 0)
      : null

  const rtt = histogramPercentile(
    telemetry.data?.snapshot,
    0,
    telemetry.data?.histogram_bounds_us ?? [],
    0.95,
  )
  const loss = dropRatio(telemetry.data)

  const managedReady = node.data?.management_ready === true
  const businessReady = node.data?.business_materialized === true
  const head = node.data?.head

  return (
    <>
      <header className="flex flex-wrap items-center justify-between gap-2">
        <h1 className="t-title">概览</h1>
        <span className="text-[12.5px] text-[var(--muted-fg)]">
          本机视角 · 最后刷新 {formatSince(members.dataUpdatedAt || undefined, now)}
        </span>
      </header>

      <ReadGate query={node} method="node.status">
        <>
          <Section
            title="需要关注"
            actions={
              attentionItems.length > 0 ? (
                <TextButton onClick={() => window.location.reload()}>刷新</TextButton>
              ) : null
            }
          >
            {attentionItems.length === 0 ? (
              <Empty>
                {attention.loading
                  ? '读取中…'
                  : managementStopped
                    ? '治理面已停止，见上方横幅。'
                    : attention.unreadable
                      ? '部分本机事实读不到，无法判断是否有需要处理的事项。'
                      : '没有需要处理的事项。'}
              </Empty>
            ) : (
              /* 单行高度由内容决定；只有 1–2 项时整块收窄到 2/3，右侧留白。 */
              <ul
                className={cn(
                  'flex flex-col',
                  attentionItems.length <= 2 && 'max-w-[66%]',
                )}
              >
                {attentionItems.map((item) => (
                  <li key={item.id} className="flex min-h-10 items-center gap-2.5">
                    <Dot tone={item.tone} />
                    {/* 图标紧贴文案，不推到行尾。 */}
                    <Link
                      to={item.to}
                      {...(item.tab ? { search: { tab: item.tab } } : {})}
                      className="flex min-w-0 items-center gap-1.5 text-[var(--fg)] hover:text-[var(--honey-text)]"
                    >
                      <span className="min-w-0 truncate">{item.text}</span>
                      <ChevronRight size={16} strokeWidth={1.75} className="shrink-0 text-[var(--subtle-fg)]" />
                    </Link>
                  </li>
                ))}
              </ul>
            )}
          </Section>

          <section className="flex flex-col gap-5">
            <div className="flex flex-wrap items-baseline gap-x-3 gap-y-1">
              <span className="t-title">{node.data?.alias ?? shortHex(node.data?.node_id)}</span>
              <span className="font-mono text-[var(--muted-fg)]">
                {node.data?.node_ipv6 ?? node.data?.node_ipv4 ?? '—'}
              </span>
              <span className="ml-auto flex items-center gap-2 text-[var(--muted-fg)]">
                <span>本机视角</span>
                <span aria-hidden>·</span>
                <Dot tone={managedReady ? 'success' : 'warning'} />
                <span>{managedReady ? '本机治理视图已就绪' : '本机治理视图未就绪'}</span>
                <span aria-hidden>·</span>
                <Dot tone={businessReady ? 'success' : 'idle'} />
                <span>{businessReady ? '业务已物化' : '业务未物化'}</span>
              </span>
            </div>

            <MetricRow>
              <MetricCell>
                <Metric
                  label="在线成员"
                  icon={<Users size={16} strokeWidth={1.75} />}
                  value={
                    membersFailure === 'ready' ? `${online} / ${memberItems.length}` : '—'
                  }
                  sub={
                    membersFailure === 'ready'
                      ? '本机视角'
                      : membersFailure === 'denied'
                        ? '权限不足，读不到本机成员'
                        : membersFailure === 'loading'
                          ? '读取中…'
                          : '读取失败，读不到本机成员'
                  }
                />
              </MetricCell>
              <MetricCell>
                <Metric
                  label="活跃路径"
                  icon={<Waypoints size={16} strokeWidth={1.75} />}
                  value={pathsFailure === 'ready' ? pathItems.length : '—'}
                  sub={
                    pathsFailure === 'ready'
                      ? `direct ${directCount} · relay ${relayCount}`
                      : pathsFailure === 'denied'
                        ? '权限不足，读不到本机路径'
                        : pathsFailure === 'loading'
                          ? '读取中…'
                          : '读取失败，读不到本机路径'
                  }
                />
              </MetricCell>
              <MetricCell>
                <Metric
                  label="吞吐"
                  icon={<ArrowUpDown size={16} strokeWidth={1.75} />}
                  value={totalRate === null ? '—' : formatRate(totalRate)}
                  sub={`↑ ${sendRate === null ? '—' : formatRate(sendRate)} ↓ ${
                    receiveRate === null ? '—' : formatRate(receiveRate)
                  }`}
                  aside={<Sparkline samples={telemetry.samples} />}
                />
              </MetricCell>
              <MetricCell>
                <Metric
                  label="RTT p95"
                  icon={<Gauge size={16} strokeWidth={1.75} />}
                  value={rtt === null ? '—' : formatMicros(rtt)}
                  sub={loss === null ? '当前快照 · 还没有丢包计数' : `当前快照 · 节点丢包 ${(loss * 100).toFixed(2)}%`}
                />
              </MetricCell>
            </MetricRow>
          </section>

          <CapacityBrief />

          <Section
            title="全网拓扑"
            icon={<Waypoints size={16} strokeWidth={1.75} />}
            meta={
              topologyFailure === 'ready'
                ? `${REFRESH_INTERVALS.topology} · ${nodeItems.filter((item) => item.kind === 'node').length} 节点 · ${
                    nodeItems.filter((item) => item.kind === 'link').length
                  } 链路`
                : topologyFailure === 'loading'
                  ? '读取中…'
                  : '读不到拓扑'
            }
            actions={
              <Link to="/topology" className="text-[var(--muted-fg)] hover:text-[var(--fg)]">
                展开拓扑
              </Link>
            }
          >
            {topologyFailure !== 'ready' ? (
              <Empty>
                {topologyFailure === 'loading'
                  ? '读取本机拓扑公告…'
                  : topologyFailure === 'denied'
                    ? '权限不足，读不到本机拓扑公告。'
                    : '读取失败，读不到本机拓扑公告。'}
              </Empty>
            ) : nodeItems.length === 0 ? (
              <Empty>尚无拓扑公告。公告到达后自动出现。</Empty>
            ) : (
              <TopologyCanvas
                items={nodeItems}
                paths={pathItems}
                localId={node.data?.node_id ?? null}
                localLabel={node.data?.alias ?? '本机'}
                localSublabel={node.data?.node_ipv6 ?? '本机'}
                compact={compactCanvas}
                heightClass={compactCanvas ? 'h-[200px]' : 'h-[280px]'}
              />
            )}
          </Section>

          <Section title="治理视图" meta="本机视角">
            <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
              <span className="font-mono text-[12.5px] text-[var(--muted-fg)]">
                {head ? `head ${head.seq} · ${shortHex(head.commit_id)}` : 'head 未知'}
              </span>
              <Dot tone={managedReady ? 'success' : 'warning'} />
              <span>{managedReady ? '本机治理视图已就绪' : '本机治理视图未就绪'}</span>
              <span className="ml-auto flex items-center gap-2">
                {counterTotal(telemetry.data, ['config_submit_accepted_total']) === null ? null : (
                  <span className="text-[var(--muted-fg)]">
                    受理 {counterTotal(telemetry.data, ['config_submit_accepted_total'])} · 提交{' '}
                    {counterTotal(telemetry.data, ['config_committed_total'])}
                  </span>
                )}
              </span>
            </div>
          </Section>
        </>
      </ReadGate>
    </>
  )
}
