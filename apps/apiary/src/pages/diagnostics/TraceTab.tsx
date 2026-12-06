import { Route, ShieldCheck, Timer } from 'lucide-react'
import { useMemo, useState } from 'react'
import type { PathKind, PathRecord } from '../../api/types'
import { useConnectivity, useNeighbors, useTelemetry } from '../../api/queries'
import { formatMicros, shortHex } from '../../lib/format'
import { counterValue, dropRatio } from '../../lib/telemetry'
import { REFRESH_INTERVALS } from '../../lib/labels'
import { Dot, Empty, FactRow, Section } from '../../shell/primitives'
import { Button, Select } from '../../shell/controls'
import { cn } from '../../lib/cn'
import { failureOf } from '../../lib/query'

const KIND_LABEL: Record<PathKind, string> = { direct: '直连', relay: '中继' }

/**
 * 追踪：本机没有专用 probe RPC，跳点与全部数值只来自 `observability.paths`
 * 的真实字段。路径记录只有首跳 `next_hop` 与目标 `peer`，没有多级跳表，
 * 因此最多画「本机 → 中继 → 目标」三块；直连路径只有两块。
 */
export function TraceTab({
  paths,
  localId,
  alias,
}: {
  paths: readonly PathRecord[]
  localId: string | null
  alias: string
}) {
  const neighbors = useNeighbors()
  const telemetry = useTelemetry(5_000)
  const connectivity = useConnectivity()
  const [chosen, setChosen] = useState<string | null>(null)
  const [traced, setTraced] = useState<string | null>(null)
  const neighborsFailure = failureOf(neighbors)
  const connectivityFailure = failureOf(connectivity)

  const labels = useMemo(() => {
    const map = new Map<string, string>()
    for (const neighbor of neighbors.data?.items ?? []) {
      map.set(neighbor.node, neighbor.alias ?? shortHex(neighbor.node, 6, 6))
    }
    for (const path of paths) {
      if (!map.has(path.peer)) map.set(path.peer, shortHex(path.peer, 6, 6))
    }
    return map
  }, [neighbors.data, paths])

  const candidates = useMemo(() => {
    const ids = new Set<string>()
    for (const path of paths) ids.add(path.peer)
    for (const neighbor of neighbors.data?.items ?? []) ids.add(neighbor.node)
    return [...ids]
      .filter((id) => id !== localId)
      .sort()
      .map((id) => ({ id, label: labels.get(id) ?? shortHex(id, 6, 6) }))
  }, [labels, localId, neighbors.data, paths])

  const target = chosen ?? candidates[0]?.id ?? ''
  /**
   * 全节点口径，不是这条路径的丢包：`PathRecord` 没有 path 级丢包字段。
   * 分子分母一起留，免得只看到一个百分比无法判断样本量。
   */
  const nodeDelivered = counterValue(telemetry.data, 'delivered_packets_total')
  // 缺 `delivered_packets_total` 时比例没有分母，不能把缺失当成 0 去算 100%。
  const nodeDrops = telemetry.data
    ? {
        dropped: telemetry.data.snapshot.drops.reduce((sum, value) => sum + value, 0),
        delivered: nodeDelivered,
      }
    : null
  const nodeLoss = nodeDrops === null ? null : dropRatio(telemetry.data)

  const result = useMemo(() => {
    if (!traced) return null
    const matches = paths.filter((path) => path.peer === traced)
    if (matches.length === 0) return { peer: traced, matches, path: null as PathRecord | null }
    return { peer: traced, matches, path: pickPath(matches) }
  }, [paths, traced])

  /**
   * 反向证据：对端发来的直接探测事件（`direct_probe_events` 的 `peer` 是发送方）。
   * 本机路径表只有本机视角，拿不到对端选中的路径；信封校验通过只说明反向可达。
   */
  const reverse = useMemo(() => {
    if (!traced) return null
    const events = connectivity.data?.direct_probe_events ?? []
    const inbound = [...events].reverse().find((event) => event.peer === traced && event.verified)
    return inbound ?? null
  }, [connectivity.data, traced])

  const path = result?.path ?? null

  const hops = useMemo(() => {
    if (!path) return []
    const label = (id: string) => labels.get(id) ?? shortHex(id, 6, 6)
    const chain: Array<{ id: string; title: string; detail: string; edge: boolean }> = [
      {
        id: localId ?? 'local',
        title: alias,
        detail: `${path.transport} · 本机`,
        edge: true,
      },
    ]
    if (path.next_hop !== path.peer) {
      chain.push({
        id: path.next_hop,
        title: label(path.next_hop),
        detail: `${path.transport} · 中继首跳`,
        edge: false,
      })
    }
    chain.push({
      id: path.peer,
      title: label(path.peer),
      detail: `${path.transport} · ${formatMicros(path.rtt_us)}`,
      edge: true,
    })
    return chain
  }, [alias, labels, localId, path])

  return (
    <div className="flex flex-col gap-5">
      <form
        onSubmit={(event) => {
          event.preventDefault()
          if (target) setTraced(target)
        }}
        className="flex flex-wrap items-center gap-3"
      >
        <label className="flex items-center gap-3">
          <span className="text-[12.5px] text-[var(--muted-fg)]">从</span>
          <Select value={localId ?? ''} disabled className="w-[200px]">
            <option value={localId ?? ''}>{alias} · 本机</option>
          </Select>
        </label>
        <span aria-hidden className="text-[var(--subtle-fg)]">→</span>
        <label className="flex min-w-0 items-center gap-3">
          <span className="text-[12.5px] text-[var(--muted-fg)]">到</span>
          <Select
            value={target}
            onChange={(event) => setChosen(event.target.value)}
            className="w-[200px]"
          >
            {candidates.length === 0 ? <option value="">没有可追踪的对端</option> : null}
            {candidates.map((candidate) => (
              <option key={candidate.id} value={candidate.id}>
                {candidate.label}
              </option>
            ))}
          </Select>
        </label>
        <Button variant="primary" type="submit" disabled={!target}>
          开始追踪
        </Button>
        {candidates.length === 0 && neighborsFailure === 'ready' ? (
          <span className="text-[12.5px] text-[var(--muted-fg)]">本机没有可追踪的对端。</span>
        ) : neighborsFailure !== 'ready' ? (
          <span className="text-[12.5px] text-[var(--muted-fg)]">
            读不到邻居表，对端只有路径里出现过的节点。
          </span>
        ) : null}
      </form>

      {!result ? (
        <Empty>选择目标并开始追踪，用本机已有路径事实生成结果。</Empty>
      ) : path === null ? (
        <Empty>本机快照中没有到该节点的路径。</Empty>
      ) : (
        <>
          <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-[15px]">
            <span className="font-medium">{KIND_LABEL[path.kind]}</span>
            <Sep />
            <span className="text-[var(--muted-fg)]">{path.transport}</span>
            <Sep />
            <span>RTT {formatMicros(path.rtt_us)}</span>
            <Sep />
            <span className="text-[var(--muted-fg)]">策略来源 {path.rule_origin ?? 'local'}</span>
            <Sep />
            <span className="text-[var(--muted-fg)]">生成 {path.generation}</span>
            <span className="ml-auto text-[12.5px] text-[var(--subtle-fg)]">路径证据来自本机视图</span>
          </div>

          <Section
            title="跳点链"
            icon={<Route size={16} strokeWidth={1.75} />}
            meta={`${hops.length} 跳 · 单程 ${formatMicros(path.rtt_us)}`}
          >
            <div className="flex flex-col md:flex-row md:flex-wrap md:items-center">
              {hops.flatMap((hop, index) => [
                // 只有存在中间跳时才连线；直连只画两个方块。
                index > 0 ? (
                  hops.length > 2 ? (
                    <Connector key={`${hop.id}-link`} label={path.transport} />
                  ) : (
                    <span key={`${hop.id}-gap`} className="h-2 w-0 md:h-0 md:w-3" aria-hidden />
                  )
                ) : null,
                <HopBox key={hop.id} title={hop.title} detail={hop.detail} edge={hop.edge} />,
              ])}
            </div>
          </Section>

          <Section title="判定依据" icon={<ShieldCheck size={16} strokeWidth={1.75} />}>
            <FactRow label="选择原因" labelWidth="140px">
              {choiceReason(result.matches, path)}
            </FactRow>
            <FactRow label="回落原因" labelWidth="140px">
              {path.fallback_reason ?? '无'}
            </FactRow>
            <FactRow label="策略约束" labelWidth="140px">
              {path.route_constraint ?? '无'} / {path.family_constraint}
            </FactRow>
            <FactRow label="传输族" labelWidth="140px">
              {path.outer_family}
            </FactRow>
            {/* 节点口径：路径本身没有丢包字段，因此单独成行并写明范围。 */}
            <FactRow label="节点丢包" labelWidth="140px">
              {nodeLoss === null || nodeDrops === null || nodeDrops.delivered === null
                ? '— 还没有计数'
                : `${(nodeLoss * 100).toFixed(2)}% · 自启动累计 dropped ${nodeDrops.dropped} / delivered ${nodeDrops.delivered}`}
            </FactRow>
          </Section>

          <Section title="反向验证" icon={<Timer size={16} strokeWidth={1.75} />}>
            <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-[15px]">
              {reverse ? (
                <>
                  <span className="text-[var(--muted-fg)]">
                    反向探测 {labels.get(traced ?? '') ?? shortHex(traced ?? '')} → {alias} ·{' '}
                    {reverse.stage} 阶段已通过信封校验
                  </span>
                  {/*
                   * `direct_probe_events.stage` 只记这次探测走到哪一步（round/scope/
                   * transaction/binding/envelope/neighbor_budget/probe/response…），
                   * 不记对端选中的承载，因此不能据此断定方向一致或不一致。
                   */}
                  <span className="ml-auto inline-flex items-center gap-1.5 text-[var(--success-text)]">
                    <Dot tone="success" />有反向探测
                  </span>
                </>
              ) : connectivityFailure !== 'ready' ? (
                <span className="ml-auto inline-flex items-center gap-1.5 text-[var(--muted-fg)]">
                  <Dot tone="idle" />读不到连通性快照，无法判断反向探测
                </span>
              ) : (
                <span className="ml-auto inline-flex items-center gap-1.5 text-[var(--muted-fg)]">
                  <Dot tone="idle" />无反向证据
                </span>
              )}
            </div>
          </Section>

          <p className="text-[12.5px] text-[var(--subtle-fg)]">
            路径租约 {paths.length} · {REFRESH_INTERVALS.paths}
          </p>
        </>
      )}
    </div>
  )
}

function Sep() {
  return (
    <span aria-hidden className="text-[var(--subtle-fg)]">
      ·
    </span>
  )
}

/**
 * 同一对端可以有多条路径。按该路径自己的 `route_constraint` 取策略要求的承载，
 * 再按 RTT 取最小；没有策略约束时直连优先。
 */
function pickPath(matches: readonly PathRecord[]): PathRecord {
  const wanted = (path: PathRecord): PathKind => {
    const constraint = path.route_constraint ?? ''
    if (constraint === 'relay_only') return 'relay'
    if (constraint === 'prefer_relay') return 'relay'
    return 'direct'
  }
  const ranked = [...matches].sort((left, right) => {
    const leftFits = left.kind === wanted(left) ? 0 : 1
    const rightFits = right.kind === wanted(right) ? 0 : 1
    if (leftFits !== rightFits) return leftFits - rightFits
    return (left.rtt_us ?? Number.POSITIVE_INFINITY) - (right.rtt_us ?? Number.POSITIVE_INFINITY)
  })
  return ranked[0] as PathRecord
}

/**
 * 选择原因分两种：策略要求了这一承载（此时不是「更优」），或没有策略约束、
 * 由 RTT 或可用性决定。`formatMicros` 的 `—` 不参与比较。
 */
function choiceReason(matches: readonly PathRecord[], path: PathRecord): string {
  const other = matches.find((candidate) => candidate.kind !== path.kind) ?? null
  const constraint = path.route_constraint ?? ''
  const policyAgrees =
    constraint !== '' &&
    ((path.kind === 'relay' && (constraint === 'relay_only' || constraint === 'prefer_relay')) ||
      (path.kind === 'direct' && constraint === 'direct_only'))

  if (policyAgrees) {
    const picked = `${KIND_LABEL[path.kind]} ${formatMicros(path.rtt_us)}`
    if (!other) return `策略要求${KIND_LABEL[path.kind]} · ${picked}`
    const skipped = `${KIND_LABEL[other.kind]} ${
      other.rtt_us === null ? '无 RTT 记录' : formatMicros(other.rtt_us)
    } 未采用`
    return `策略要求${KIND_LABEL[path.kind]} · ${picked}，${skipped}`
  }

  if (path.kind === 'direct') {
    if (!other) return '本机只有直连路径'
    if (other.rtt_us === null) {
      return `直连 ${formatMicros(path.rtt_us)}，${KIND_LABEL[other.kind]}无 RTT 记录`
    }
    if (path.rtt_us === null) {
      return `直连无可比 RTT，${KIND_LABEL[other.kind]} ${formatMicros(other.rtt_us)}`
    }
    return `直连 ${formatMicros(path.rtt_us)} 优于${KIND_LABEL[other.kind]} ${formatMicros(other.rtt_us)}`
  }

  // 没有策略却选中中继：`pickPath` 只在没有直连路径时如此，因此这里必然是唯一承载。
  return '本机只有中继路径'
}

function HopBox({ title, detail, edge }: { title: string; detail: string; edge?: boolean }) {
  return (
    <div
      className={cn(
        'flex h-14 shrink-0 flex-col justify-center gap-0.5 rounded-[var(--radius-control)] border bg-[var(--panel)] px-3 md:w-[120px]',
        edge ? 'border-[var(--honey)] [border-width:1.5px]' : 'border-[var(--border)]',
      )}
    >
      <span className="truncate text-[15px] font-medium">{title}</span>
      <span className="truncate text-[12.5px] text-[var(--muted-fg)]">{detail}</span>
    </div>
  )
}

/** 窄屏 1px 竖线，宽屏 1px 横线；标签在线上方（窄屏并列）。 */
function Connector({ label }: { label: string }) {
  return (
    <div className="flex items-center gap-2 self-start py-0 pl-0 pr-3 md:w-[112px] md:flex-none md:flex-col md:justify-center md:gap-1 md:self-auto md:px-3 md:py-0">
      <span className="hidden text-[12.5px] text-[var(--subtle-fg)] md:block">{label}</span>
      <span className="h-6 w-px bg-[var(--border)] md:h-px md:w-full" aria-hidden />
      <span className="pb-1 ml-2 text-[12.5px] text-[var(--subtle-fg)] md:hidden">{label}</span>
    </div>
  )
}
