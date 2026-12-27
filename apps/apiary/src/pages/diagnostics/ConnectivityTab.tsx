import { useMemo, useState } from 'react'
import { ArrowLeftRight, Compass, Radio, RefreshCw } from 'lucide-react'
import { useMutation } from '@tanstack/react-query'
import { api } from '../../api/client'
import { useConnectivity, useTelemetry } from '../../api/queries'
import type { DirectProbeEvent, PunchStatus } from '../../api/types'
import { formatRemaining, shortHex } from '../../lib/format'
import { useNow } from '../../lib/hooks'
import { Button } from '../../shell/controls'
import { Empty, FactRow, Section } from '../../shell/primitives'
import { cn } from '../../lib/cn'
import { failureOf } from '../../lib/query'
import { QueryFallback } from '../../shell/queryState'

/**
 * 连通性四段：STUN / 映射 / DHT / 打洞。
 *
 * 全部数值来自 `connectivity.status`。节点时间轴是单调毫秒（`now`），因此
 * 租约与事件年龄用同一来源的 `observability.statistics.snapshot.monotonic_ms`
 * 对齐；没有该快照时只显示授予值，不猜「现在」。
 */
export function ConnectivityTab() {
  const connectivity = useConnectivity()
  const telemetry = useTelemetry(5_000)
  const [rotateQueued, setRotateQueued] = useState(false)
  const rotate = useMutation({
    mutationFn: api.rotateDhtSecret,
    onSuccess: () => setRotateQueued(true),
  })
  const now = useNow(1000)

  /** 节点自己的单调毫秒；只用最近一次统计快照 + 本地经过时间推进。 */
  const nodeNow = useMemo(() => {
    const snapshot = telemetry.data?.snapshot
    if (!snapshot) return null
    const receivedAt = telemetry.dataUpdatedAt || now
    return snapshot.monotonic_ms + Math.max(0, now - receivedAt)
  }, [now, telemetry.data, telemetry.dataUpdatedAt])

  const status = connectivity.data
  // 读不到时不能永远停在「读取中」，也不能画四段空表。
  const failure = failureOf(connectivity)
  if (failure !== 'ready' || !status) {
    return (
      <QueryFallback
        failure={failure === 'ready' ? 'error' : failure}
        error={connectivity.error}
        capability="MANAGE_PEERING"
        loading="读取本机连通性快照…"
      />
    )
  }

  const dht = status.dht
  const mapping = status.mapping
  const stun = status.stun

  return (
    <>
      <Section title="STUN" icon={<Radio size={16} strokeWidth={1.75} />} meta="记录不含 RTT">
        {stun.length === 0 ? (
          <Empty>没有 STUN 反射观测；配置服务器后才产生事实。</Empty>
        ) : (
          <div className="flex flex-col">
            <div className="hidden items-center gap-4 border-b border-[var(--border)] pb-1 text-[12.5px] text-[var(--muted-fg)] md:flex">
              <span className="min-w-0 flex-1">服务器</span>
              <span className="w-[200px] shrink-0">反射地址</span>
              <span className="w-[104px] shrink-0">延迟</span>
              <span className="w-[104px] shrink-0 text-right">观测</span>
            </div>
            {stun.map((observation) => (
              <div
                key={`${observation.socket}-${observation.server}`}
                className="flex flex-col gap-0.5 border-b border-[var(--border)] py-2 last:border-b-0 md:min-h-10 md:flex-row md:items-center md:gap-4 md:border-b-0 md:py-1"
              >
                <span className="flex min-w-0 flex-1 items-baseline gap-2">
                  <span className="text-[12.5px] text-[var(--muted-fg)] md:hidden">服务器</span>
                  <span className="min-w-0 truncate font-mono text-[15px]">{observation.server}</span>
                </span>
                <span className="flex min-w-0 items-baseline gap-2 md:w-[200px] md:shrink-0">
                  <span className="text-[12.5px] text-[var(--muted-fg)] md:hidden">反射</span>
                  <span className="min-w-0 truncate font-mono text-[15px]">{observation.external}</span>
                </span>
                <span className="flex items-baseline gap-2 text-[12.5px] text-[var(--muted-fg)] md:contents">
                  <span className="md:hidden">延迟</span>
                  <span className="md:w-[104px] md:shrink-0 md:text-[var(--muted-fg)]">—</span>
                  <span className="md:hidden">· 观测</span>
                  <span className="md:w-[104px] md:shrink-0 md:text-right">
                    {nodeNow === null
                      ? '时刻未知'
                      : `${Math.max(0, Math.round((nodeNow - observation.observed_at) / 1000))} s 前`}
                  </span>
                </span>
              </div>
            ))}
          </div>
        )}
      </Section>

      <Section title="映射" icon={<Compass size={16} strokeWidth={1.75} />}>
        {mapping ? (
          <>
            <FactRow label="协议">
              {/* 后端只给出绑定地址，不单独回报协议；地址族就是这条 Mesh UDP socket 的族。 */}
              {mapping.local.split(':').length > 2 ? 'udp6' : 'udp4'}
            </FactRow>
            <FactRow label="外部地址" mono>
              {mapping.external}
            </FactRow>
            <FactRow label="租约剩余">
              {leaseText(mapping.expires_at, mapping.observed_at, nodeNow)}
            </FactRow>
          </>
        ) : (
          <Empty>没有端口映射观测；开启映射后出现事实。</Empty>
        )}
      </Section>

      <Section
        title="DHT"
        icon={<ArrowLeftRight size={16} strokeWidth={1.75} />}
        actions={
          <Button
            variant="secondary"
            size="sm"
            icon={<RefreshCw size={16} strokeWidth={1.75} />}
            disabled={!dht.enabled || rotate.isPending || rotateQueued}
            onClick={() => rotate.mutate()}
          >
            {rotateQueued ? '已排队' : rotate.isPending ? '请求中…' : '立即轮换'}
          </Button>
        }
      >
        {dht.enabled ? (
          <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-[15px]">
            <span>mainline</span>
            {dht.partial ? <span className="text-[var(--warning-text)]">部分可用</span> : null}
            <span>候选 {dht.hints_count ?? '—'}</span>
            {(['ipv4', 'ipv6'] as const).map((key) => {
              const family = dht[key]
              if (!family) return null
              return (
                <div key={key} className="order-last w-full break-all text-[13px] text-[var(--muted-fg)]">
                  <strong>{key === 'ipv4' ? 'IPv4' : 'IPv6'} · {family.state}</strong>
                  {' '}来源 {family.source ?? '—'} · 监听 {family.local ?? '—'} · 代次 {family.generation}
                  {' '}· 重试(ms) {family.retry_ms ?? '—'} · {family.querying ? '查询中' : '查询序号 ' + family.sequence}
                  {' '}· 候选 {family.hints_count} · 查询错误 {family.error ?? '—'}
                  <div>公告尝试 {family.last_attempt ?? '—'} · 已发布 {family.last_published ?? '—'}
                    {' '}· 公告错误 {family.announce_error ?? '—'} · 重试(ms) {family.announce_retry_ms ?? '—'}
                    {' '}· 许可剩余(ms) {family.permit_ms ?? '—'}</div>
                </div>
              )
            })}
            <span className="text-[var(--muted-fg)]">密钥代次 {dht.generation ?? '—'}</span>
            <span className="text-[var(--subtle-fg)]" aria-hidden>·</span>
            {rotateQueued ? (
              <span className="text-[var(--warning-text)]">密钥轮换待执行</span>
            ) : (
              <span className="text-[var(--muted-fg)]">
                {rotate.isPending ? '轮换请求中' : '未请求轮换'}
              </span>
            )}
            <span className="text-[var(--subtle-fg)]" aria-hidden>·</span>
            {dht.announce_enabled ? (
              <span className="text-[var(--muted-fg)]">公告开启</span>
            ) : (
              <span className="text-[var(--warning-text)]">公告关闭</span>
            )}
            {dht.last_error ? (
              <span className="text-[var(--destructive-text)]">最近错误 {dht.last_error}</span>
            ) : null}
            {rotate.isError ? (
              <span className="text-[var(--destructive-text)]">{rotate.error.message}</span>
            ) : null}
          </div>
        ) : (
          <span className="text-[15px] text-[var(--muted-fg)]">
            DHT 未启用{dht.feature_available === false ? '，本机构建没有 connectivity-dht' : ''}
          </span>
        )}
      </Section>

      <Section
        title="打洞"
        icon={<ArrowLeftRight size={16} strokeWidth={1.75} />}
        meta="自治探针 5s"
      >
        {status.direct_probe_events.length === 0 && status.punch.length === 0 ? (
          <Empty>本机没有事件通道：没有直接探测事件，也没有打洞事务。</Empty>
        ) : (
          <div className="flex flex-col">
            {status.direct_probe_events
              .slice(-4)
              .map((event) => (
                <ProbeRow
                  key={`${event.peer}-${event.message_id}-${event.stage}`}
                  event={event}
                  nodeNow={nodeNow}
                />
              ))}
            {status.direct_probe_events.length === 0
              ? status.punch
                  .slice(0, 4)
                  .map((round) => (
                    <RoundRow
                      key={`${round.peer}-${round.transaction}`}
                      round={round}
                      nodeNow={nodeNow}
                    />
                  ))
              : null}
            {status.punch_announcement_rejections > 0 ? (
              <div className="flex min-h-10 items-center gap-4 py-1 text-[15px]">
                <span className="w-[88px] shrink-0 font-mono text-[12.5px] text-[var(--subtle-fg)]">
                  —
                </span>
                <span className="text-[var(--destructive-text)]">
                  公告被拒 {status.punch_announcement_rejections} 次
                </span>
              </div>
            ) : null}
          </div>
        )}
      </Section>

    </>
  )
}

/** 时间列：节点单调时钟的年龄；缺统计快照时不编造时刻。 */
function ProbeRow({ event, nodeNow }: { event: DirectProbeEvent; nodeNow: number | null }) {
  const failed = event.error !== null || !event.verified
  const age = nodeNow === null ? null : Math.max(0, Math.round((nodeNow - event.at_ms) / 1000))
  return (
    <div
      className={cn(
        'flex min-h-10 items-start gap-3 py-1 text-[15px] md:items-center md:gap-4',
        failed ? 'text-[var(--destructive-text)]' : 'text-[var(--fg)]',
      )}
    >
      <span className="w-[64px] shrink-0 pt-0.5 font-mono text-[12.5px] text-[var(--subtle-fg)] md:w-[88px] md:pt-0">
        {age === null ? '—' : age < 60 ? `${age} s 前` : `${Math.floor(age / 60)} 分前`}
      </span>
      <span className="min-w-0 flex-1 break-words">
        向 {shortHex(event.peer, 6, 6)} 直接探测 · {event.stage}
        {event.verified ? null : <span className="ml-2">未通过信封校验</span>}
        {event.error ? <span className="ml-2 font-mono text-[12.5px]">{event.error}</span> : null}
      </span>
    </div>
  )
}

function RoundRow({ round, nodeNow }: { round: PunchStatus; nodeNow: number | null }) {
  const failed = round.state === 'backoff' && round.reason !== 'none'
  const left = nodeNow === null ? null : Math.round((round.deadline_ms - nodeNow) / 1000)
  return (
    <div
      className={cn(
        'flex min-h-10 items-start gap-3 py-1 text-[15px] md:items-center md:gap-4',
        failed ? 'text-[var(--destructive-text)]' : 'text-[var(--fg)]',
      )}
    >
      <span className="w-[64px] shrink-0 pt-0.5 font-mono text-[12.5px] text-[var(--subtle-fg)] md:w-[88px] md:pt-0">
        {left === null ? '—' : left >= 0 ? `${left} s` : `超时 ${-left} s`}
      </span>
      <span className="min-w-0 flex-1 break-words">
        {shortHex(round.peer, 6, 6)} · {round.state}
        {round.reason === 'none' ? null : <span className="ml-2 font-mono text-[12.5px]">{round.reason}</span>}
        <span className="ml-2 text-[12.5px] text-[var(--muted-fg)]">
          sent {round.sent} · recv {round.received}
        </span>
      </span>
    </div>
  )
}

/** 租约：有节点时钟时本地每秒递减；只有授予值可用时如实显示，不伪装剩余。 */
function leaseText(expiresAt: number, observedAt: number, nodeNow: number | null): string {
  if (nodeNow === null) {
    return `授予值 ${formatRemaining(expiresAt - observedAt)}`
  }
  return formatRemaining(expiresAt - nodeNow)
}
