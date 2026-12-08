import { Activity, ChartLine, Download, Gauge } from 'lucide-react'
import { useMemo, useState } from 'react'
import {
  Area,
  AreaChart,
  CartesianGrid,
  Line,
  LineChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts'
import type { TelemetryQuery } from '../../api/queries'
import { useNodeStatus } from '../../state/connection'
import { downloadJson } from '../../lib/download'
import { formatCount, formatMicros, formatRate } from '../../lib/format'
import { useNow } from '../../lib/hooks'
import { cn } from '../../lib/cn'
import { Button } from '../../shell/controls'
import {
  BarRow,
  Empty,
  PageHeader,
  Section,
} from '../../shell/primitives'
import { byteRateSeries, histogramPercentile } from '../../lib/telemetry'
import { failureOf } from '../../lib/query'
import { QueryFallback, ReadGate } from '../../shell/queryState'
const COUNTER_LABELS: Record<string, string> = {
  packets_sent_total: '发送数据包',
  bytes_sent_total: '发送字节',
  packets_received_total: '接收数据包',
  bytes_received_total: '接收字节',
  tcp_enqueued_total: 'TCP 排队数据包',
  tcp_enqueued_bytes_total: 'TCP 排队字节',
  delivered_packets_total: '已交付数据包',
  delivered_bytes_total: '已交付字节',
  forwarded_packets_total: '转发数据包',
  path_quality_moves_total: '路径质量变化',
  config_submit_accepted_total: '已接受配置提交',
  config_submit_rejected_total: '已拒绝配置提交',
}


const RANGES = [
  { value: '1h', label: '1h', ms: 3600_000 },
  { value: '6h', label: '6h', ms: 6 * 3600_000 },
  { value: '24h', label: '24h', ms: 24 * 3600_000 },
] as const

type Range = (typeof RANGES)[number]['value']

/** 观测：速率口径为主，累计为辅；历史由本页轮询累积，无数据不画 0 线。 */
export function ObservabilityPage({ telemetry }: { telemetry: TelemetryQuery }) {
  const node = useNodeStatus()
  const [range, setRange] = useState<Range>('1h')
  const now = useNow(1000)

  const rangeMs = RANGES.find((item) => item.value === range)?.ms ?? 3600_000
  const samples = telemetry.samples.filter(
    (sample) => now - sample.receivedAt <= Math.max(rangeMs, 3600_000),
  )

  const rateSeries = useMemo(
    () => byteRateSeries(samples, ['bytes_sent_total', 'bytes_received_total']),
    [samples],
  )

  const chartData = useMemo(() => {
    const sentSeries = byteRateSeries(samples, ['bytes_sent_total'])
    const receivedSeries = byteRateSeries(samples, ['bytes_received_total'])
    return sentSeries.map((point, index) => ({
      at: point.at,
      sent: point.value,
      received: receivedSeries[index]?.value ?? null,
    }))
  }, [samples])

  const latencyData = useMemo(() => {
    const bounds = telemetry.data?.histogram_bounds_us ?? []
    return samples.map((sample) => ({
      at: sample.receivedAt,
      p50: histogramPercentile(sample.snapshot, 0, bounds, 0.5),
      p95: histogramPercentile(sample.snapshot, 0, bounds, 0.95),
      p99: histogramPercentile(sample.snapshot, 0, bounds, 0.99),
    }))
  }, [samples, telemetry.data])

  const latest = samples[samples.length - 1]
  const latestRate = rateSeries[rateSeries.length - 1]?.value ?? null

  const counters = useMemo(() => {
    if (!latest) return []
    return latest.counterNames.map((name, index) => {
      const total = latest.snapshot.counters[index] ?? 0
      let rate: number | null = null
      const previous = samples[samples.length - 2]
      if (previous) {
        const before = previous.snapshot.counters[index] ?? 0
        const seconds = (latest.snapshot.monotonic_ms - previous.snapshot.monotonic_ms) / 1000
        rate = seconds > 0 && total >= before ? (total - before) / seconds : null
      }
      return { name, total, rate }
    })
  }, [latest, samples])

  const histogram = latest?.snapshot.histograms[0]
  const bounds = telemetry.data?.histogram_bounds_us ?? []
  const buckets = histogram?.buckets ?? []
  const bucketLabels = buckets.map((_, index) => {
    const lower = index === 0 ? 0 : (bounds[index - 1] ?? 0)
    const upper = bounds[index]
    if (upper === undefined) return `> ${formatMicros(lower)}`
    return `${formatMicros(lower)}–${formatMicros(upper)}`
  })
  const maxBucket = Math.max(1, ...buckets)
  const telemetryFailure = failureOf(telemetry)

  return (
    <>
      <PageHeader
        title="趋势"
        actions={
          <>
            <div className="flex items-center gap-3">
              {RANGES.map((item) => (
                <button
                  key={item.value}
                  type="button"
                  onClick={() => setRange(item.value)}
                  className={cn(
                    'relative -mb-px border-b pb-1 transition-colors',
                    range === item.value
                      ? 'border-[var(--honey)] font-semibold text-[var(--fg)]'
                      : 'border-transparent text-[var(--muted-fg)] hover:text-[var(--fg)]',
                  )}
                >
                  {item.label}
                </button>
              ))}
            </div>
            <Button
              variant="secondary"
              size="sm"
              icon={<Download size={16} strokeWidth={1.75} />}
              onClick={() =>
                downloadJson('apiary-observability.json', {
                  exported_at: new Date().toISOString(),
                  statistics: telemetry.data ?? null,
                  samples: samples.map((sample) => ({
                    at: sample.receivedAt,
                    snapshot: sample.snapshot,
                  })),
                })
              }
            >
              导出
            </Button>
          </>
        }
      />

      <ReadGate query={node} method="observability.statistics" loading="读取本机遥测视图…">
        <>

          <Section title="吞吐" icon={<Gauge size={16} strokeWidth={1.75} />} actions={<span className="font-mono">{latestRate === null ? '—' : formatRate(latestRate)}</span>}>
            {chartData.length < 2 ? (
              <div className="flex h-[180px] items-center justify-center text-[var(--muted-fg)]">
                暂无数据
              </div>
            ) : (
              <div className="h-[180px] w-full">
                <ResponsiveContainer width="100%" height="100%">
                  <AreaChart data={chartData} margin={{ top: 4, right: 0, bottom: 0, left: 0 }}>
                    <CartesianGrid vertical={false} stroke="var(--border)" strokeDasharray="0" />
                    <XAxis dataKey="at" hide />
                    <YAxis hide domain={[0, 'auto']} />
                    <Tooltip
                      contentStyle={{
                        background: 'var(--panel)',
                        border: '1px solid var(--border)',
                        borderRadius: 8,
                        fontSize: 12,
                        boxShadow: 'var(--overlay-shadow)',
                      }}
                      labelFormatter={(value) => new Date(Number(value)).toLocaleTimeString('zh-CN')}
                      formatter={(value, name) => [
                        formatRate(Number(value)),
                        name === 'sent' ? '发送' : '接收',
                      ]}
                    />
                    <Area
                      type="monotone"
                      dataKey="sent"
                      stroke="var(--data-1)"
                      strokeWidth={1.5}
                      fill="var(--data-1)"
                      fillOpacity={0.12}
                      isAnimationActive={false}
                      connectNulls={false}
                      dot={false}
                    />
                    <Line
                      type="monotone"
                      dataKey="received"
                      stroke="var(--data-2)"
                      strokeWidth={1.5}
                      isAnimationActive={false}
                      connectNulls={false}
                      dot={false}
                    />
                  </AreaChart>
                </ResponsiveContainer>
              </div>
            )}
          </Section>

          <Section
            title="延迟"
            icon={<Gauge size={16} strokeWidth={1.75} />}
            meta={
              <span className="flex items-center gap-3">
                <LegendValue color="var(--data-1)" label="p50" value={latencyData.slice(-1)[0]?.p50} />
                <LegendValue color="var(--data-2)" label="p95" value={latencyData.slice(-1)[0]?.p95} />
                <LegendValue color="var(--muted-fg)" label="p99" value={latencyData.slice(-1)[0]?.p99} />
              </span>
            }
          >
            {latencyData.length < 2 ? (
              <div className="flex h-[120px] items-center justify-center text-[var(--muted-fg)]">
                暂无数据
              </div>
            ) : (
              <div className="h-[120px] w-full">
                <ResponsiveContainer width="100%" height="100%">
                  <LineChart data={latencyData} margin={{ top: 4, right: 0, bottom: 0, left: 0 }}>
                    <XAxis dataKey="at" hide />
                    <YAxis hide domain={[0, 'auto']} />
                    <Line type="monotone" dataKey="p50" stroke="var(--data-1)" strokeWidth={1.5} dot={false} isAnimationActive={false} connectNulls={false} />
                    <Line type="monotone" dataKey="p95" stroke="var(--data-2)" strokeWidth={1.5} dot={false} isAnimationActive={false} connectNulls={false} />
                    <Line type="monotone" dataKey="p99" stroke="var(--muted-fg)" strokeWidth={1.5} dot={false} isAnimationActive={false} connectNulls={false} />
                  </LineChart>
                </ResponsiveContainer>
              </div>
            )}
          </Section>

          <Section
            title="计数器"
            icon={<Activity size={16} strokeWidth={1.75} />}
          >
            {telemetryFailure !== 'ready' ? (
              <QueryFallback
                failure={telemetryFailure}
                error={telemetry.error}
                capability="DELEGATE_ADMIN"
                loading="读取遥测快照…"
              />
            ) : counters.length === 0 ? (
              <Empty>尚未读到遥测快照。</Empty>
            ) : (
              <div className="grid grid-cols-1 gap-x-8 md:grid-cols-2">
                {counters.filter((counter) => COUNTER_LABELS[counter.name]).map((counter) => (
                  <div
                    key={counter.name}
                    className="flex min-h-6 items-center gap-3"
                  >
                    <span className="min-w-0 flex-1 truncate font-mono text-[12.5px] text-[var(--muted-fg)]">
                      {COUNTER_LABELS[counter.name]}
                    </span>
                    <span className="shrink-0 tabular-nums">
                      {formatCount(counter.total)}
                    </span>
                    <span className="w-20 shrink-0 text-right text-[12.5px] tabular-nums text-[var(--muted-fg)]">
                      {counter.rate === null ? '—' : `${formatCount(counter.rate)}/s`}
                    </span>
                  </div>
                ))}
              </div>
            )}
          </Section>

          <Section title="RTT 分布" icon={<ChartLine size={16} strokeWidth={1.75} />}>
            {buckets.length === 0 ? (
              <Empty>尚无 RTT 采样。</Empty>
            ) : (
              <div className="flex flex-col gap-0.5">
                {buckets.slice(0, 8).map((count, index) => (
                  <BarRow
                    key={bucketLabels[index] ?? index}
                    label={bucketLabels[index] ?? `#${index}`}
                    value={count}
                    max={maxBucket}
                  />
                ))}
              </div>
            )}
          </Section>

        </>
      </ReadGate>
    </>
  )
}

function LegendValue({
  color,
  label,
  value,
}: {
  color: string
  label: string
  value: number | null | undefined
}) {
  return (
    <span className="flex items-center gap-1.5 text-[12.5px] text-[var(--muted-fg)]">
      <span className="size-2" style={{ background: color }} aria-hidden />
      {label} {value === null || value === undefined ? '—' : formatMicros(value)}
    </span>
  )
}
