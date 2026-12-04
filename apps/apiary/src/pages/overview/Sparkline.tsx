import type { TelemetrySample } from '../../api/queries'

/** 72×20 无轴无底色 mini sparkline；采样不足时不画 0 线。 */
export function Sparkline({ samples }: { samples: readonly TelemetrySample[] }) {
  const points: number[] = []
  for (let index = 1; index < samples.length; index += 1) {
    const previous = samples[index - 1]
    const current = samples[index]
    if (!previous || !current) continue
    const seconds = (current.snapshot.monotonic_ms - previous.snapshot.monotonic_ms) / 1000
    if (seconds <= 0) continue
    const sentIndex = current.counterNames.indexOf('bytes_sent_total')
    const receivedIndex = current.counterNames.indexOf('bytes_received_total')
    const before = (previous.snapshot.counters[sentIndex] ?? 0) + (previous.snapshot.counters[receivedIndex] ?? 0)
    const after = (current.snapshot.counters[sentIndex] ?? 0) + (current.snapshot.counters[receivedIndex] ?? 0)
    if (after < before) continue
    points.push((after - before) / seconds)
    if (points.length >= 30) points.shift()
  }

  if (points.length < 2) {
    return <span className="inline-block h-5 w-[72px] text-[12.5px] text-[var(--subtle-fg)]">采样中</span>
  }

  const max = Math.max(...points)
  const min = Math.min(...points)
  const span = max - min || 1
  const width = 72
  const height = 20
  const path = points
    .map((value, index) => {
      const x = (index / (points.length - 1)) * width
      const y = height - 2 - ((value - min) / span) * (height - 4)
      return `${index === 0 ? 'M' : 'L'} ${x.toFixed(2)} ${y.toFixed(2)}`
    })
    .join(' ')

  return (
    <svg width={width} height={height} viewBox={`0 0 ${width} ${height}`} aria-hidden>
      <path d={path} fill="none" stroke="var(--data-1)" strokeWidth={1.5} />
    </svg>
  )
}
