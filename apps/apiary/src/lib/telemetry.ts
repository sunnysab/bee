import type { StatisticsSnapshot, StatisticsView } from '../api/types'
import type { TelemetrySample } from '../api/queries'

/** 计数器在快照数组中的下标；名字由后端在同一响应里给出。 */
export function counterIndex(view: StatisticsView | undefined, name: string): number {
  if (!view) return -1
  return view.counter_names.indexOf(name)
}

export function counterValue(view: StatisticsView | undefined, name: string): number | null {
  const index = counterIndex(view, name)
  if (index < 0) return null
  return view?.snapshot.counters[index] ?? null
}

export function counterTotal(
  view: StatisticsView | undefined,
  names: readonly string[],
): number | null {
  if (!view) return null
  let total = 0
  let found = false
  for (const name of names) {
    const value = counterValue(view, name)
    if (value !== null) {
      total += value
      found = true
    }
  }
  return found ? total : null
}

/** 相邻两次快照的字节速率；计数回退视为重置，该点记 null。 */
export function byteRateSeries(
  samples: readonly TelemetrySample[],
  names: readonly string[],
): Array<{ at: number; value: number | null }> {
  const points: Array<{ at: number; value: number | null }> = []
  for (let index = 1; index < samples.length; index += 1) {
    const previous = samples[index - 1]
    const current = samples[index]
    if (!previous || !current) continue
    const seconds = (current.snapshot.monotonic_ms - previous.snapshot.monotonic_ms) / 1000
    let before = 0
    let after = 0
    let found = false
    for (const name of names) {
      const position = current.counterNames.indexOf(name)
      if (position < 0) continue
      const a = previous.snapshot.counters[position]
      const b = current.snapshot.counters[position]
      if (a === undefined || b === undefined) continue
      before += a
      after += b
      found = true
    }
    if (!found || seconds <= 0 || after < before) {
      points.push({ at: current.receivedAt, value: null })
      continue
    }
    points.push({ at: current.receivedAt, value: (after - before) / seconds })
  }
  return points
}

export function histogramPercentile(
  snapshot: StatisticsSnapshot | undefined,
  histogramIndex: number,
  boundsUs: readonly number[],
  percentile: number,
): number | null {
  const histogram = snapshot?.histograms[histogramIndex]
  if (!histogram) return null
  const total = histogram.buckets.reduce((sum, count) => sum + count, 0)
  if (total === 0) return null
  const target = total * percentile
  let seen = 0
  let lower = 0
  for (let index = 0; index < histogram.buckets.length; index += 1) {
    const count = histogram.buckets[index] ?? 0
    const upper = boundsUs[index] ?? lower
    if (seen + count >= target) {
      return count === 0 ? upper : lower + ((upper - lower) * (target - seen)) / count
    }
    seen += count
    lower = upper
  }
  return boundsUs[boundsUs.length - 1] ?? null
}

/**
 * 节点丢包率 = drops /（delivered + drops）。
 *
 * 缺失 `delivered_packets_total` 时返回 `null`：没有分母就算不出比例，
 * 把缺失当 0 会得到 100%，那会让运维以为节点全丢包。没有流量同样返回 `null`。
 * `drops` 是 `DropReason` 九个互斥原因的计数，求和即全节点丢包总数。
 */
export function dropRatio(view: StatisticsView | undefined): number | null {
  if (!view) return null
  const delivered = counterValue(view, 'delivered_packets_total')
  if (delivered === null) return null
  const drops = view.snapshot.drops.reduce((sum, value) => sum + value, 0)
  const total = drops + delivered
  return total === 0 ? null : drops / total
}
