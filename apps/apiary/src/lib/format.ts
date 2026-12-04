/** 网格与格式工具：只做展示，不读取数据源。 */

/** 长十六进制标识符的短码：默认前 6 后 6，中间省略号。NodeId 是 256 位哈希，4+4 只有 32 位可见，节点多时会出现同码。 */
export function shortHex(hex: string | null | undefined, head = 6, tail = 6): string {
  if (!hex) return '—'
  if (hex.length <= head + tail + 1) return hex
  return `${hex.slice(0, head)}…${hex.slice(-tail)}`
}

export function formatBytes(bytes: number | null | undefined, digits = 1): string {
  if (bytes === null || bytes === undefined || !Number.isFinite(bytes)) return '—'
  if (bytes < 1024) return `${Math.round(bytes)} B`
  const units = ['KB', 'MB', 'GB', 'TB']
  let value = bytes / 1024
  let unit = units[0]
  for (let index = 1; index < units.length && value >= 1024; index += 1) {
    value /= 1024
    unit = units[index] ?? unit
  }
  return `${value.toFixed(digits)} ${unit}`
}

export function formatRate(bytesPerSecond: number | null | undefined, digits = 1): string {
  if (bytesPerSecond === null || bytesPerSecond === undefined || !Number.isFinite(bytesPerSecond)) {
    return '—'
  }
  return `${formatBytes(bytesPerSecond, digits)}/s`
}

export function formatMicros(micros: number | null | undefined): string {
  if (micros === null || micros === undefined || !Number.isFinite(micros)) return '—'
  if (micros < 1000) return `${Math.round(micros)} µs`
  const ms = micros / 1000
  if (ms < 1000) return `${ms < 10 ? ms.toFixed(1) : Math.round(ms)} ms`
  return `${(ms / 1000).toFixed(1)} s`
}

export function formatMs(milliseconds: number | null | undefined): string {
  if (milliseconds === null || milliseconds === undefined || !Number.isFinite(milliseconds)) {
    return '—'
  }
  return formatMicros(milliseconds * 1000)
}

export function formatCount(value: number | null | undefined): string {
  if (value === null || value === undefined || !Number.isFinite(value)) return '—'
  if (value >= 1_000_000) return `${(value / 1_000_000).toFixed(2)}M`
  if (value >= 10_000) return `${(value / 1000).toFixed(1)}K`
  return new Intl.NumberFormat('zh-CN').format(value)
}

/** Unix 秒（十进制字符串或数字）→ 本地时间 `YYYY-MM-DD HH:MM`。 */
export function formatUnixSeconds(value: string | number | null | undefined): string {
  if (value === null || value === undefined || value === '') return '—'
  const seconds = typeof value === 'string' ? Number(value) : value
  if (!Number.isFinite(seconds) || seconds <= 0) return '—'
  const date = new Date(seconds * 1000)
  const pad = (part: number) => String(part).padStart(2, '0')
  return `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())} ${pad(
    date.getHours(),
  )}:${pad(date.getMinutes())}`
}

/** 剩余毫秒 → `3 小时 12 分` / `18 s`，未知返回 `—`。 */
export function formatRemaining(milliseconds: number | null | undefined): string {
  if (milliseconds === null || milliseconds === undefined || !Number.isFinite(milliseconds)) {
    return '—'
  }
  if (milliseconds <= 0) return '已过期'
  const totalSeconds = Math.floor(milliseconds / 1000)
  if (totalSeconds < 60) return `${totalSeconds} s`
  const minutes = Math.floor(totalSeconds / 60)
  if (minutes < 60) return `${minutes} 分 ${totalSeconds % 60} s`
  const hours = Math.floor(minutes / 60)
  if (hours < 24) return `${hours} 小时 ${minutes % 60} 分`
  return `${Math.floor(hours / 24)} 天 ${hours % 24} 小时`
}

/** 距上一个刷新时刻的秒数 → `2 秒前`。 */
export function formatSince(timestamp: number | null | undefined, now = Date.now()): string {
  if (!timestamp) return '—'
  const seconds = Math.max(0, Math.round((now - timestamp) / 1000))
  if (seconds < 1) return '刚刚'
  if (seconds < 60) return `${seconds} 秒前`
  const minutes = Math.floor(seconds / 60)
  if (minutes < 60) return `${minutes} 分前`
  return `${Math.floor(minutes / 60)} 小时前`
}

/** 百分位：从非累积直方图桶与上界（微秒）估算。 */
export function percentileFromBuckets(
  buckets: readonly number[],
  boundsUs: readonly number[],
  percentile: number,
): number | null {
  const total = buckets.reduce((sum, count) => sum + count, 0)
  if (total === 0) return null
  const target = total * percentile
  let seen = 0
  let lower = 0
  for (let index = 0; index < buckets.length; index += 1) {
    const count = buckets[index] ?? 0
    const upper = boundsUs[index] ?? lower
    if (seen + count >= target) {
      return count === 0 ? upper : lower + ((upper - lower) * (target - seen)) / count
    }
    seen += count
    lower = upper
  }
  return boundsUs[boundsUs.length - 1] ?? null
}

export function copyToClipboard(text: string): Promise<void> {
  if (navigator.clipboard?.writeText) return navigator.clipboard.writeText(text)
  return Promise.reject(new Error('剪贴板不可用'))
}
