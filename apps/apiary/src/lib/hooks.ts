import { useEffect, useState } from 'react'

/** 每 delayMs 递增的本地时钟，用于倒计时与“最后刷新”文案。 */
export function useNow(intervalMs = 1000): number {
  const [now, setNow] = useState(() => Date.now())

  useEffect(() => {
    const timer = window.setInterval(() => setNow(Date.now()), intervalMs)
    return () => window.clearInterval(timer)
  }, [intervalMs])

  return now
}

/** 剩余毫秒数随本地时钟递减；里程碑以秒为粒度。 */
export function useRemaining(targetMs: number | null | undefined): number | null {
  const now = useNow(1000)
  if (targetMs === null || targetMs === undefined) return null
  return Math.max(0, targetMs - now)
}

export function useMediaQuery(query: string): boolean {
  const [matches, setMatches] = useState(() =>
    typeof window === 'undefined' ? false : window.matchMedia(query).matches,
  )

  useEffect(() => {
    const media = window.matchMedia(query)
    const update = () => setMatches(media.matches)
    update()
    media.addEventListener('change', update)
    return () => media.removeEventListener('change', update)
  }, [query])

  return matches
}
