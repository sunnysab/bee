interface QueryCache {
  cancelQueries: () => Promise<unknown>
  clear: () => void
}

let active: Readonly<{ id: string | null; generation: number }> = { id: null, generation: 0 }

export function currentUpstream() {
  return active
}

/** Cancel pending observers before dropping cached data and changing the RPC target. */
export function activateUpstream(id: string | null, cache: QueryCache): boolean {
  if (id === active.id) return false
  void cache.cancelQueries()
  cache.clear()
  active = { id, generation: active.generation + 1 }
  return true
}

export function selectUpstream(upstreams: readonly { id: string; enabled: boolean }[], id: string, cache: QueryCache): boolean {
  return upstreams.some((upstream) => upstream.id === id && upstream.enabled) && activateUpstream(id, cache)
}

export function enabledUpstreams<T extends { enabled: boolean }>(upstreams: readonly T[]): T[] {
  return upstreams.filter((upstream) => upstream.enabled)
}

export function canSwitchUpstream(upstreams: readonly { enabled: boolean }[]): boolean {
  let count = 0
  for (const upstream of upstreams) {
    if (upstream.enabled && ++count > 1) return true
  }
  return false
}
