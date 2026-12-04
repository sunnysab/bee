import type { PathRecord, TopologyItem } from '../../api/types'

export interface TopoNode {
  id: string
  label: string
  sublabel: string
  kind: 'local' | 'direct' | 'relay' | 'remote'
  x: number
  y: number
}

export interface TopoEdge {
  id: string
  source: string
  target: string
  kind: 'direct' | 'relay'
}

export interface TopoGraph {
  nodes: TopoNode[]
  edges: TopoEdge[]
  width: number
  height: number
  nodeWidth: number
  nodeHeight: number
}

interface LayoutOptions {
  items: readonly TopologyItem[]
  paths: readonly PathRecord[]
  localId: string | null
  localLabel: string
  localSublabel: string
  width: number
  height: number
  nodeWidth: number
  nodeHeight: number
  mode?: 'layered' | 'radial'
  /**
   * 窄屏网格：本机占顶行，对端按该列数向下排，坐标即容器像素。
   * 概览缩略用三列更紧凑，完整拓扑两列更松。
   */
  narrowColumns?: number | undefined
  /** 网格最多铺多少个对端；缩略图只放得下前几行，其余靠标题里的计数说明。 */
  narrowLimit?: number | undefined
}

function round(value: number): number {
  return Math.round(value * 10) / 10
}

function place(count: number, index: number, from: number, to: number): number {
  if (count <= 1) return (from + to) / 2
  return from + ((to - from) * index) / (count - 1)
}

/** 以本机为中心的确定性分层布局：直连在左、中继在上方、远端在下方。 */
export function buildTopologyGraph(options: LayoutOptions): TopoGraph {
  const { items, paths, localId, localLabel, localSublabel, width, height } = options
  const { nodeWidth, nodeHeight } = options
  const nodeIds = items
    .filter((item): item is Extract<TopologyItem, { kind: 'node' }> => item.kind === 'node')
    .map((item) => item.node)
  const routes = items.filter(
    (item): item is Extract<TopologyItem, { kind: 'route' }> => item.kind === 'route',
  )
  const links = items.filter(
    (item): item is Extract<TopologyItem, { kind: 'link' }> => item.kind === 'link',
  )

  if (!localId) return { nodes: [], edges: [], width, height, nodeWidth, nodeHeight }

  const minRtt = new Map<string, number>()
  for (const path of paths) {
    if (path.rtt_us === null) continue
    const current = minRtt.get(path.peer)
    if (current === undefined || path.rtt_us < current) minRtt.set(path.peer, path.rtt_us)
  }

  const peers = new Set<string>()
  for (const id of nodeIds) if (id !== localId) peers.add(id)
  for (const route of routes) {
    if (route.peer !== localId) peers.add(route.peer)
    if (route.next !== localId) peers.add(route.next)
  }
  for (const link of links) {
    if (link.a !== localId) peers.add(link.a)
    if (link.b !== localId) peers.add(link.b)
  }

  const nextByPeer = new Map<string, string>()
  for (const route of routes) nextByPeer.set(route.peer, route.next)
  const relayFlag = new Map<string, boolean>()
  for (const item of items) {
    if (item.kind === 'node') relayFlag.set(item.node, item.relay)
  }

  const directPeers: string[] = []
  const upperPeers: string[] = []
  const lowerPeers: string[] = []
  const ordered = [...peers].sort()
  for (const peer of ordered) {
    if (nextByPeer.has(peer) && nextByPeer.get(peer) === peer) {
      directPeers.push(peer)
      continue
    }
    if (relayFlag.get(peer) === true) upperPeers.push(peer)
    else lowerPeers.push(peer)
  }

  const nodes: TopoNode[] = []
  const radial = options.mode === 'radial'
  const localX = radial ? width * 0.5 : width * 0.34
  const localY = height * 0.5
  nodes.push({
    id: localId,
    label: localLabel,
    sublabel: localSublabel,
    kind: 'local',
    x: round(localX - nodeWidth / 2),
    y: round(localY - nodeHeight / 2),
  })

  if (radial) {
    const radiusX = width * 0.4
    const radiusY = height * 0.4
    ordered.forEach((peer, index) => {
      const angle = (Math.PI * 2 * index) / Math.max(ordered.length, 1) - Math.PI / 2
      const next = nextByPeer.get(peer)
      const kind: TopoNode['kind'] =
        next === peer ? 'direct' : relayFlag.get(peer) === true ? 'relay' : 'remote'
      nodes.push({
        id: peer,
        label: labelOf(peer),
        sublabel: `${kind} ${rttLabel(minRtt.get(peer))}`,
        kind,
        x: round(localX + Math.cos(angle) * radiusX - nodeWidth / 2),
        y: round(localY + Math.sin(angle) * radiusY - nodeHeight / 2),
      })
    })
    const radialEdges: TopoEdge[] = []
    for (const peer of ordered) {
      const next = nextByPeer.get(peer)
      const kind: TopoEdge['kind'] = next === undefined || next === peer ? 'direct' : 'relay'
      radialEdges.push({ id: `${localId}-${peer}`, source: localId, target: peer, kind })
    }
    return {
      nodes,
      edges: radialEdges,
      width,
      height,
      nodeWidth,
      nodeHeight,
    }
  }

  const columns = options.narrowColumns
  if (columns) {
    /* 本机占顶行，对端按列数往下铺；坐标就是容器像素，无需整体缩放。 */
    const visible = options.narrowLimit ? ordered.slice(0, options.narrowLimit) : ordered
    const gapX = (width - nodeWidth * columns) / columns
    const cellY = nodeHeight + 14
    nodes[0] = { ...nodes[0]!, x: round((width - nodeWidth) / 2), y: 0 }
    visible.forEach((peer, index) => {
      const next = nextByPeer.get(peer)
      const kind: TopoNode['kind'] =
        next === peer ? 'direct' : relayFlag.get(peer) === true ? 'relay' : 'remote'
      nodes.push({
        id: peer,
        label: labelOf(peer),
        sublabel: `${kind} ${rttLabel(minRtt.get(peer))}`,
        kind,
        x: round(gapX / 2 + (index % columns) * (nodeWidth + gapX)),
        y: round(nodeHeight + 28 + Math.floor(index / columns) * cellY),
      })
    })
    const rows = Math.ceil(visible.length / columns)
    const gridEdges: TopoEdge[] = visible.map((peer) => {
      const next = nextByPeer.get(peer)
      const kind: TopoEdge['kind'] =
        next === undefined || next === peer ? 'direct' : 'relay'
      return { id: `${localId}-${peer}`, source: localId, target: peer, kind }
    })
    return {
      nodes,
      edges: gridEdges,
      width,
      height: nodeHeight * 2 + 28 + rows * cellY,
      nodeWidth,
      nodeHeight,
    }
  }

  directPeers.forEach((peer, index) => {
    nodes.push({
      id: peer,
      label: labelOf(peer),
      sublabel: `direct ${rttLabel(minRtt.get(peer))}`,
      kind: 'direct',
      x: round(width * 0.03 - nodeWidth / 2 + nodeWidth / 2),
      y: round(place(directPeers.length, index, height * 0.14, height * 0.86) - nodeHeight / 2),
    })
  })

  const placeRow = (list: string[], y: number, kind: 'relay' | 'remote') => {
    list.forEach((peer, index) => {
      nodes.push({
        id: peer,
        label: labelOf(peer),
        sublabel: `${kind} ${rttLabel(minRtt.get(peer))}`,
        kind,
        x: round(place(list.length, index, width * 0.42, width * 0.97) - nodeWidth / 2),
        y: round(y - nodeHeight / 2),
      })
    })
  }
  placeRow(upperPeers, height * 0.12, 'relay')
  placeRow(lowerPeers, height * 0.88, 'remote')

  const edges: TopoEdge[] = []
  const seen = new Set<string>()
  const addEdge = (target: string) => {
    if (target === localId || seen.has(target)) return
    seen.add(target)
    const next = nextByPeer.get(target)
    const kind: TopoEdge['kind'] = next === undefined || next === target ? 'direct' : 'relay'
    edges.push({ id: `${localId}-${target}`, source: localId, target, kind })
  }
  for (const peer of peers) addEdge(peer)

  return { nodes, edges, width, height, nodeWidth, nodeHeight }
}

function labelOf(id: string): string {
  return `${id.slice(0, 6)}…${id.slice(-4)}`
}

function rttLabel(micros: number | undefined): string {
  if (micros === undefined) return '—'
  if (micros < 1000) return `${Math.round(micros)} µs`
  const ms = micros / 1000
  return `${ms < 10 ? ms.toFixed(1) : Math.round(ms)} ms`
}

export interface Anchor {
  x: number
  y: number
}

/** 直线与节点矩形的交点，保证连线不穿过节点。 */
export function rectAnchor(
  cx: number,
  cy: number,
  width: number,
  height: number,
  towardX: number,
  towardY: number,
): Anchor {
  const dx = towardX - cx
  const dy = towardY - cy
  if (dx === 0 && dy === 0) return { x: cx, y: cy }
  const scaleX = dx === 0 ? Number.POSITIVE_INFINITY : width / 2 / Math.abs(dx)
  const scaleY = dy === 0 ? Number.POSITIVE_INFINITY : height / 2 / Math.abs(dy)
  const scale = Math.min(scaleX, scaleY, 1)
  return { x: cx + dx * scale, y: cy + dy * scale }
}

/** 三次贝塞尔控制点：沿水平方向外拱，纵向自然下垂。 */
export function edgeGeometry(from: Anchor, to: Anchor): {
  path: string
  arrow: { x: number; y: number; angle: number }
} {
  const dx = to.x - from.x
  const dy = to.y - from.y
  const bow = Math.min(Math.max(Math.abs(dx) * 0.45, 32), 220)
  const c1 = { x: from.x + Math.sign(dx) * bow, y: from.y + dy * 0.06 }
  const c2 = { x: to.x - Math.sign(dx) * bow, y: to.y - dy * 0.06 }
  const pointAt = (t: number): Anchor => {
    const u = 1 - t
    return {
      x: u * u * u * from.x + 3 * u * u * t * c1.x + 3 * u * t * t * c2.x + t * t * t * to.x,
      y: u * u * u * from.y + 3 * u * u * t * c1.y + 3 * u * t * t * c2.y + t * t * t * to.y,
    }
  }
  const t = 0.68
  const point = pointAt(t)
  const before = pointAt(t - 0.01)
  const angle = (Math.atan2(point.y - before.y, point.x - before.x) * 180) / Math.PI
  return {
    path: `M ${round(from.x)} ${round(from.y)} C ${round(c1.x)} ${round(c1.y)}, ${round(
      c2.x,
    )} ${round(c2.y)}, ${round(to.x)} ${round(to.y)}`,
    arrow: { x: round(point.x), y: round(point.y), angle: round(angle) },
  }
}
