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
  kind: 'direct' | 'relay' | 'route'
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

/** 按观测链路、已建立路径和路由构建确定性布局。 */
export function buildTopologyGraph(options: LayoutOptions): TopoGraph {
  const { items, paths, localId, localLabel, localSublabel, width, height, nodeWidth, nodeHeight } = options
  if (!localId) return { nodes: [], edges: [], width, height, nodeWidth, nodeHeight }

  const peers = new Set<string>()
  const direct = new Set<string>()
  const relayed = new Set<string>()
  const relayFlag = new Set<string>()
  const minRtt = new Map<string, number>()
  const edges: TopoEdge[] = []
  const seenEdges = new Set<string>()
  const addPeer = (id: string) => { if (id !== localId) peers.add(id) }
  const addEdge = (source: string, target: string, kind: TopoEdge['kind'], origin: string) => {
    if (source === target) return
    const id = `${origin}:${kind}:${source}:${target}`
    if (seenEdges.has(id)) return
    seenEdges.add(id)
    edges.push({ id, source, target, kind })
  }

  for (const item of items) {
    if (item.kind === 'node') {
      addPeer(item.node)
      if (item.relay) relayFlag.add(item.node)
    } else if (item.kind === 'link') {
      addPeer(item.a)
      addPeer(item.b)
      if (item.a === localId) direct.add(item.b)
      if (item.b === localId) direct.add(item.a)
      addEdge(item.a, item.b, 'direct', 'link')
    } else {
      addPeer(item.peer)
      addPeer(item.next)
      if (item.peer !== item.next) {
        relayed.add(item.peer)
        addEdge(item.peer, item.next, 'route', 'route')
      }
    }
  }
  for (const path of paths) {
    addPeer(path.peer)
    if (path.peer === localId) continue
    if (path.kind === 'direct') direct.add(path.peer)
    else relayed.add(path.peer)
    addEdge(localId, path.peer, path.kind, 'path')
    if (path.rtt_us !== null) {
      const current = minRtt.get(path.peer)
      if (current === undefined || path.rtt_us < current) minRtt.set(path.peer, path.rtt_us)
    }
  }

  const kindOf = (peer: string): TopoNode['kind'] =>
    direct.has(peer) ? 'direct' : relayFlag.has(peer) ? 'relay' : 'remote'
  const sublabelOf = (peer: string) => {
    const reachability = direct.has(peer) ? '直连' : relayed.has(peer) ? '经中继 · 直连未知' : '直连未知'
    const role = relayFlag.has(peer) ? ' · 中继' : ''
    return `${reachability}${role} · ${rttLabel(minRtt.get(peer))}`
  }
  const ordered = [...peers].sort()
  const nodes: TopoNode[] = []
  const radial = options.mode === 'radial'
  const localX = radial ? width * 0.5 : width * 0.34
  const localY = height * 0.5
  nodes.push({
    id: localId, label: localLabel, sublabel: localSublabel, kind: 'local',
    x: round(localX - nodeWidth / 2), y: round(localY - nodeHeight / 2),
  })
  const addNode = (peer: string, x: number, y: number) => {
    nodes.push({ id: peer, label: labelOf(peer), sublabel: sublabelOf(peer), kind: kindOf(peer), x: round(x), y: round(y) })
  }

  if (radial) {
    ordered.forEach((peer, index) => {
      const angle = (Math.PI * 2 * index) / ordered.length - Math.PI / 2
      addNode(peer, localX + Math.cos(angle) * width * 0.4 - nodeWidth / 2, localY + Math.sin(angle) * height * 0.4 - nodeHeight / 2)
    })
    return { nodes, edges, width, height, nodeWidth, nodeHeight }
  }

  const columns = options.narrowColumns
  if (columns) {
    const visible = options.narrowLimit ? ordered.slice(0, options.narrowLimit) : ordered
    const visibleIds = new Set([localId, ...visible])
    const gapX = (width - nodeWidth * columns) / columns
    const cellY = nodeHeight + 14
    nodes[0] = { ...nodes[0]!, x: round((width - nodeWidth) / 2), y: 0 }
    visible.forEach((peer, index) => {
      addNode(peer, gapX / 2 + (index % columns) * (nodeWidth + gapX), nodeHeight + 28 + Math.floor(index / columns) * cellY)
    })
    const rows = Math.ceil(visible.length / columns)
    return {
      nodes, edges: edges.filter((edge) => visibleIds.has(edge.source) && visibleIds.has(edge.target)),
      width, height: nodeHeight * 2 + 28 + rows * cellY, nodeWidth, nodeHeight,
    }
  }

  const directPeers = ordered.filter((peer) => kindOf(peer) === 'direct')
  const upperPeers = ordered.filter((peer) => kindOf(peer) === 'relay')
  const lowerPeers = ordered.filter((peer) => kindOf(peer) === 'remote')
  directPeers.forEach((peer, index) => {
    addNode(peer, width * 0.03, place(directPeers.length, index, height * 0.14, height * 0.86) - nodeHeight / 2)
  })
  const placeRow = (list: string[], y: number) => {
    list.forEach((peer, index) => {
      addNode(peer, place(list.length, index, width * 0.42, width * 0.97) - nodeWidth / 2, y - nodeHeight / 2)
    })
  }
  placeRow(upperPeers, height * 0.12)
  placeRow(lowerPeers, height * 0.88)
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
