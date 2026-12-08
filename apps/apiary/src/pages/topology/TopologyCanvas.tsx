import {
  BaseEdge,
  Controls,
  Handle,
  Position,
  ReactFlow,
  type Edge,
  type EdgeProps,
  type Node,
  type NodeProps,
} from '@xyflow/react'
import '@xyflow/react/dist/style.css'
import { useMemo, useState } from 'react'
import type { PathRecord, TopologyItem } from '../../api/types'
import { buildTopologyGraph, edgeGeometry } from './layout'
import { cn } from '../../lib/cn'
import { useMediaQuery } from '../../lib/hooks'

export interface TopoNodeData extends Record<string, unknown> {
  label: string
  sublabel: string
  kind: 'local' | 'direct' | 'relay' | 'remote'
  nodeWidth: number
  nodeHeight: number
  dimmed: boolean
  active: boolean
}

type TopoFlowNode = Node<TopoNodeData, 'apiary'>

function TopoNodeView({ data }: NodeProps<TopoFlowNode>) {
  const local = data.kind === 'local'
  return (
    <div
      style={{ width: data.nodeWidth, height: data.nodeHeight }}
      className={cn(
        'flex items-center gap-2 rounded-[var(--radius-control)] border bg-[var(--surface)] px-2 text-left transition-opacity duration-150',
        /* 本机节点保持 honey 1.5px，其余统一 panel 上可见的强边。 */
        local ? 'border-[var(--honey)] [border-width:1.5px]' : 'border-[var(--border-strong)]',
        data.dimmed ? 'opacity-60' : 'opacity-100',
      )}
    >
      <span className={cn('size-1.5 shrink-0 rounded-full', local || data.kind === 'direct' ? 'bg-[var(--success)]' : 'bg-[var(--idle)]')} aria-hidden />
      <span className="flex min-w-0 flex-col leading-tight">
        <span className="truncate font-medium">{data.label}</span>
        <span className="truncate text-[12.5px] text-[var(--muted-fg)]" title={data.sublabel}>{data.sublabel}</span>
      </span>
      <Handle id="left" type="source" position={Position.Left} className="topo-handle" />
      <Handle id="right" type="source" position={Position.Right} className="topo-handle" />
      <Handle id="in" type="target" position={Position.Left} className="topo-handle" />
    </div>
  )
}

const NODE_TYPES = { apiary: TopoNodeView }

function TopoEdgeView({
  sourceX,
  sourceY,
  targetX,
  targetY,
  data,
}: EdgeProps) {
  const dimmed = data?.dimmed === true
  const kind = data?.kind === 'route' ? 'route' : data?.kind === 'relay' ? 'relay' : 'direct'
  const thickness = kind === 'direct' ? 2 : data?.active === true ? 1.5 : 1
  const { path, arrow } = useMemo(
    () => edgeGeometry({ x: sourceX, y: sourceY }, { x: targetX, y: targetY }),
    [sourceX, sourceY, targetX, targetY],
  )
  const stroke = kind === 'direct' ? 'var(--data-1)' : kind === 'relay' ? 'var(--data-2)' : 'var(--muted-fg)'

  return (
    <g style={{ opacity: dimmed ? 0.4 : 1 }}>
      <BaseEdge
        path={path}
        style={{
          stroke,
          strokeWidth: thickness,
          strokeDasharray: kind === 'relay' ? '4 3' : kind === 'route' ? '1 4' : undefined,
        }}
      />
      {kind === 'route' ? <polygon
        points="0,-3.2 6,0 0,3.2"
        transform={`translate(${arrow.x} ${arrow.y}) rotate(${arrow.angle})`}
        fill={stroke}
      /> : null}
    </g>
  )
}

const EDGE_TYPES = { apiary: TopoEdgeView }

export type TopologyFilter = 'all' | 'direct' | 'relay'

interface TopologyCanvasProps {
  items: readonly TopologyItem[]
  paths: readonly PathRecord[]
  localId: string | null
  localLabel: string
  localSublabel: string
  filter?: TopologyFilter
  compact?: boolean
  heightClass?: string
  selectedId?: string | null
  onSelect?: (id: string | null) => void
  className?: string
}

/**
 * 拓扑画布：节点位置由本机视角的分层布局确定，路由边带方向箭头。
 * 画布本身不画点阵/网格背景，也不显示 minimap。
 */
export function TopologyCanvas({
  items,
  paths,
  localId,
  localLabel,
  localSublabel,
  filter = 'all',
  compact = false,
  heightClass = 'h-[280px]',
  selectedId = null,
  onSelect,
  className,
}: TopologyCanvasProps) {
  const narrow = useMediaQuery('(max-width: 767px)')
  const dense = compact || narrow
  /* 缩略图放 104×36，展开页 148×46；两列既有信息量又留得下间距。 */
  const nodeWidth = compact ? 104 : dense ? 148 : 172
  const nodeHeight = compact ? 36 : dense ? 46 : 50
  /* 窄屏不再整体缩图：坐标系就是容器像素，对端排成网格（概览三列、展开两列）。 */
  const graphWidth = narrow ? 356 : 1180
  const gridColumns = narrow ? (compact ? 3 : 2) : undefined
  const gridLimit = compact ? 6 : undefined
  const graph = useMemo(
    () =>
      buildTopologyGraph({
        items,
        paths,
        localId,
        localLabel,
        localSublabel,
        width: graphWidth,
        height: dense ? 300 : 560,
        narrowColumns: gridColumns,
        narrowLimit: gridLimit,
        nodeWidth,
        nodeHeight,
      }),
    [
      items,
      paths,
      localId,
      localLabel,
      localSublabel,
      dense,
      gridColumns,
      gridLimit,
      graphWidth,
      nodeWidth,
      nodeHeight,
    ],
  )

  const [hovered, setHovered] = useState<string | null>(null)

  const connected = useMemo(() => {
    if (!selectedId) return null
    const set = new Set<string>([selectedId])
    for (const edge of graph.edges) {
      if (edge.source === selectedId) set.add(edge.target)
      if (edge.target === selectedId) set.add(edge.source)
    }
    return set
  }, [graph.edges, selectedId])

  const nodes = useMemo<TopoFlowNode[]>(
    () =>
      graph.nodes.map((node) => {
        const highlighted = hovered === node.id || selectedId === node.id
        return {
          id: node.id,
          type: 'apiary' as const,
          position: { x: node.x, y: node.y },
          data: {
            label: node.label,
            sublabel: node.sublabel,
            kind: node.kind,
            nodeWidth,
            nodeHeight,
            dimmed: connected !== null && !connected.has(node.id),
            active: highlighted,
          },
          draggable: false,
          selectable: false,
          connectable: false,
          focusable: false,
        }
      }),
    [graph.nodes, connected, hovered, nodeHeight, nodeWidth, selectedId],
  )

  const edges = useMemo<Edge[]>(
    () =>
      graph.edges
        .filter((edge) => filter === 'all' || edge.kind === filter || (filter === 'relay' && edge.kind === 'route'))
        .map((edge) => {
          const source = graph.nodes.find((node) => node.id === edge.source)
          const target = graph.nodes.find((node) => node.id === edge.target)
          const sourceHandle =
            source && target && target.x < source.x ? 'left' : 'right'
          const isActive =
            selectedId !== null && (edge.source === selectedId || edge.target === selectedId)
          return {
            id: edge.id,
            source: edge.source,
            target: edge.target,
            sourceHandle,
            targetHandle: 'in',
            type: 'apiary',
            data: {
              kind: edge.kind,
              dimmed: connected !== null && !isActive,
              active: isActive,
            },
          }
        }),
    [connected, filter, graph.edges, graph.nodes, selectedId],
  )

  return (
    <div
      className={cn('relative w-full overflow-hidden', heightClass, className)}
      /* 网格布局的高度由行数决定：画布不留空白，也不会裁掉末行。 */
      style={gridColumns ? { height: graph.height } : undefined}
    >
      {!compact ? <div className="pointer-events-none absolute right-3 top-3 z-10 flex gap-3 rounded-[var(--radius-control)] bg-[var(--panel)] px-2 py-1 text-xs text-[var(--muted-fg)]" aria-label="拓扑图例">
        <span className="flex items-center gap-1"><svg width="22" height="8" aria-hidden="true"><path d="M0 4H22" stroke="var(--data-1)" strokeWidth="2" /></svg>直连</span>
        <span className="flex items-center gap-1"><svg width="22" height="8" aria-hidden="true"><path d="M0 4H22" stroke="var(--data-2)" strokeDasharray="4 3" /></svg>中继</span>
        <span className="flex items-center gap-1"><svg width="22" height="8" aria-hidden="true"><path d="M0 4H22" stroke="var(--muted-fg)" strokeDasharray="1 4" /></svg>路由</span>
      </div> : null}
      <ReactFlow
        nodes={nodes}
        edges={edges}
        nodeTypes={NODE_TYPES}
        edgeTypes={EDGE_TYPES}
        fitView
        fitViewOptions={{
          padding: narrow ? 0.04 : 0.06,
          /* 概览缩略图要一次看全：允许缩到很小，展开后才是可读尺寸。 */
          minZoom: 0.2,
          maxZoom: 1,
        }}
        panOnDrag={!compact}
        zoomOnScroll={!compact}
        zoomOnPinch={!compact}
        zoomOnDoubleClick={!compact}
        nodesDraggable={false}
        nodesConnectable={false}
        elementsSelectable={false}
        proOptions={{ hideAttribution: true }}
        onNodeClick={(_, node) => onSelect?.(node.id === selectedId ? null : node.id)}
        onNodeMouseEnter={(_, node) => setHovered(node.id)}
        onNodeMouseLeave={() => setHovered(null)}
        onPaneClick={() => onSelect?.(null)}
      >
        {!compact ? <Controls showInteractive={false} /> : null}
      </ReactFlow>
    </div>
  )
}
