import { useQuery } from '@tanstack/react-query'
import { create } from 'zustand'
import { api } from '../api/client'
import { getBridge } from '../api/bridge'
import type { BridgeInfo, UpstreamRef } from '../api/bridge'
import type { NodeStatus } from '../api/types'

const LOCAL_UPSTREAM: UpstreamRef = {
  id: 'local',
  label: '本机',
  kind: 'local',
  readOnly: false,
}

interface ConnectionState {
  /** 桥是否在本轮页面生命周期内注入。 */
  attached: boolean
  /** 上游选择：远端上游只读。 */
  upstreams: UpstreamRef[]
  activeUpstreamId: string
  setActiveUpstream: (id: string) => void
  attach: (info: BridgeInfo) => void
  /** 桥可能在加载后注入，轮询一次并同步状态。 */
  detect: () => void
}

/** 桥是外部注入的，状态只反映"是否存在"以及它报告的上游列表。 */
export const useConnection = create<ConnectionState>((set, get) => ({
  attached: getBridge() !== null,
  upstreams: [LOCAL_UPSTREAM],
  activeUpstreamId: LOCAL_UPSTREAM.id,
  setActiveUpstream: (id) => set({ activeUpstreamId: id }),
  attach: (info) =>
    set({
      attached: true,
      upstreams: info.upstreams && info.upstreams.length > 0 ? info.upstreams : [LOCAL_UPSTREAM],
    }),
  detect: () => {
    const bridge = getBridge()
    if (!bridge) {
      if (get().attached) set({ attached: false })
      return
    }
    if (!get().attached) set({ attached: true })
  },
}))

export function useActiveUpstream(): UpstreamRef {
  const upstreams = useConnection((state) => state.upstreams)
  const activeId = useConnection((state) => state.activeUpstreamId)
  return upstreams.find((upstream) => upstream.id === activeId) ?? upstreams[0] ?? LOCAL_UPSTREAM
}

/** 本机节点视图；未连接时不发请求。 */
export function useNodeStatus() {
  const attached = useConnection((state) => state.attached)
  return useQuery<NodeStatus>({
    queryKey: ['node.status'],
    queryFn: api.nodeStatus,
    enabled: attached,
    refetchInterval: attached ? 10_000 : false,
    retry: false,
  })
}

export function useBridgeInfo() {
  const attached = useConnection((state) => state.attached)
  return useQuery<BridgeInfo | null>({
    queryKey: ['bridge.info'],
    queryFn: async () => {
      const bridge = getBridge()
      if (!bridge?.info) return null
      return bridge.info()
    },
    enabled: attached,
    staleTime: Number.POSITIVE_INFINITY,
    retry: false,
  })
}
