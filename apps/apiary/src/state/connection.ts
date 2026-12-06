import { useQuery } from '@tanstack/react-query'
import { create } from 'zustand'
import { api } from '../api/client'
import { getBridge } from '../api/bridge'
import type { BridgeInfo, UpstreamRef } from '../api/bridge'
import type { ManagementSelf, NodeStatus } from '../api/types'
import { DISCONNECTED_LABEL } from '../lib/labels'

const LOCAL_UPSTREAM: UpstreamRef = {
  id: 'local',
  label: '本机',
  kind: 'local',
  readOnly: false,
}

/**
 * 连接状态。
 *
 * - `probing`：正在向桥询问身份；首次加载与手动重试时都会先进入它。
 * - `connected`：桥应答了 `info()`（或桥没有 `info` 但确实被注入）。
 * - `unavailable`：桥不存在或探测失败；`failure` 同时保留错误码与给人看的原因。
 */
export type ConnectionStatus = 'probing' | 'connected' | 'unavailable'

/**
 * `probing` 的最短展示时间。
 *
 * 本地探测常在几毫秒内完成；不等一下就会直接跳到结果，「正在连接…」永远不可见，
 * 用户无法把它与「未连接」区分开。这只影响状态切换的观感，不延迟任何 RPC。
 */
const PROBING_MIN_MS = 300

/**
 * 一次探测失败的结构化原因。
 *
 * `code` 供界面分派（例如权限拒绝时引导到「加入 apiary 组」面板），`message`
 * 是给人看的那句；两者都来自 Rust 侧的错误体，不在前端重编。
 */
export interface ConnectionFailure {
  /** 线上错误码，如 `PERMISSION_DENIED`；纯浏览器无桥时为 `NO_BRIDGE`。 */
  code: string
  /** 面向人的说明，不含参数与凭证。 */
  message: string
}

interface ConnectionState {
  status: ConnectionStatus
  /** 兼容字段：等同于 `status === 'connected'`，页面按它决定是否发请求。 */
  attached: boolean
  /** 探测失败的结构化原因；已连接时为 `null`。 */
  failure: ConnectionFailure | null
  /** 上游选择：远端上游只读。 */
  upstreams: UpstreamRef[]
  /** 当前实际连上的控制 socket；未连接时为空串。由页脚展示。 */
  socket: string
  activeUpstreamId: string
  setActiveUpstream: (id: string) => void
  /** 桥成功应答后调用；失败路径绝不能走这里。 */
  attach: (info: BridgeInfo) => void
  /**
   * 探测桥并同步状态。
   *
   * `silent` 用于后台复探：不改状态文案（不闪「正在连接…」），已连接时成功就
   * 什么都不做；失败仍然如实回到 `unavailable` 并记下原因。
   */
  probe: (silent?: boolean) => Promise<void>
}

/** 一次探测的结果；失败分支保留原始错误，供文案映射使用。 */
type ProbeOutcome =
  | { kind: 'connected'; info: BridgeInfo }
  | { kind: 'failed'; error: unknown }

/** 延迟指定毫秒；只用于 `probing` 的最短展示时间。 */
async function delay(ms: number): Promise<void> {
  // tsconfig 的 lib 停在 ES2023，没有 Promise.withResolvers；定时器本来就需要
  // executor 形式。
  await new Promise<void>((resolve) => {
    window.setTimeout(resolve, ms)
  })
}

/** 从任意值里读一个字符串字段；不是字符串就当它是空串。 */
function text(value: unknown, key: string): string {
  if (typeof value !== 'object' || value === null || !(key in value)) return ''
  const candidate: unknown = Reflect.get(value, key)
  return typeof candidate === 'string' ? candidate : ''
}

/**
 * 把探测失败翻译成人话。
 *
 * `code` 只用来选择展示形态；桥给出的 `message` 优先——Rust 侧已经写清 socket 路径
 * 与下一步操作，这里不再另编原因。没有可读消息时才退回分码文案。
 */
export function describeFailure(error: unknown): ConnectionFailure {
  const code = text(error, 'code') || 'NOT_CONNECTED'
  const message = text(error, 'message').trim()
  const readable = message.length > 0 && message !== code

  switch (code) {
    case 'NO_BRIDGE':
      return {
        code,
        message:
          '当前页面没有注入节点桥：Apiary 需要运行在 Tauri 外壳内，浏览器预览只显示本机骨架',
      }
    case 'PERMISSION_DENIED':
      return {
        code,
        message: readable
          ? message
          : '当前用户不在 apiary 组，无法连接特权桥；请把登录用户加入 apiary 组后重新登录',
      }
    case 'BRIDGE_DOWN':
      return {
        code,
        message: readable
          ? message
          : `${DISCONNECTED_LABEL}：特权桥未运行，请执行 systemctl start bee-apiary.socket`,
      }
    case 'MANAGEMENT_UNAVAILABLE':
      return {
        code,
        message: readable
          ? message
          : `${DISCONNECTED_LABEL}：特权桥未运行，请执行 systemctl start bee-apiary.socket`,
      }
    default:
      return { code, message: readable ? message : DISCONNECTED_LABEL }
  }
}

/**
 * 连接状态机。
 *
 * 桥由 Tauri 外壳提供（或外部注入），状态只反映探测结果与它报告的上游列表：
 * 探测失败就停在 `unavailable` 并带上原因，绝不补一个假的已连接。
 */
export const useConnection = create<ConnectionState>((set, get) => {
  /** 探测代次：快速连点重试时，只有最后一次探测的结果能落地。 */
  let generation = 0

  return {
    status: 'probing',
    attached: false,
    failure: null,
    upstreams: [LOCAL_UPSTREAM],
    socket: '',
    activeUpstreamId: LOCAL_UPSTREAM.id,
    setActiveUpstream: (id) => set({ activeUpstreamId: id }),
    attach: (info) =>
      set({
        status: 'connected',
        attached: true,
        failure: null,
        upstreams:
          info.upstreams && info.upstreams.length > 0 ? info.upstreams : [LOCAL_UPSTREAM],
        socket: info.socket,
      }),
    probe: async (silent = false) => {
      const current = ++generation
      const started = Date.now()
      const connected = get().status === 'connected'
      // 静默复探且已连接时不改状态文案，避免状态点闪动。
      if (!silent) set({ status: 'probing', attached: false, failure: null })

      const bridge = getBridge()
      let outcome: ProbeOutcome
      if (!bridge) {
        // 纯浏览器页面里没有桥；重试也无济于事，但仍然如实停在未连接。
        outcome = { kind: 'failed', error: { code: 'NO_BRIDGE' } }
      } else if (!bridge.info) {
        // 注入的桥没有身份接口：能把它注入进来就说明它是节点本体，按已连接处理。
        outcome = { kind: 'connected', info: { version: '', socket: '' } }
      } else {
        try {
          outcome = { kind: 'connected', info: await bridge.info() }
        } catch (error) {
          outcome = { kind: 'failed', error }
        }
      }

      // 本地探测常在几毫秒内完成；等够最短展示时间，状态切换才看得见。
      await delay(PROBING_MIN_MS - (Date.now() - started))
      if (current !== generation) return

      if (outcome.kind === 'connected') {
        // 已连接时静默复探成功不必重建状态，避免无谓的重渲染。
        if (silent && connected) return
        get().attach(outcome.info)
        return
      }
      set({
        status: 'unavailable',
        attached: false,
        socket: '',
        failure: describeFailure(outcome.error),
      })
    },
  }
})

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

/**
 * 当前签名者与自己的授权（`management.self`）。授权失败或桥未接入时按「不可读」处理，
 * 界面据此显示未连接而不是伪造身份。
 */
export function useManagementSelf() {
  const attached = useConnection((state) => state.attached)
  return useQuery<ManagementSelf>({
    queryKey: ['management.self'],
    queryFn: api.managementSelf,
    enabled: attached,
    refetchInterval: attached ? 30_000 : false,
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
