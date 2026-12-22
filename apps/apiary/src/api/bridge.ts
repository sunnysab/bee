/**
 * Apiary 桌面外壳与本机 Bee 管理面之间的接口。
 *
 * 嵌入入口（未来由 bee-node 注入）在页面加载前后设置：
 *   window.__apiary = {
 *     invoke(method, params) { ... },   // 返回管理 RPC 的 result 对象
 *     info()   { ... },                 // 可选：版本与网络注册表
 *     subscribe(listener) { ... },      // 可选：连接状态变化事件
 *   }
 *
 * 在 Tauri 外壳里没有注入也会用默认实现：命令转发到 Rust 的 `apiary_rpc` /
 * `apiary_info`，连接事件来自 `tauri://apiary/connection`。Rust 侧直接读取
 * `/etc/bee/networks.d` 并连接已注册的成员/admin socket；管理面不可用时两个命令回
 * `MANAGEMENT_UNAVAILABLE` 并带上可读原因，界面据此显示「未连接节点」与「重新检测」。
 *
 * 纯浏览器环境下不注入就抛 NotConnectedError。这里不内置任何演示数据。
 */
import { invoke as tauriInvoke } from '@tauri-apps/api/core'
import { listen } from '@tauri-apps/api/event'
import { currentUpstream } from '../state/upstream.ts'
import { decodeDesktop, encodeDesktop } from './control.ts'

export type JsonObject = object


export interface Upstream {
  id: string
  label: string
  networkId: string
  enabled: boolean
  status: { member: string; admin: string; signer: string; unit: string }
  memberError: string | null
  signerError: string | null
}

export interface UpstreamError {
  instance: string | null
  path: string
  message: string
}

export interface BridgeInfo {
  version: string
  registry: string
  upstreams?: Upstream[]
  errors?: UpstreamError[]
}

export interface BridgeEvent {
  type: string
  payload?: unknown
}

/** 「加入 apiary 组」的结果；与 Rust 侧 `JoinOutcome` 对应。 */
export interface JoinGroupOutcome {
  outcome: 'joined' | 'already'
  user: string
}

/**
 * 登录用户与 `apiary` 组的两个层面成员关系；与 Rust 侧 `SessionUser` 对应。
 *
 * `apiaryConfigured` 取自 NSS 组成员数据库（下次登录才继承），`apiaryActive`
 * 取自当前进程的补充组（exec 时已固定）。
 */
export interface SessionUser {
  name: string
  apiaryConfigured: boolean
  apiaryActive: boolean
}

export interface ApiaryBridge {
  invoke<T = unknown>(
    method: string,
    params?: object,
    idempotencyKey?: string,
    upstreamId?: string,
  ): Promise<T>
  info?: () => Promise<BridgeInfo>
  /** 把登录用户加入 apiary 组；外壳没有这个能力时省略。 */
  joinGroup?: () => Promise<JoinGroupOutcome>
  /** 当前登录用户与 `apiary` 组成员关系；读不到时 `null`。 */
  sessionUser?: () => Promise<SessionUser | null>
  /** 退出应用；门禁页在加入组后使用。 */
  exit?: () => Promise<void>
  subscribe?: (listener: (event: BridgeEvent) => void) => () => void
}

export interface AndroidBridge extends ApiaryBridge {
  android: true
  vpnState: () => Promise<{ state: string; message: string }>
  start: () => Promise<boolean>
  stop: () => Promise<boolean>
  subscribe: (listener: (event: BridgeEvent) => void) => () => void
}

declare global {
  interface Window {
    __apiary?: ApiaryBridge | AndroidBridge
  }
}

export class NotConnectedError extends Error {
  readonly code = 'NOT_CONNECTED'

  constructor() {
    super('未连接节点')
    this.name = 'NotConnectedError'
  }
}

export class RpcError extends Error {
  readonly code: string
  readonly retryable: boolean
  readonly details?: unknown
  readonly reason?: string

  constructor(code: string, message: string, retryable = false, details?: unknown, reason?: string) {
    super(message)
    this.name = 'RpcError'
    this.code = code
    this.retryable = retryable
    this.details = details
    if (reason !== undefined) this.reason = reason
  }
}

/** 外壳只广播连接状态，注册表通过二进制 info 命令读取。 */
const CONNECTION_EVENT = 'tauri://apiary/connection'

/** 把事件负载归一成 BridgeEvent；负载不是对象时按未知类型上报。 */
function toBridgeEvent(payload: unknown): BridgeEvent {
  if (typeof payload === 'string') return { type: payload }
  if (typeof payload === 'object' && payload !== null && 'type' in payload) {
    const { type } = payload
    if (typeof type === 'string') return { ...payload, type }
  }
  return { type: 'unknown', payload }
}

/** Tauri 外壳通过 Rust 命令访问本机管理面。 */
function createTauriBridge(): ApiaryBridge {
  return {
    async invoke<T = unknown>(method: string, params: object = {}, idempotencyKey?: string, upstreamId?: string): Promise<T> {
      const id = crypto.randomUUID()
      const request = encodeDesktop(method, params, id, idempotencyKey, upstreamId)
      const raw = await tauriInvoke<ArrayBuffer>('apiary_rpc', request)
      return decodeDesktop(raw, method, id) as T
    },
    async info(): Promise<BridgeInfo> {
      try {
        const raw = await tauriInvoke<ArrayBuffer>('apiary_info')
        return decodeDesktop(raw, 'apiary.upstreams', '') as BridgeInfo
      } catch (error) {
        throw normalizeError(error)
      }
    },
    joinGroup(): Promise<JoinGroupOutcome> {
      return tauriInvoke<JoinGroupOutcome>('apiary_join_group')
    },
    sessionUser(): Promise<SessionUser | null> {
      return tauriInvoke<SessionUser | null>('apiary_session_user')
    },
    exit(): Promise<void> {
      return tauriInvoke<void>('apiary_exit')
    },
    subscribe(listener: (event: BridgeEvent) => void): () => void {
      let unlisten: (() => void) | null = null
      let disposed = false
      void listen(CONNECTION_EVENT, (event) => {
        listener(toBridgeEvent(event.payload))
      })
        .then((stop) => {
          if (disposed) stop()
          else unlisten = stop
        })
        .catch(() => {
          // 监听失败时没有可用事件源；调用方仍可通过 info() 判断连接状态。
        })
      return () => {
        disposed = true
        unlisten?.()
        unlisten = null
      }
    },
  }
}

let tauriBridge: ApiaryBridge | null = null

export function getBridge(): ApiaryBridge | null {
  if (typeof window === 'undefined') return null
  if (window.__apiary) return window.__apiary
  // Tauri 注入 __TAURI_INTERNALS__，不按 UA 判断；纯浏览器这里保持 null。
  if (!('__TAURI_INTERNALS__' in window)) return null
  tauriBridge ??= createTauriBridge()
  return tauriBridge
}

export function requireBridge(): ApiaryBridge {
  const bridge = getBridge()
  if (!bridge) throw new NotConnectedError()
  return bridge
}

/** 把本机接口抛出的错误归一成 RpcError；不认识的错误原样返回。 */
function normalizeError(error: unknown): Error {
  if (typeof error !== 'object' || error === null) {
    return new Error(typeof error === 'string' ? error : '管理接口调用失败')
  }
  if (!('code' in error) || typeof error.code !== 'string') {
    return error instanceof Error ? error : new Error('管理接口调用失败')
  }
  const code = error.code
  const message =
    'message' in error && typeof error.message === 'string' && error.message.length > 0
      ? error.message
      : code
  const retryable = 'retryable' in error && error.retryable === true
  const details = 'details' in error ? error.details : undefined
  const reason = 'reason' in error && typeof error.reason === 'string' ? error.reason : undefined
  return new RpcError(code, message, retryable, details, reason)
}

/** 调用管理 RPC；外壳缺失时同步抛出 NotConnectedError。 */
export async function invoke<T>(
  method: string,
  params: object = {},
  idempotencyKey?: string,
  upstreamId?: string,
): Promise<T> {
  const bridge = requireBridge()
  const target = currentUpstream()
  try {
    const result = await bridge.invoke<T>(method, params, idempotencyKey, upstreamId ?? target.id ?? undefined)
    if (upstreamId === undefined && currentUpstream().generation !== target.generation) {
      throw new Error('网络已切换，已丢弃旧网络的响应')
    }
    return result
  } catch (error) {
    throw normalizeError(error)
  }
}
