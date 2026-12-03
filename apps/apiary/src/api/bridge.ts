/**
 * Apiary 与本机 bee-node 之间的桥。
 *
 * 嵌入入口（未来由 bee-node 注入）在页面加载前后设置：
 *   window.__apiary = {
 *     invoke(method, params) { ... },   // 返回管理 RPC 的 result 对象
 *     info()   { ... },                 // 可选：版本与已配置上游
 *     subscribe(listener) { ... },      // 可选：连接状态变化事件
 *   }
 *
 * 未注入时调用 `invoke` 一律抛 NotConnectedError，界面显示「未连接节点」。
 * 这里不内置任何演示数据。
 */
export type JsonObject = object

export interface UpstreamRef {
  id: string
  label: string
  kind: 'local' | 'ssh'
  readOnly: boolean
}

export interface BridgeInfo {
  version: string
  socket: string
  upstreams?: UpstreamRef[]
}

export interface BridgeEvent {
  type: string
  payload?: unknown
}

export interface ApiaryBridge {
  invoke<T = unknown>(method: string, params?: object): Promise<T>
  info?: () => Promise<BridgeInfo>
  subscribe?: (listener: (event: BridgeEvent) => void) => () => void
}

declare global {
  interface Window {
    __apiary?: ApiaryBridge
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

  constructor(code: string, message: string, retryable = false) {
    super(message)
    this.name = 'RpcError'
    this.code = code
    this.retryable = retryable
  }
}

export function getBridge(): ApiaryBridge | null {
  if (typeof window === 'undefined') return null
  return window.__apiary ?? null
}

export function requireBridge(): ApiaryBridge {
  const bridge = getBridge()
  if (!bridge) throw new NotConnectedError()
  return bridge
}

/** 把桥抛出的错误归一成 RpcError；不认识的错误原样返回。 */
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
  return new RpcError(code, message, retryable)
}

/** 调用管理 RPC；桥缺失时同步抛出 NotConnectedError。 */
export async function invoke<T>(method: string, params: object = {}): Promise<T> {
  const bridge = requireBridge()
  try {
    return await bridge.invoke<T>(method, params)
  } catch (error) {
    throw normalizeError(error)
  }
}
