/**
 * 查询状态的统一判定。
 *
 * 页面最容易犯的错是把「读不到」画成「确实是空的」：请求还在路上、被权限拒绝、
 * 或直接失败时，`data` 都是 `undefined`，若只看 `data ?? []` 就会画出空表或 0。
 * 这里把四件事分开，页面只按结果分支，各自不再拼 `isError` / `isPermissionDenied`。
 *
 * `isPending && !data` 才算 `loading`：已有旧数据的后台刷新不遮住表格，失败时
 * 仍然按 `error` 如实显示，不把旧快照当成当前事实。
 */

export type QueryFailure = 'loading' | 'denied' | 'error' | 'ready'

/** 只读查询状态所需的最小形状；`useQuery` / `useInfiniteQuery` 的结果都满足。 */
export interface QueryLike {
  isPending: boolean
  error: unknown
  data?: unknown
}

/** 从管理面或节点的错误对象里读 RPC 错误码；不是字符串就当没有。 */
export function rpcCode(error: unknown): string | undefined {
  if (typeof error !== 'object' || error === null) return undefined
  const code = Reflect.get(error, 'code')
  return typeof code === 'string' ? code : undefined
}

export function failureOf(query: QueryLike): QueryFailure {
  if (query.isPending && query.data === undefined) return 'loading'
  if (query.error !== null && query.error !== undefined) {
    return rpcCode(query.error) === 'PERMISSION_DENIED' ? 'denied' : 'error'
  }
  return 'ready'
}

/**
 * 少数错误码在界面上必须说人话。
 *
 * 管理面给出的 `message` 是英文诊断（含原始帧的字节长度与前缀），直接显示会把
 * 「上游版本不匹配」读成一次可以重试的故障。这里只补第一句可执行的中文，
 * 原始诊断原样附在后面：不删证据，也不改写管理面已经说明的原因。
 */
const CODE_HINTS: Record<string, string> = {
  UPSTREAM_PROTOCOL_MISMATCH:
    '本机节点与管理接口版本不匹配，请升级或重启节点；重启后仍报此错，说明正在运行的 bee 二进制与管理 API 不是同一代',
}

/** 错误消息：不是 `Error` 时给一句可读的兜底，不渲染空字符串。 */
export function errorMessage(error: unknown, fallback = '读取失败'): string {
  const message = error instanceof Error && error.message.length > 0 ? error.message : null
  const hint = CODE_HINTS[rpcCode(error) ?? '']
  if (!hint) return message ?? fallback
  return message === null ? hint : `${hint}；上游原话：${message}`
}
