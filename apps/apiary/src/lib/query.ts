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

/** 从桥或节点的错误对象里读 RPC 错误码；不是字符串就当没有。 */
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

/** 错误消息：不是 `Error` 时给一句可读的兜底，不渲染空字符串。 */
export function errorMessage(error: unknown, fallback = '读取失败'): string {
  return error instanceof Error && error.message.length > 0 ? error.message : fallback
}
