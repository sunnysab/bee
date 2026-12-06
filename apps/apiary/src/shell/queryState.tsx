/**
 * 查询未就绪时的统一占位：读取中 / 权限拒绝 / 读取失败。
 *
 * 只组合已有组件（[`Empty`]、[`ReadDenied`]、[`ErrorNote`]、[`NotConnected`]），
 * 不引入新的视觉语言。页面因此不会再为「读不到」自己画一句空态文案。
 */

import type { ReactNode } from 'react'
import { useConnection } from '../state/connection'
import { errorMessage, failureOf, rpcCode } from '../lib/query'
import type { QueryFailure, QueryLike } from '../lib/query'
import { ReadDenied } from '../governance/Fields'
import { Empty, ErrorNote, NotConnected } from './primitives'

export interface QueryFallbackProps {
  failure: Exclude<QueryFailure, 'ready'>
  error: unknown
  /**
   * 被拒绝时缺失的能力名；必须与节点侧该方法的真实鉴权一致。
   * 省略时不渲染能力文案（用于 `node.status` 这类免授权读取），按普通错误展示。
   */
  capability?: string
  /** 读取中的一句话；默认「读取中…」。 */
  loading?: string
}

export function QueryFallback({ failure, error, capability, loading }: QueryFallbackProps) {
  switch (failure) {
    case 'loading':
      return <Empty>{loading ?? '读取中…'}</Empty>
    case 'denied':
      return capability ? (
        <ReadDenied capability={capability} />
      ) : (
        <ErrorNote message={errorMessage(error)} code={rpcCode(error)} />
      )
    case 'error':
      return <ErrorNote message={errorMessage(error)} code={rpcCode(error)} />
  }
}

/**
 * 页面级读取门：未连接 → 「未连接」；已连接但读取中 / 读失败 → 对应占位；读到才渲染正文。
 *
 * 原先是 `!node.data && !node.isLoading`：首帧 `isLoading` 为真时直接掉进正文，
 * 于是先闪一句空态；请求失败时又永远停在空态。这里把四种状态分开。
 */
export function ReadGate({
  query,
  method,
  capability,
  loading,
  children,
}: {
  query: QueryLike
  method: string
  capability?: string
  loading?: string
  children: ReactNode
}) {
  const attached = useConnection((state) => state.attached)
  if (!attached) return <NotConnected method={method} />
  const failure = failureOf(query)
  if (failure === 'ready') return <>{children}</>
  return (
    <QueryFallback
      failure={failure}
      error={query.error}
      {...(capability ? { capability } : {})}
      {...(loading ? { loading } : {})}
    />
  )
}
