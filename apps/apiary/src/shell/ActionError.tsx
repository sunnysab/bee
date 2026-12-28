import { rpcCode } from '../lib/query'

export function actionError(code: string | undefined): { title: string; message: string } {
  switch (code) {
    case 'RESULT_UNKNOWN':
      return { title: '操作结果未知', message: '请保留原请求标识并核对结果，不要重复提交。' }
    case 'PERMISSION_DENIED':
      return { title: '操作未被接受', message: '需要管理员权限，或当前配置的签名已失效。请联系网络管理员。' }
    case 'CONFLICT':
    case 'STALE_VERSION':
      return { title: '操作发生冲突', message: '请刷新后重试。' }
    case 'RESOURCE_EXHAUSTED':
      return { title: '操作未完成', message: '当前无法执行，稍后重试。' }
    case 'MISSING_DEPENDENCY':
      return { title: '操作未完成', message: '还需要先完成其它变更。' }
    case 'SIGNER_UNAVAILABLE':
      return { title: '无法签署', message: '请联系网络管理员。' }
    case 'INVALID_ARGUMENT':
      return { title: '输入无效', message: '请检查输入后重试。' }
    default:
      return { title: '操作未完成', message: '请稍后重试。' }
  }
}

export function ActionError({ error }: { error: unknown }) {
  const { title, message } = actionError(rpcCode(error))
  return <div role="alert" className="rounded-lg bg-[var(--surface)] p-4 text-[var(--destructive-text)]"><strong>{title}</strong><div>{message}</div></div>
}
