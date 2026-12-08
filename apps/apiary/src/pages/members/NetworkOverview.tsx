import { useMembers, usePaths, useTelemetry } from '../../api/queries'
import { useNodeStatus } from '../../state/connection'
import { formatBytes } from '../../lib/format'
import { failureOf } from '../../lib/query'
import { counterValue } from '../../lib/telemetry'

export function NetworkOverview() {
  const members = useMembers()
  const paths = usePaths()
  const telemetry = useTelemetry()
  const node = useNodeStatus()
  const membersReady = failureOf(members) === 'ready'
  const pathsReady = failureOf(paths) === 'ready'
  const memberItems = members.data?.items ?? []
  const pathItems = paths.data?.items ?? []
  const localId = node.data?.node_id
  const reachable = membersReady && pathsReady && localId !== undefined ? memberItems.filter((member) => member.node === localId || pathItems.some((path) => path.peer === member.node)).length : null
  const sent = counterValue(telemetry.data, 'bytes_sent_total')
  const received = counterValue(telemetry.data, 'bytes_received_total')
  const traffic = sent === null || received === null ? null : sent + received

  return <details open className="rounded-xl bg-[var(--panel)] p-4">
    <summary className="cursor-pointer text-lg font-semibold">网络概览</summary>
    <div className="mt-4 grid grid-cols-2 gap-4 sm:grid-cols-4">
      <div><div className="text-[var(--muted-fg)]">成员</div><strong className="text-xl">{membersReady ? memberItems.length : '—'}</strong></div>
      <div><div className="text-[var(--muted-fg)]">可达</div><strong className="text-xl">{reachable ?? '—'}</strong></div>
      <div><div className="text-[var(--muted-fg)]">路径</div><strong className="text-xl">{pathsReady ? pathItems.length : '—'}</strong></div>
      <div><div className="text-[var(--muted-fg)]">流量总量</div><strong className="text-xl">{formatBytes(traffic)}</strong></div>
    </div>
    <p className="mt-4 text-[var(--muted-fg)]">只连接了一个网络</p>
  </details>
}
