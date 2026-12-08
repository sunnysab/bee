import type { Head } from '../api/types'
import { Dot } from '../shell/primitives'

export interface StatusLayers {
  accepted: boolean
  queued: boolean
  committed: boolean
  materialized: boolean
  commit: { seq: string; commit_id: string } | null
  head: Head | null
  localRoot: boolean
  opId: string | null
}

export function StatusStrip({ layers, compact = false }: { layers: StatusLayers; compact?: boolean }) {
  return <ol className={compact ? 'flex flex-wrap items-center gap-x-4 gap-y-1 text-[12.5px]' : 'flex flex-col gap-1'}>
    <li className="flex items-center gap-2"><Dot tone={layers.accepted ? 'success' : 'idle'} /><span>{layers.accepted ? layers.queued ? '等待确认' : '已受理' : '未提交'}</span></li>
    <li className="flex items-center gap-2"><Dot tone={layers.committed ? 'success' : 'idle'} /><span>{layers.committed ? layers.materialized ? '已生效' : '已提交' : '等待提交'}</span></li>
    <li className="flex items-center gap-2"><Dot tone="idle" /><span>其他成员状态未知</span></li>
  </ol>
}
