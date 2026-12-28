import type { BatchOutcome } from './draft'
import { Dot } from '../shell/primitives'

export function StatusStrip({ entry }: { entry: BatchOutcome }) {
  const committed = entry.state === 'committed'
  const unknown = entry.state === 'unknown'
  const effect = entry.materialized === undefined ? '生效状态未知' : entry.materialized ? '已生效' : '尚未生效'
  return <ol className="flex flex-wrap items-center gap-x-4 gap-y-1 text-[12.5px]">
    <li className="flex items-center gap-2"><Dot tone={unknown ? 'warning' : 'success'} /><span>{unknown ? '结果未知' : committed ? '已提交' : '已受理，等待确认'}</span></li>
    {committed ? <li className="flex items-center gap-2"><Dot tone={entry.materialized ? 'success' : 'idle'} /><span>{effect}</span></li> : null}
    <li className="flex items-center gap-2"><Dot tone="idle" /><span>其他成员状态未知</span></li>
  </ol>
}
