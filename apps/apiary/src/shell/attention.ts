import { useMemo } from 'react'
import { useConfig, useMembers, usePaths, useTelemetry } from '../api/queries'
import { useNodeStatus } from '../state/connection'
import { visibleAttentionItems } from '../lib/attention'
import type { AttentionItem } from '../lib/attention'
import { useManagementStop } from './capacity'

export type { AttentionItem } from '../lib/attention'

/** 「需要关注」的数据源就绪情况：读不到时概览与铃都不能说「没有需要处理的事项」。 */
export interface AttentionState {
  items: AttentionItem[]
  loading: boolean
  /** 至少一份依据读不到（含权限拒绝）；此时空列表不等于「没有问题」。 */
  unreadable: boolean
  /** 管理面停止（含瞬时 `busy`）：横幅已经在解释，条目里不再重复。 */
  governanceStopped: boolean
}

/**
 * 「需要关注」只从已读取的本机事实推导，最多三条；没有可操作项时为空。
 *
 * 概览与顶栏铃共用同一来源，所以「管理面停止时不再重复横幅」的裁剪也在这里做，
 * 而不是让两个调用方各裁一次。判定见 [`visibleAttentionItems`](../lib/attention.ts)。
 */
export function useAttention(): AttentionState {
  const node = useNodeStatus()
  const members = useMembers()
  const paths = usePaths()
  const config = useConfig()
  const telemetry = useTelemetry(10_000)
  const governanceStopped = useManagementStop() !== null

  const items = useMemo<AttentionItem[]>(
    () =>
      visibleAttentionItems(
        {
          node: node.data,
          members: { data: members.data, error: members.error },
          paths: { data: paths.data, error: paths.error },
          config: { data: config.data },
          telemetry: { data: telemetry.data },
        },
        governanceStopped,
      ),
    [
      config.data,
      members.data,
      members.error,
      node.data,
      paths.data,
      paths.error,
      governanceStopped,
      telemetry.data,
    ],
  )

  const loading =
    node.isLoading || members.isLoading || paths.isLoading || config.isLoading || telemetry.isLoading
  const unreadable = members.error !== null || paths.error !== null
  return { items, loading, unreadable, governanceStopped }
}
