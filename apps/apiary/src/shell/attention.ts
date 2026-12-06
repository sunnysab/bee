import { useMemo } from 'react'
import { useConfig, useMembers, usePaths, useTelemetry } from '../api/queries'
import { useNodeStatus } from '../state/connection'
import type { DotTone } from './primitives'

export interface AttentionItem {
  id: string
  tone: DotTone
  text: string
  to: string
  tab?: string
}

/** 「需要关注」的数据源就绪情况：读不到时概览与铃都不能说「没有需要处理的事项」。 */
export interface AttentionState {
  items: AttentionItem[]
  loading: boolean
  /** 至少一份依据读不到（含权限拒绝）；此时空列表不等于「没有问题」。 */
  unreadable: boolean
}

/**
 * 「需要关注」只从已读取的本机事实推导，最多三条；没有可操作项时为空。
 * 概览与顶栏铃共用同一来源。
 *
 * 成员与路径读不到时不会静默吞掉：各出一条「读不到」的条目，而不是让页面显示
 * 「没有需要处理的事项」。这两份数据是「到期票据 / 策略回落 / 无路径」的全部依据，
 * 缺任何一份，空列表都不再是事实。
 */
export function useAttention(): AttentionState {
  const node = useNodeStatus()
  const members = useMembers()
  const paths = usePaths()
  const config = useConfig()
  const telemetry = useTelemetry(10_000)

  const items = useMemo<AttentionItem[]>(() => {
    const result: AttentionItem[] = []
    const now = Date.now() / 1000
    const memberItems = members.data?.items ?? []
    const pathItems = paths.data?.items ?? []
    // 读不到 ≠ 没有：权限拒绝与读取失败都在这里转成一条可操作（点进对应页）的条目。
    if (members.error) {
      result.push({
        id: 'members-unreadable',
        tone: 'destructive',
        text: '读不到本机成员：到期票据与成员概况无法判断',
        to: '/members',
      })
    }
    if (paths.error) {
      result.push({
        id: 'paths-unreadable',
        tone: 'destructive',
        text: '读不到本机路径：回落与活跃路径无法判断',
        to: '/nodes',
        tab: 'paths',
      })
    }
    const expiring = memberItems.filter((member) => {
      const expires = Number(member.expires)
      return Number.isFinite(expires) && expires > 0 && expires - now <= 24 * 3600
    })
    if (expiring.length > 0) {
      result.push({
        id: 'tickets-expiring',
        tone: 'warning',
        text: `${expiring.length} 张成员票据 24 小时内到期`,
        to: '/members',
        tab: 'tickets',
      })
    }

    const fallbacks = pathItems.filter((path) => path.fallback_reason !== null)
    if (fallbacks.length > 0) {
      result.push({
        id: 'path-fallback',
        tone: 'warning',
        text: `${fallbacks.length} 条路径发生策略回落`,
        to: '/nodes',
        tab: 'paths',
      })
    }

    if (config.data?.effective.state === 'degraded') {
      result.push({
        id: 'config-degraded',
        tone: 'destructive',
        text: '本机配置处于降级状态',
        to: '/config',
      })
    }

    // 「没配治理面」与「本机视图未就绪」是两件事：前者没有任何写操作可恢复，文案
    // 不能说成「稍等」，也不该指向提交日志（那里同样读不到）。`management_ready`
    // 只描述本机，不断言其他成员是否收到，所以这里也不写「已同步/已扩散」。
    if (node.data?.management?.enabled === false) {
      result.push({
        id: 'management-disabled',
        tone: 'warning',
        text: '本机未配置治理面，管理读写全部不可用',
        to: '/config',
      })
    } else if (node.data?.management_ready === false) {
      result.push({
        id: 'management-unready',
        tone: 'destructive',
        text: '本机治理视图未就绪，写操作不可用',
        to: '/config-sync',
        tab: 'commits',
      })
    }

    if (memberItems.length > 1 && pathItems.length === 0 && node.data) {
      result.push({
        id: 'no-paths',
        tone: 'warning',
        text: '存在成员但没有活跃路径',
        to: '/diagnostics',
        tab: 'trace',
      })
    }

    if (telemetry.data && telemetry.data.snapshot.enabled === false) {
      result.push({
        id: 'telemetry-off',
        tone: 'idle',
        text: '遥测采集已关闭，图表无数据来源',
        to: '/observability',
      })
    }

    const rank: Record<DotTone, number> = {
      destructive: 0,
      warning: 1,
      honey: 2,
      success: 3,
      idle: 4,
    }
    return result.sort((a, b) => rank[a.tone] - rank[b.tone]).slice(0, 3)
  }, [
    config.data,
    members.data,
    members.error,
    node.data,
    paths.data,
    paths.error,
    telemetry.data,
  ])

  const loading =
    node.isLoading || members.isLoading || paths.isLoading || config.isLoading || telemetry.isLoading
  const unreadable = members.error !== null || paths.error !== null
  return { items, loading, unreadable }
}
