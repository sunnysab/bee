/**
 * 「需要关注」的纯逻辑：从已读取的本机事实构造条目，以及治理面停止时的裁剪。
 *
 * 不碰 React：`node --test` 直接覆盖组合场景。页面与顶栏铃只做排版。
 */
import type { ConfigView, MemberRecord, NodeStatus, Page, PathRecord, StatisticsView } from '../api/types'
import type { ManagementStop } from './capacity'
import type { DotTone } from '../shell/primitives'

export interface AttentionItem {
  id: string
  tone: DotTone
  text: string
  to: string
  tab?: string
}

/** 推导「需要关注」所需的已读取事实；查询对象按 `data` / `error` 拆开，便于纯函数测试。 */
export interface AttentionFacts {
  node: NodeStatus | undefined
  members: { data?: Page<MemberRecord> | undefined; error: unknown }
  paths: { data?: Page<PathRecord> | undefined; error: unknown }
  config: { data?: ConfigView | undefined }
  telemetry: { data?: StatisticsView | undefined }
}

const RANK: Record<DotTone, number> = {
  destructive: 0,
  warning: 1,
  honey: 2,
  success: 3,
  idle: 4,
}

/**
 * 「需要关注」只从已读取的本机事实推导，最多三条；没有可操作项时为空。
 *
 * 成员与路径读不到时不会静默吞掉：各出一条「读不到」的条目，而不是让页面显示
 * 「没有需要处理的事项」。这两份数据是「到期票据 / 策略回落 / 无路径」的全部依据，
 * 缺任何一份，空列表都不再是事实。
 */
export function attentionItemsOf(
  facts: AttentionFacts,
  now = Date.now() / 1000,
): AttentionItem[] {
  const result: AttentionItem[] = []
  const memberItems = facts.members.data?.items ?? []
  const pathItems = facts.paths.data?.items ?? []
  // 读不到 ≠ 没有：权限拒绝与读取失败都在这里转成一条可操作（点进对应页）的条目。
  if (facts.members.error) {
    result.push({
      id: 'members-unreadable',
      tone: 'destructive',
      text: '读不到本机成员：到期票据与成员概况无法判断',
      to: '/members',
    })
  }
  if (facts.paths.error) {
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

  if (facts.config.data?.effective.state === 'degraded') {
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
  if (facts.node?.management?.enabled === false) {
    result.push({
      id: 'management-disabled',
      tone: 'warning',
      text: '本机未配置治理面，管理读写全部不可用',
      to: '/config',
    })
  } else if (facts.node?.management_ready === false) {
    result.push({
      id: 'management-unready',
      tone: 'destructive',
      text: '本机治理视图未就绪，写操作不可用',
      to: '/config-sync',
      tab: 'commits',
    })
  }

  if (memberItems.length > 1 && pathItems.length === 0 && facts.node) {
    result.push({
      id: 'no-paths',
      tone: 'warning',
      text: '存在成员但没有活跃路径',
      to: '/diagnostics',
      tab: 'trace',
    })
  }

  if (facts.telemetry.data && facts.telemetry.data.snapshot.enabled === false) {
    result.push({
      id: 'telemetry-off',
      tone: 'idle',
      text: '遥测采集已关闭，图表无数据来源',
      to: '/observability',
    })
  }

  return result.sort((a, b) => RANK[a.tone] - RANK[b.tone]).slice(0, 3)
}

/**
 * 概览页的裁剪：治理面停止（终态或 `busy`）时，全局横幅／整屏门禁已经把「写操作
 * 不可用」说清楚了，页面不再重复「未就绪 / 未配置」这两条。
 *
 * 只裁治理面自身的条目：「读不到本机成员 / 路径」是独立事实，横幅不能替代，
 * 任何停止原因下都必须保留。
 */
export function withoutManagementStop(
  items: AttentionItem[],
  stop: ManagementStop | null,
): AttentionItem[] {
  if (!stop) return items
  return items.filter(
    (item) => item.id !== 'management-unready' && item.id !== 'management-disabled',
  )
}

/**
 * 没有条目时的空态文案。
 *
 * `governanceStopped`（含瞬时 `busy`）说明横幅已经解释了「为什么读不到」，
 * 不能把这种情况说成「没有需要处理的事项」。
 */
export function attentionEmptyText(state: {
  loading: boolean
  governanceStopped: boolean
  unreadable: boolean
}): string {
  if (state.loading) return '读取中…'
  if (state.governanceStopped) return '治理面暂不可用，见上方横幅。'
  if (state.unreadable) return '部分本机事实读不到，无法判断是否有需要处理的事项。'
  return '没有需要处理的事项。'
}
