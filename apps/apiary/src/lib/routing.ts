/**
 * `config.get` 的 `[routing]` 段解析。
 *
 * 这里只读本机声明，不做任何补全：字段缺失就是缺失，不用默认值假装后端给过。
 * 运行时解析（哪些前缀胜出、哪些被冲突压制）没有任何 RPC 暴露，因此不在这里推导。
 */

export interface RoutingGrant {
  advertiser: string
  group: string
  prefix: string
}

export interface RoutingPublication {
  prefix: string
  group: string
  mode: string
  metric: number
  masquerade: boolean
  ttl_secs: number
}

export interface RoutingDeclaration {
  intervalMs: number | null
  acceptSubnets: boolean
  acceptedGroups: string[]
  blockedPrefixes: string[]
  exitNode: string | null
  exitAllowLan: boolean
  grants: RoutingGrant[]
  publish: RoutingPublication[]
}

/** 读 `config.config.routing`；整段缺省时返回 null，表示本机不参与路由广告。 */
export function readRouting(config: Record<string, unknown>): RoutingDeclaration | null {
  const value = config['routing']
  if (!value || typeof value !== 'object') return null
  const section = value as Record<string, unknown>

  const grants: RoutingGrant[] = Array.isArray(section['grants'])
    ? section['grants'].flatMap((item): RoutingGrant[] => {
        if (!item || typeof item !== 'object') return []
        const { advertiser, group, prefix } = item as Record<string, unknown>
        if (typeof advertiser !== 'string' || typeof group !== 'string' || typeof prefix !== 'string') {
          return []
        }
        return [{ advertiser, group, prefix }]
      })
    : []

  const publish: RoutingPublication[] = Array.isArray(section['publish'])
    ? section['publish'].flatMap((item): RoutingPublication[] => {
        if (!item || typeof item !== 'object') return []
        const entry = item as Record<string, unknown>
        const { prefix, group, mode, metric, masquerade, ttl_secs } = entry
        if (typeof prefix !== 'string' || typeof group !== 'string') return []
        return [
          {
            prefix,
            group,
            mode: typeof mode === 'string' ? mode : '—',
            metric: typeof metric === 'number' && Number.isFinite(metric) ? metric : 0,
            masquerade: masquerade === true,
            ttl_secs: typeof ttl_secs === 'number' && Number.isFinite(ttl_secs) ? ttl_secs : 0,
          },
        ]
      })
    : []

  const interval = section['interval_ms']
  const exit = section['exit_node']

  return {
    intervalMs: typeof interval === 'number' && Number.isFinite(interval) ? interval : null,
    acceptSubnets: section['accept_subnets'] === true,
    acceptedGroups: Array.isArray(section['accepted_groups'])
      ? section['accepted_groups'].filter((item): item is string => typeof item === 'string')
      : [],
    blockedPrefixes: Array.isArray(section['blocked_prefixes'])
      ? section['blocked_prefixes'].filter((item): item is string => typeof item === 'string')
      : [],
    exitNode: typeof exit === 'string' ? exit : null,
    exitAllowLan: section['exit_allow_lan'] === true,
    grants,
    publish,
  }
}
