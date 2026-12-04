import type { ReactNode } from 'react'
import { Route, ShieldAlert } from 'lucide-react'
import { useConfig } from '../../api/queries'
import { shortHex } from '../../lib/format'
import { readRouting } from '../../lib/routing'
import { Empty, Section, StatusText } from '../../shell/primitives'

/**
 * 路由：只读本机 `[routing]` 声明。
 *
 * 运行时的候选、冲突与物化结果没有任何 RPC 暴露（`topology_values` 只转发
 * nodes/links/routes 三个键），所以这里只展示声明本身，不推导“当前是否胜出”。
 * 编辑需要重启节点，没有安全的写入通道，因此本 tab 不做编辑。
 */
export function RoutingTab() {
  const config = useConfig()
  const routing = config.data ? readRouting(config.data.config) : null

  if (!config.data) return <Empty>读取本机配置…</Empty>
  if (!routing) {
    return (
      <Empty>
        本机没有 <span className="font-mono">[routing]</span> 段，不参与路由广告。
      </Empty>
    )
  }

  const preview = routing.publish.map((item) => `${item.prefix}/${item.group}`)

  return (
    <>
      <Section
        title="发布"
        icon={<Route size={16} strokeWidth={1.75} />}
        meta={`${routing.publish.length} 条声明 · 启动时读取，不支持热重载`}
      >
        {routing.publish.length === 0 ? (
          <Empty>没有 publish 声明；本机不作为网关转发或伪装。</Empty>
        ) : (
          <ul className="flex flex-col gap-2">
            {routing.publish.map((item) => (
              <li
                key={`${item.prefix}/${item.group}`}
                className="flex flex-wrap items-baseline gap-x-4 gap-y-1 rounded-[var(--radius-group)] px-1 py-2 hover:bg-[var(--hover)]"
              >
                <span className="font-mono text-[15px]">{item.prefix}</span>
                <span className="text-[12.5px] text-[var(--muted-fg)]">{item.group}</span>
                <span className="text-[12.5px] text-[var(--muted-fg)]">
                  {item.mode} · metric {item.metric} · TTL {item.ttl_secs}s
                </span>
                <span className="ml-auto">
                  {item.masquerade ? (
                    <StatusText tone="honey">masquerade</StatusText>
                  ) : (
                    <span className="text-[12.5px] text-[var(--subtle-fg)]">不伪装</span>
                  )}
                </span>
              </li>
            ))}
          </ul>
        )}
      </Section>

      <Section title="接受" meta={routing.acceptSubnets ? '已开启' : '未开启'}>
        <dl className="flex flex-col gap-1">
          <Row label="accept_subnets">{routing.acceptSubnets ? '是' : '否'}</Row>
          <Row label="accepted_groups">
            {routing.acceptedGroups.length === 0
              ? '不过滤 group'
              : routing.acceptedGroups.join(' · ')}
          </Row>
          <Row label="blocked_prefixes">
            {routing.blockedPrefixes.length === 0
              ? '无'
              : routing.blockedPrefixes.join(' · ')}
          </Row>
          <Row label="exit_node" mono>
            {routing.exitNode ? shortHex(routing.exitNode, 10, 6) : '未指定'}
          </Row>
          <Row label="exit_allow_lan">{routing.exitAllowLan ? '允许' : '不允许'}</Row>
        </dl>
      </Section>

      <Section
        title="授权"
        icon={<ShieldAlert size={16} strokeWidth={1.75} />}
        meta={`${routing.grants.length} 条授权 · 覆盖其更具体的前缀`}
      >
        {routing.grants.length === 0 ? (
          <Empty>没有 grants；本机不为任何成员的广告背书。</Empty>
        ) : (
          <ul className="flex flex-col gap-2">
            {routing.grants.map((grant) => (
              <li
                key={`${grant.advertiser}/${grant.group}/${grant.prefix}`}
                className="flex flex-wrap items-baseline gap-x-4 gap-y-1 rounded-[var(--radius-group)] px-1 py-2 hover:bg-[var(--hover)]"
              >
                <span className="font-mono text-[15px]">{grant.prefix}</span>
                <span className="text-[12.5px] text-[var(--muted-fg)]">{grant.group}</span>
                <span className="ml-auto font-mono text-[12.5px] text-[var(--subtle-fg)]">
                  {shortHex(grant.advertiser, 8, 6)}
                </span>
              </li>
            ))}
          </ul>
        )}
      </Section>

      <Section title="网关角色" meta="由 publish 决定 · 运行时候选与冲突没有 RPC 暴露">
        <p className="text-[15px]">
          {routing.publish.length === 0
            ? '本机不发布任何前缀，因此不转发、不做 NAT。'
            : `本机发布 ${preview.join('、')}，内核转发与 NAT 只为这些前缀开启。`}
        </p>
      </Section>

    </>
  )
}

function Row({ label, mono = false, children }: { label: string; mono?: boolean; children: ReactNode }) {
  return (
    <div className="flex min-h-9 items-center gap-4 py-1">
      <dt className="w-[180px] shrink-0 text-[12.5px] text-[var(--muted-fg)]">{label}</dt>
      <dd className={`min-w-0 flex-1 text-[15px] ${mono ? 'font-mono' : ''}`}>{children}</dd>
    </div>
  )
}
