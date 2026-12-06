import type { ReactNode } from 'react'
import { Clock, GitCompareArrows, Route, ShieldAlert, TriangleAlert } from 'lucide-react'
import { useConfig, useRoutingObservation } from '../../api/queries'
import { formatRemaining, shortHex } from '../../lib/format'
import { readRouting } from '../../lib/routing'
import type { RoutingObservation } from '../../api/types'
import { Empty, Metric, MetricCell, MetricRow, Section, StatusText } from '../../shell/primitives'
import { failureOf } from '../../lib/query'
import { QueryFallback } from '../../shell/queryState'

/**
 * 路由：运行时候选/冲突在上，本机 `[routing]` 声明在下。
 *
 * 运行时来自 `observability.routing`（一次快照）；声明来自 `config.get`。
 * 两者字段都可能缺失，缺什么显示 `—`，不用默认值冒充后端给过的数据。
 * 编辑需要重启节点，没有安全的写入通道，因此本 tab 不做编辑。
 */
export function RoutingTab() {
  const config = useConfig()
  const observation = useRoutingObservation()
  const routing = config.data ? readRouting(config.data.config) : null
  const runtime = observation.data?.items?.[0]?.routing ?? null
  const configFailure = failureOf(config)
  const observationFailure = failureOf(observation)

  // 读不到配置时不能说「本机没有 [routing] 段」；读不到观察时不能说「本机未启用路由广告」。
  if (configFailure !== 'ready') {
    return (
      <QueryFallback
        failure={configFailure}
        error={config.error}
        capability="MANAGE_PEERING"
        loading="读取本机配置…"
      />
    )
  }
  if (observationFailure !== 'ready') {
    return (
      <QueryFallback
        failure={observationFailure}
        error={observation.error}
        capability="DELEGATE_ADMIN"
        loading="读取路由运行时观察…"
      />
    )
  }

  return (
    <>
      <RuntimeSection observation={runtime} receivedAt={observation.dataUpdatedAt} />

      {routing === null ? (
        <Empty>
          本机没有 <span className="font-mono">[routing]</span> 段，不参与路由广告。
        </Empty>
      ) : (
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

          <Section title="网关角色" meta="由 publish 决定，不由远端广告">
            <p className="text-[15px]">
              {!routing || routing.publish.length === 0
                ? '本机不发布任何前缀，因此不转发、不做 NAT。'
                : `本机发布 ${routing.publish.map((item) => `${item.prefix}/${item.group}`).join('、')}，内核转发与 NAT 只为这些前缀开启。`}
            </p>
          </Section>
        </>
      )}
    </>
  )
}

/** 运行时：候选/选择/冲突/期限/物化。字段缺失一律显示 `—`。 */
function RuntimeSection({
  observation,
  receivedAt,
}: {
  observation: RoutingObservation | null
  receivedAt: number
}) {
  // 走到这里查询已经成功：`routing: null` 是节点自己报告的「未启用」，不是读失败。
  if (!observation) {
    return (
      <Section title="运行时" icon={<GitCompareArrows size={16} strokeWidth={1.75} />}>
        <Empty>本机未启用路由广告，没有运行时数据。</Empty>
      </Section>
    )
  }

  const candidates = observation.candidates ?? []
  const routes = observation.routes ?? []
  const conflicts = observation.conflicts ?? []
  const expiries = (observation.expiries ?? []).slice().sort(
    (left, right) => (left.expires ?? 0) - (right.expires ?? 0),
  )
  const refused = Object.entries(observation.refused ?? {})
  const nowMs = Date.now()
  const behind =
    typeof observation.materialized === 'number' &&
    typeof observation.version === 'number' &&
    observation.materialized < observation.version

  return (
    <>
      <Section
        title="运行时"
        icon={<GitCompareArrows size={16} strokeWidth={1.75} />}
        meta={snapshotAge(receivedAt, nowMs)}
      >
        <MetricRow>
          <MetricCell>
            <Metric
              label="候选"
              icon={<GitCompareArrows size={16} strokeWidth={1.75} />}
              value={dash(candidates.length)}
              sub="已接受的广告"
            />
          </MetricCell>
          <MetricCell>
            <Metric
              label="已选路由"
              icon={<Route size={16} strokeWidth={1.75} />}
              value={dash(routes.length)}
              sub={`active ${routes.filter((route) => route.status === 'active').length}`}
            />
          </MetricCell>
          <MetricCell>
            <Metric
              label="冲突"
              icon={<TriangleAlert size={16} strokeWidth={1.75} />}
              value={dash(conflicts.length)}
            />
          </MetricCell>
        </MetricRow>
      </Section>

      {conflicts.length > 0 ? (
        <Section title="冲突" icon={<TriangleAlert size={16} strokeWidth={1.75} />} meta={`${conflicts.length} 项`}>
          <ul className="flex flex-col gap-2">
            {conflicts.map((conflict) => (
              <li
                key={`${conflict.prefix}/${conflict.groups?.join(',')}`}
                className="flex flex-wrap items-baseline gap-x-4 gap-y-1 rounded-[var(--radius-group)] px-1 py-2 hover:bg-[var(--hover)]"
              >
                <span className="font-mono text-[15px] text-[var(--destructive-text)]">
                  {conflict.prefix ?? '—'}
                </span>
                <span className="text-[12.5px] text-[var(--muted-fg)]">
                  {(conflict.groups ?? []).join(' · ') || '—'}
                </span>
              </li>
            ))}
          </ul>
        </Section>
      ) : null}

      <Section
        title="到期"
        icon={<Clock size={16} strokeWidth={1.75} />}
        meta={expiries.length === 0 ? '没有在途广告' : `${expiries.length} 条`}
      >
        {expiries.length === 0 ? (
          <Empty>没有已接受的广告窗口。</Empty>
        ) : (
          <ul className="flex flex-col gap-2">
            {expiries.map((item) => {
              const expiresMs = (item.expires ?? 0) * 1000
              const expired = expiresMs <= nowMs
              return (
                <li
                  key={`${item.prefix}/${item.group}/${item.advertiser}`}
                  className="flex flex-wrap items-baseline gap-x-4 gap-y-1 rounded-[var(--radius-group)] px-1 py-2 hover:bg-[var(--hover)]"
                >
                  <span className="font-mono text-[15px]">{item.prefix ?? '—'}</span>
                  <span className="text-[12.5px] text-[var(--muted-fg)]">
                    {item.group ?? '—'} · {item.advertiser ? shortHex(item.advertiser, 8, 6) : '—'}
                  </span>
                  <span
                    className={`ml-auto text-[12.5px] ${
                      expired ? 'text-[var(--destructive-text)]' : 'text-[var(--muted-fg)]'
                    }`}
                  >
                    {item.expires === undefined
                      ? '—'
                      : expired
                        ? '已过期'
                        : `还有 ${formatRemaining(expiresMs - nowMs)}`}
                  </span>
                </li>
              )
            })}
          </ul>
        )}
      </Section>

      <Section title="物化" icon={<GitCompareArrows size={16} strokeWidth={1.75} />}>
        <dl className="flex flex-col gap-1">
          <Row label="version" mono>
            {dash(observation.version)}
          </Row>
          <Row label="materialized" mono>
            {dash(observation.materialized)}
          </Row>
          <Row label="数据面">
            {observation.materialized === undefined || observation.version === undefined ? (
              '—'
            ) : behind ? (
              <StatusText tone="destructive">未跟上 · materialized &lt; version</StatusText>
            ) : (
              <StatusText tone="success">已跟上</StatusText>
            )}
          </Row>
          <Row label="withdrawn">{dash(observation.withdrawn)}</Row>
          <Row label="refused">
            {refused.length === 0
              ? '0'
              : refused.map(([reason, count]) => `${reason} ${count}`).join(' · ')}
          </Row>
          <Row label="exit_node" mono>
            {observation.exit_node ? shortHex(observation.exit_node, 10, 6) : '未指定'}
          </Row>
          <Row label="exit_allow_lan">
            {observation.exit_allow_lan === undefined
              ? '—'
              : observation.exit_allow_lan
                ? '允许'
                : '不允许'}
          </Row>
        </dl>
      </Section>
    </>
  )
}

/**
 * 快照时刻：按取回时间差措辞，不暴露 `now_ms` 这类实现计数器。
 *
 * `now_ms` 是节点自己的单调毫秒（`routing.rs` 的 `advance` 取最大值），不是墙上时钟，
 * 与本地时间比较没有意义，因此这里只用查询的实际取回时间。
 */
function snapshotAge(receivedAt: number, now: number): string {
  if (!receivedAt) return '10s 刷新'
  const seconds = Math.max(0, Math.round((now - receivedAt) / 1000))
  const age = seconds < 5 ? '刚刚' : seconds < 60 ? `${seconds} 秒前` : `${Math.round(seconds / 60)} 分钟前`
  return `快照 ${age} · 10s 刷新`
}

/** 缺失字段显示 `—`，不把 undefined 记成 0。 */
function dash(value: number | undefined): string {
  return typeof value === 'number' ? String(value) : '—'
}


function Row({ label, mono = false, children }: { label: string; mono?: boolean; children: ReactNode }) {
  return (
    <div className="flex min-h-9 items-center gap-4 py-1">
      <dt className="w-[180px] shrink-0 text-[12.5px] text-[var(--muted-fg)]">{label}</dt>
      <dd className={`min-w-0 flex-1 text-[15px] ${mono ? 'font-mono' : ''}`}>{children}</dd>
    </div>
  )
}
