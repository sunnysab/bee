import type { NodeStatus, PeeringMapping, PeeringPurposeStatus, PeeringRelationStatus } from '../../api/types'
import { formatBytes } from '../../lib/format'
import { Empty, FactRow, Section, StatusText } from '../../shell/primitives'

const preferences = { auto: '自动选择', kernel: '指定内核', userspace: '指定用户态' }

function fallbackReason(code: string) {
  switch (code) {
    case 'DCO_FAMILY_NOT_FOUND': return '未找到 bee_dco 的 Generic Netlink family'
    case 'DCO_FEATURES_UNSUPPORTED': return '内核不支持所需的角色或地址族'
    case 'DCO_PERMISSION_DENIED': return '系统拒绝内核能力查询'
    case 'DCO_CHECK_TIMEOUT': return '内核能力查询超时'
    default: return '未知原因'
  }
}

function RolePreference({ label, role }: { label: string; role: NodeStatus['kernel_endpoint'] }) {
  const requested = role?.requested
  const reason = role?.fallback_reason
  if (requested === null && !reason) return null
  return (
    <FactRow label={label}>
      {requested ? `${preferences[requested] ?? '未知策略'}（${requested}）` : '未报告'}
      {reason && (
        <span className="mt-1 block [overflow-wrap:anywhere]">
          <StatusText tone="warning">回退原因 · {fallbackReason(reason)}（{reason}）</StatusText>
        </span>
      )}
    </FactRow>
  )
}

function selection(node: NodeStatus) {
  const endpoint = node.kernel_endpoint?.enabled
  const relay = node.kernel_relay?.enabled
  if (typeof endpoint !== 'boolean' || typeof relay !== 'boolean') return '未报告完整选择'
  if (endpoint && relay) return '内核端点与中继同时启用，无法确定'
  if (!endpoint && !relay) return '用户态'
  const role = endpoint ? '内核端点' : '内核中继'
  const active = endpoint ? node.kernel_endpoint?.active : node.kernel_relay?.active
  if (typeof active !== 'boolean') return role
  return `${role} · ${active ? '活跃' : '未活跃'}`
}

function handshake(state: string) {
  switch (state) {
    case 'established': return <StatusText tone="success">已建立</StatusText>
    case 'handshaking': return '握手中'
    case 'waiting': return '等待握手'
    case 'not_applicable': return '不适用'
    default: return state ?? '—'
  }
}

function GatewaySelection({ mapping }: { mapping: PeeringMapping }) {
  const { gateway_candidates, selected_gateway, selected_context } = mapping
  if (!gateway_candidates) return null
  return (
    <>
      {selected_gateway === null && selected_context === null ? (
        <FactRow label="成员选择">
          <StatusText tone="warning">未选中网关</StatusText>
        </FactRow>
      ) : (
        <>
          <FactRow label="已选网关" mono>{selected_gateway ?? '未报告'}</FactRow>
          <FactRow label="已选上下文" mono>{selected_context ?? '未报告'}</FactRow>
        </>
      )}
      <p className="py-2 text-sm text-[var(--muted-fg)]">
        可达性公告和成员选择都不能证明业务已获授权。请按已选上下文核对两侧网关的会话和转发规则。
      </p>
      <ul className="flex flex-col gap-2">
        {gateway_candidates.map(({ gateway, context, advertised }) => (
          <li key={`${gateway}/${context}`} className="rounded-[var(--radius-group)] bg-[var(--hover)] px-3 py-2">
            <div className="flex flex-wrap items-center gap-3 text-sm">
              {gateway === selected_gateway && context === selected_context && (
                <StatusText tone="honey">成员已选</StatusText>
              )}
              可达性公告 · {advertised == null ? '未报告' : advertised ? '有效' : '未见有效公告'}
            </div>
            <FactRow label="候选网关" mono>{gateway}</FactRow>
            <FactRow label="候选上下文" mono>{context}</FactRow>
          </li>
        ))}
      </ul>
    </>
  )
}

const purposeNames: Array<[keyof Pick<PeeringRelationStatus, 'discovery' | 'access' | 'relay' | 'resources'>, string]> = [
  ['discovery', '发现'],
  ['access', '访问'],
  ['relay', '中继'],
  ['resources', '资源'],
]

function purposeLabel(purpose: PeeringPurposeStatus) {
  if (purpose.approved) return '已批准'
  switch (purpose.state) {
    case 'relation_revoked': return '关系已撤销'
    case 'relation_expired': return '关系已过期'
    case 'relation_not_yet_active': return '关系未生效'
    case 'policy_missing': return '策略缺失'
    case 'policy_disabled': return '策略关闭'
    case 'policy_expired': return '策略过期'
    default: return purpose.state
  }
}

function purposeTone(purpose: PeeringPurposeStatus) {
  return purpose.approved ? 'success' as const : 'warning' as const
}

export function DataplaneTab({ node }: { node: NodeStatus }) {
  const { kernel_dataplane: kernel, peering } = node
  const mappings = peering?.mappings
  const relations = peering?.relations
  return (
    <>
      <Section title="本机数据面" meta="每 10 秒刷新">
        <div>
          <RolePreference label="端点策略" role={node.kernel_endpoint} />
          <RolePreference label="中继策略" role={node.kernel_relay} />
          <FactRow label="节点选择">{selection(node)}</FactRow>
          {kernel?.error ? (
            <FactRow label="内核查询失败" mono>
              <StatusText tone="destructive">{kernel.error}</StatusText>
            </FactRow>
          ) : kernel ? (
            <>
              <FactRow label="内核绑定">
                {kernel.mode ?? '—'} · {kernel.active == null ? '—' : kernel.active ? '已激活' : '未激活'}
              </FactRow>
              {kernel.mode === 'endpoint' && (
                <FactRow label="有效对端">{kernel.active_endpoints ?? '—'}</FactRow>
              )}
              {kernel.counters && (
                <details className="py-2">
                  <summary className="cursor-pointer text-sm">内核计数器</summary>
                  {Object.entries(kernel.counters).map(([name, value]) => (
                    <FactRow key={name} label={name} mono>{value}</FactRow>
                  ))}
                </details>
              )}
            </>
          ) : (
            <FactRow label="内核绑定">{kernel === null ? '无绑定' : '未报告'}</FactRow>
          )}
        </div>
      </Section>
      <Section title="跨网映射" meta={mappings ? `${mappings.length} 条` : undefined}>
        {mappings?.length ? mappings.map((mapping) => {
          const { role, traffic, last_rejection } = mapping
          return (
            <article key={mapping.context} className="border-t border-[var(--border)] py-2">
              <FactRow label={mapping.gateway_candidates ? '主网关上下文' : '跨网上下文'} mono>
                {mapping.context ?? '—'}
              </FactRow>
              <FactRow label="本机角色">
                {role === 'gateway' ? '网关' : role === 'member' ? '普通成员' : role ?? '—'}
              </FactRow>
              <FactRow label={mapping.gateway_candidates ? '本地主网关' : '本地网关'} mono>
                {mapping.local_gateway ?? '—'}
              </FactRow>
              <GatewaySelection mapping={mapping} />
              <FactRow label="网关握手">{handshake(mapping.handshake)}</FactRow>
              <FactRow label="最后拒绝" mono>
                {last_rejection ? (
                  <StatusText tone="destructive">{last_rejection}</StatusText>
                ) : last_rejection === null ? '无' : '—'}
              </FactRow>
              {traffic && (
                <>
                  <FactRow label="跨网发送">{traffic.tx_frames ?? '—'} 帧 · {formatBytes(traffic.tx_bytes)}</FactRow>
                  <FactRow label="跨网接收">{traffic.rx_frames ?? '—'} 帧 · {formatBytes(traffic.rx_bytes)}</FactRow>
                </>
              )}
            </article>
          )
        }) : (
          <Empty>{peering?.configured === false ? '本机未配置跨网映射。' : '节点未报告跨网映射详情。'}</Empty>
        )}
      </Section>
      {relations?.length ? (
        <Section title="统一跨网关系" meta={`${relations.length} 条`}>
          {relations.map((relation) => (
            <article key={relation.relation} className="border-t border-[var(--border)] py-2">
              <FactRow label="关系 ID" mono>{relation.relation}</FactRow>
              <FactRow label="远端网络 / 根" mono>
                {relation.remote_network} / {relation.remote_root}
              </FactRow>
              <FactRow label="关系状态">
                <StatusText tone={relation.active ? 'success' : 'warning'}>
                  {relation.active ? '有效' : '未生效'}
                </StatusText>
                {' · '}第 {relation.generation} 代
              </FactRow>
              {purposeNames.map(([key, label]) => {
                const purpose = relation[key]
                return (
                  <FactRow key={key} label={`${label}用途`}>
                    <StatusText tone={purposeTone(purpose)}>{purposeLabel(purpose)}</StatusText>
                    {' · '}版本 {purpose.version} · {purpose.rules} 条规则
                  </FactRow>
                )
              })}
              <FactRow label="材料">
                本网成员凭据 {relation.local_member_credential ? '已持有' : '缺失'}
                {' · '}对端访问凭据 {relation.peer_access_credentials ?? 0}
                {' · '}目录 {relation.has_directory ? '已缓存' : '未缓存'}
                {' · '}远端成员 {relation.remote_members ?? 0}
                {' · '}候选 {relation.peer_candidates ?? 0}
              </FactRow>
              <FactRow label="会话">
                成员 {relation.member_sessions}
                {' · '}关系 {relation.relation_sessions ?? 0}
                {' · '}隐私 {relation.privacy_member_sessions ?? 0}
                {' · '}网关 {relation.gateway_sessions}
              </FactRow>
              <FactRow label="路径">
                就绪 {relation.ready_paths ?? 0}
                {' · '}转发路由 {relation.forward_routes ?? 0}
                {' · '}活跃流 {relation.active_flows ?? 0}
                {' · '}
                <StatusText tone={relation.selected_path ? 'success' : 'warning'}>
                  {relation.selected_path ? '已为流选路' : '尚未为流选路'}
                </StatusText>
              </FactRow>
              <FactRow label="转发计数">
                {relation.forwarded_frames} 帧 · {formatBytes(relation.forwarded_bytes)}
                {' · '}目标交付 {relation.target_delivered != null ? relation.target_delivered : '未知'}
              </FactRow>
              {relation.missing.length > 0 && (
                <FactRow label="缺失环节" mono>
                  <StatusText tone="warning">{relation.missing.join(', ')}</StatusText>
                </FactRow>
              )}
            </article>
          ))}
        </Section>
      ) : null}
    </>
  )
}
