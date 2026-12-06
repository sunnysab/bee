import { useNavigate, useSearch } from '@tanstack/react-router'
import { useManagementHead, useMembers } from '../../api/queries'
import { useNodeStatus } from '../../state/connection'
import { useNow } from '../../lib/hooks'
import { PageHeader, Tabs } from '../../shell/primitives'
import { failureOf } from '../../lib/query'
import { QueryFallback, ReadGate } from '../../shell/queryState'
import { MembersTab } from './MembersTab'
import { TicketsTab } from './TicketsTab'
import { GovernancePanel } from '../../governance/GovernancePanel'

const TABS = [
  { value: 'members' as const, label: '成员' },
  { value: 'tickets' as const, label: '票据' },
]

/** 成员：成员 / 票据两个 tab，共用 members.list 与本机配置版本。 */
export function MembersPage() {
  const search = useSearch({ from: '/members' }) as { tab?: string }
  const navigate = useNavigate()
  const tab = search.tab === 'tickets' ? 'tickets' : 'members'
  const node = useNodeStatus()
  const members = useMembers()
  const head = useManagementHead()
  const now = useNow(1000)

  const memberItems = members.data?.items ?? []
  const online = memberItems.filter((member) => Number(member.expires) * 1000 > now).length
  // 成员列表是成员页与票据页的共同依据；读不到时两页都不能画成「没有成员」。
  const membersFailure = failureOf(members)

  return (
    <>
      <PageHeader
        title="成员"
        meta={
          node.data
            ? membersFailure === 'ready'
              ? `${memberItems.length} 成员 · ${online} 持有效票据`
              : '读不到成员列表'
            : undefined
        }
      />

      <Tabs
        items={TABS}
        value={tab}
        onChange={(value) => navigate({ to: '/members', search: { tab: value } })}
        hideFrom="lg"
      />

      <ReadGate query={node} method="members.list" loading="读取本机成员视图…">
      {membersFailure !== 'ready' ? (
        <QueryFallback
          failure={membersFailure}
          error={members.error}
          capability="MANAGE_MEMBERS"
          loading="读取成员列表…"
        />
      ) : tab === 'members' ? (
        <>
          <MembersTab members={memberItems} localId={node.data?.node_id ?? null} now={now} />
          <GovernancePanel
            scope="members"
            members={memberItems}
            rules={[]}
            localNodeId={node.data?.node_id ?? null}
          />
        </>
      ) : (
        <TicketsTab
          members={memberItems}
          network={head.data?.network ?? node.data?.network_id ?? ''}
          now={now}
        />
      )}
      </ReadGate>
    </>
  )
}
