import { Link, useSearch } from '@tanstack/react-router'
import { useManagementHead, useMembers } from '../../api/queries'
import { useNodeStatus } from '../../state/connection'
import { useNow } from '../../lib/hooks'
import { PageHeader } from '../../shell/primitives'
import { failureOf } from '../../lib/query'
import { QueryFallback, ReadGate } from '../../shell/queryState'
import { MembersTab } from './MembersTab'
import { TicketsTab } from './TicketsTab'
import { GovernancePanel } from '../../governance/GovernancePanel'


/** 成员：成员 / 票据两个 tab，共用 members.list 与本机配置版本。 */
export function MembersPage() {
  const search = useSearch({ from: '/members' }) as { tab?: string }
  const tab = search.tab === 'tickets' ? 'tickets' : 'members'
  const node = useNodeStatus()
  const members = useMembers()
  const head = useManagementHead()
  const now = useNow(1000)

  const memberItems = members.data?.items ?? []
  const validTickets = memberItems.filter((member) => Number(member.expires) * 1000 > now).length
  // 成员列表是成员页与票据页的共同依据；读不到时两页都不能画成「没有成员」。
  const membersFailure = failureOf(members)

  return (
    <>
      <PageHeader
        title="成员"
        meta={
          node.data
            ? membersFailure === 'ready'
              ? `${memberItems.length} 成员 · ${validTickets} 持有效票据`
              : '读不到成员列表'
            : undefined
        }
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
          <MembersTab members={memberItems} localId={node.data?.node_id ?? null} />
          <Link to="/members" search={{ tab: 'packages' }} className="self-start rounded-lg bg-[var(--honey)] px-4 py-3 font-semibold text-[var(--primary-fg)]">离线添加并产包 / 刷新成员包</Link>
          <h2 className="text-xl font-semibold">在线添加成员</h2>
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
