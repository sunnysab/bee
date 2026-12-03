import { useNavigate, useSearch } from '@tanstack/react-router'
import { useManagementHead, useMembers } from '../../api/queries'
import { useNodeStatus } from '../../state/connection'
import { useNow } from '../../lib/hooks'
import { Button } from '../../shell/controls'
import { NotConnected, PageHeader, Tabs, Dot } from '../../shell/primitives'
import { MembersTab } from './MembersTab'
import { TicketsTab } from './TicketsTab'

const TABS = [
  { value: 'members' as const, label: '成员' },
  { value: 'tickets' as const, label: '票据' },
]

/** 成员：成员 / 票据两个 tab，共用 members.list 与本机配置同步 head。 */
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

  return (
    <>
      <PageHeader
        title="成员"
        meta={node.data ? `${memberItems.length} 成员 · ${online} 持有效票据` : undefined}
        actions={
          node.data ? (
            <Button
              variant="primary"
              size="sm"
              onClick={() => navigate({ to: '/members', search: { tab: 'members' } })}
            >
              添加成员
            </Button>
          ) : undefined
        }
      />

      <Tabs
        items={TABS}
        value={tab}
        onChange={(value) => navigate({ to: '/members', search: { tab: value } })}
      />

      {!node.data && !node.isLoading ? (
        <NotConnected method="members.list" />
      ) : tab === 'members' ? (
        <MembersTab members={memberItems} localId={node.data?.node_id ?? null} now={now} />
      ) : (
        <TicketsTab
          members={memberItems}
          network={head.data?.network ?? node.data?.network_id ?? ''}
          now={now}
        />
      )}

      <p className="flex items-center gap-2 text-[11px] text-[var(--subtle-fg)]">
        <Dot tone="idle" />
        票据正本不通过本地 API 枚举；成员页展示声明的票据窗口。
      </p>
    </>
  )
}
