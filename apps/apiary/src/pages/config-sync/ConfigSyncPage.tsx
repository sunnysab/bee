import { useNavigate, useSearch } from '@tanstack/react-router'
import { RefreshCw } from 'lucide-react'
import { useCommits, useManagementHead } from '../../api/queries'
import { useNodeStatus } from '../../state/connection'
import { shortHex } from '../../lib/format'
import { Button } from '../../shell/controls'
import { NotConnected, PageHeader, Tabs } from '../../shell/primitives'
import { CommitsTab } from './CommitsTab'
import { AuditTab } from './AuditTab'
import { CapabilitiesTab } from './CapabilitiesTab'
import { SignerSection } from './SignerSection'

const TABS = [
  { value: 'commits' as const, label: '提交' },
  { value: 'audit' as const, label: '审计' },
  { value: 'capabilities' as const, label: '能力' },
]

/** 配置同步：提交 / 审计 / 能力。 */
export function ConfigSyncPage() {
  const search = useSearch({ from: '/config-sync' }) as { tab?: string }
  const navigate = useNavigate()
  const tab =
    search.tab === 'audit' ? 'audit' : search.tab === 'capabilities' ? 'capabilities' : 'commits'
  const node = useNodeStatus()
  const head = useManagementHead()
  const commits = useCommits()

  const epoch = head.data?.epoch ?? node.data?.head?.seq ?? null

  return (
    <>
      <PageHeader
        title="网内配置同步"
        meta={
          head.data
            ? `epoch ${head.data.epoch} · head ${shortHex(head.data.commit_id, 6, 4)}`
            : undefined
        }
        actions={
          <Button
            variant="secondary"
            size="sm"
            icon={<RefreshCw size={16} strokeWidth={1.75} />}
            onClick={() => {
              void commits.refetch()
              void head.refetch()
            }}
          >
            刷新
          </Button>
        }
      />

      <SignerSection />

      <Tabs
        items={TABS}
        value={tab}
        onChange={(value) => navigate({ to: '/config-sync', search: { tab: value } })}
      />

      {!node.data && !node.isLoading ? (
        <NotConnected
          method={
            tab === 'commits'
              ? 'management.commits'
              : tab === 'audit'
                ? 'audit.list'
                : 'management.capabilities'
          }
        />
      ) : tab === 'commits' ? (
        <CommitsTab epoch={epoch} network={head.data?.network ?? null} />
      ) : tab === 'audit' ? (
        <AuditTab />
      ) : (
        <CapabilitiesTab network={head.data?.network ?? null} />
      )}
    </>
  )
}
