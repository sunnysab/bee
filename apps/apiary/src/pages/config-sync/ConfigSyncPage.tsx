import { useNavigate, useSearch } from '@tanstack/react-router'
import { RefreshCw } from 'lucide-react'
import { useCommits, useManagementHead } from '../../api/queries'
import { useNodeStatus } from '../../state/connection'
import { shortHex } from '../../lib/format'
import { Button } from '../../shell/controls'
import { PageHeader, Tabs } from '../../shell/primitives'
import { ReadGate } from '../../shell/queryState'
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

  return (
    <>
      <PageHeader
        title="网内配置同步"
        meta={
          head.data
            ? `network ${shortHex(head.data.network, 6, 4)} · epoch ${head.data.epoch} · head ${shortHex(head.data.commit_id, 6, 4)}`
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
        hideFrom="lg"
      />

      <ReadGate
        query={node}
        method={
          tab === 'commits'
            ? 'management.commits'
            : tab === 'audit'
              ? 'audit.list'
              : 'management.capabilities'
        }
        loading="读取本机节点视图…"
      >
      {tab === 'commits' ? (
        <CommitsTab />
      ) : tab === 'audit' ? (
        <AuditTab />
      ) : (
        <CapabilitiesTab network={head.data?.network ?? null} />
      )}
      </ReadGate>
    </>
  )
}
