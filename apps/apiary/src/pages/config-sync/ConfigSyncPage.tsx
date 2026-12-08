import { useSearch } from '@tanstack/react-router'
import { RefreshCw } from 'lucide-react'
import { useCommits, useManagementHead } from '../../api/queries'
import { useNodeStatus } from '../../state/connection'
import { Button } from '../../shell/controls'
import { PageHeader } from '../../shell/primitives'
import { ReadGate } from '../../shell/queryState'
import { CommitsTab } from './CommitsTab'
import { AuditTab } from './AuditTab'
import { CapabilitiesTab } from './CapabilitiesTab'
import { SignerSection } from './SignerSection'


/** 配置同步：提交 / 审计 / 能力。 */
export function ConfigSyncPage() {
  const search = useSearch({ from: '/management' }) as { tab?: string }
  const tab =
    search.tab === 'audit' ? 'audit' : search.tab === 'capabilities' ? 'capabilities' : 'commits'
  const node = useNodeStatus()
  const head = useManagementHead()
  const commits = useCommits()

  return (
    <>
      <PageHeader
        title="管理"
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
