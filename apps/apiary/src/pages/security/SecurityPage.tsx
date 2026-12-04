import { useNavigate, useSearch } from '@tanstack/react-router'
import { RefreshCw } from 'lucide-react'
import { useAclRules, useIpamPools } from '../../api/queries'
import { useNodeStatus } from '../../state/connection'
import { Button } from '../../shell/controls'
import { NotConnected, PageHeader, Tabs } from '../../shell/primitives'
import { AclTab } from './AclTab'
import { IpamTab } from './IpamTab'

const TABS = [
  { value: 'acl' as const, label: 'ACL' },
  { value: 'ipam' as const, label: 'IPAM' },
]

/** 安全：ACL 与 IPAM。 */
export function SecurityPage() {
  const search = useSearch({ from: '/security' }) as { tab?: string }
  const navigate = useNavigate()
  const tab = search.tab === 'ipam' ? 'ipam' : 'acl'
  const node = useNodeStatus()
  const acl = useAclRules()
  const pools = useIpamPools()

  return (
    <>
      <PageHeader
        title="安全"
        meta={
          node.data
            ? `${acl.data?.items.length ?? 0} 条规则 · ${pools.data?.items.length ?? 0} 个地址池`
            : undefined
        }
        actions={
          <Button
            variant="secondary"
            size="sm"
            icon={<RefreshCw size={16} strokeWidth={1.75} />}
            onClick={() => {
              void acl.refetch()
              void pools.refetch()
            }}
          >
            刷新
          </Button>
        }
      />

      <Tabs
        items={TABS}
        value={tab}
        onChange={(value) => navigate({ to: '/security', search: { tab: value } })}
        hideFrom="lg"
      />

      {!node.data && !node.isLoading ? (
        <NotConnected method={tab === 'acl' ? 'acl.rules' : 'ipam.pools'} />
      ) : tab === 'acl' ? (
        <AclTab rules={acl.data?.items ?? []} />
      ) : (
        <IpamTab pools={pools.data?.items ?? []} />
      )}
    </>
  )
}
