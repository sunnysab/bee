import { useNavigate, useSearch } from '@tanstack/react-router'
import { useRef, useState } from 'react'
import { RefreshCw } from 'lucide-react'
import { useAclRules, useIpamClaims, useIpamPools, useMembers } from '../../api/queries'
import { useNodeStatus } from '../../state/connection'
import { Button } from '../../shell/controls'
import { ErrorNote, NotConnected, PageHeader, Tabs } from '../../shell/primitives'
import { RpcError } from '../../api/bridge'
import { AclTab } from './AclTab'
import { IpamTab } from './IpamTab'
import type { IpamRequest } from './IpamTab'
import { GovernancePanel } from '../../governance/GovernancePanel'
import type { IpamFocus } from '../../governance/IpamForm'
import { ReadDenied as ReadDeniedPanel } from '../../governance/Fields'

function isPermissionDenied(error: Error | null): boolean {
  return error instanceof RpcError && error.code === 'PERMISSION_DENIED'
}

function errorCode(error: Error | null): string {
  return error instanceof RpcError ? error.code : 'ERROR'
}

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
  const claims = useIpamClaims()
  const members = useMembers()
  const [ipamFocus, setIpamFocus] = useState<IpamFocus | null>(null)
  const focusSeq = useRef(0)
  const requestIpam = (request: IpamRequest) => {
    focusSeq.current += 1
    setIpamFocus({ ...request, nonce: focusSeq.current })
  }

  return (
    <>
      <PageHeader
        title="安全"
        meta={
          node.data
            ? `${acl.data?.items.length ?? '—'} 条规则 · ${pools.data?.items.length ?? '—'} 个地址池`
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
      ) : tab === 'acl' && isPermissionDenied(acl.error) ? (
        // 权限拒绝与「本机没有规则」是两件事：这里必须说清是哪种，不能画空表。
        <ReadDeniedPanel capability="MANAGE_ACL" />
      ) : tab === 'acl' && acl.error ? (
        <ErrorNote message={acl.error.message} code={errorCode(acl.error)} />
      ) : tab === 'acl' ? (
        <>
          <AclTab rules={acl.data?.items ?? []} />
          <GovernancePanel
            scope="acl"
            members={members.data?.items ?? []}
            rules={acl.data?.items ?? []}
            localNodeId={node.data?.node_id ?? null}
          />
        </>
      ) : (
        <>
          <IpamTab pools={pools.data?.items ?? []} onRequest={requestIpam} />
          <GovernancePanel
            scope="ipam"
            members={members.data?.items ?? []}
            rules={[]}
            claims={claims.data?.items ?? []}
            pools={pools.data?.items ?? []}
            ipamFocus={ipamFocus ?? undefined}
            localNodeId={node.data?.node_id ?? null}
          />
        </>
      )}
    </>
  )
}
