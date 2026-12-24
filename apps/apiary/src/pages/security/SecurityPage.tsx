import { useSearch } from '@tanstack/react-router'
import { useRef, useState } from 'react'
import { RefreshCw } from 'lucide-react'
import { useAclRules, useGuestAddresses, useIpamClaims, useIpamPools, useMembers } from '../../api/queries'
import { useNodeStatus } from '../../state/connection'
import { Button } from '../../shell/controls'
import { PageHeader } from '../../shell/primitives'
import { failureOf } from '../../lib/query'
import { QueryFallback, ReadGate } from '../../shell/queryState'
import { AclTab } from './AclTab'
import { IpamTab } from './IpamTab'
import type { IpamRequest } from './IpamTab'
import { GovernancePanel } from '../../governance/GovernancePanel'
import type { IpamFocus } from '../../governance/IpamForm'


/** 安全：ACL 与 IPAM。 */
export function SecurityPage() {
  const search = useSearch({ from: '/management' }) as { tab?: string }
  const tab = search.tab === 'ipam' ? 'ipam' : 'acl'
  const node = useNodeStatus()
  const acl = useAclRules()
  const pools = useIpamPools()
  const claims = useIpamClaims()
  const guestAddresses = useGuestAddresses()
  const members = useMembers()
  const [ipamFocus, setIpamFocus] = useState<IpamFocus | null>(null)
  const focusSeq = useRef(0)
  const requestIpam = (request: IpamRequest) => {
    focusSeq.current += 1
    setIpamFocus({ ...request, nonce: focusSeq.current })
  }
  // 两份读取在 tab 之间共用；任一失败都不该被另一个 tab 的空表掩盖。
  const aclFailure = failureOf(acl)
  const poolsFailure = failureOf(pools)
  const claimsFailure = failureOf(claims)
  const guestFailure = failureOf(guestAddresses)

  return (
    <>
      <PageHeader
        title="管理"
        meta={
          node.data
            ? `${aclFailure === 'ready' ? acl.data?.items.length ?? '—' : '—'} 条规则 · ${
                poolsFailure === 'ready' ? pools.data?.items.length ?? '—' : '—'
              } 个地址池`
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
              void claims.refetch()
              void guestAddresses.refetch()
            }}
          >
            刷新
          </Button>
        }
      />


      <ReadGate
        query={node}
        method={tab === 'acl' ? 'acl.rules' : 'ipam.pools'}
        loading="读取本机节点视图…"
      >
      {tab === 'acl' && aclFailure !== 'ready' ? (
        // 权限拒绝与「本机没有规则」是两件事：这里必须说清是哪种，不能画空表。
        <QueryFallback
          failure={aclFailure}
          error={acl.error}
          capability="MANAGE_ACL"
          loading="读取 ACL 规则…"
        />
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
      ) : poolsFailure !== 'ready' ? (
        // IPAM 权限拒绝时列表为空，但下方表单会引导起草；这里必须先说清读不到。
        <QueryFallback
          failure={poolsFailure}
          error={pools.error}
          capability="MANAGE_IP_POOLS"
          loading="读取地址池…"
        />
      ) : claimsFailure !== 'ready' ? (
        <QueryFallback
          failure={claimsFailure}
          error={claims.error}
          capability="ALLOCATE_ADDRESSES"
          loading="读取地址声明…"
        />
      ) : guestFailure !== 'ready' ? (
        <QueryFallback
          failure={guestFailure}
          error={guestAddresses.error}
          capability="ALLOCATE_ADDRESSES"
          loading="读取访客地址声明…"
        />
      ) : (
        <>
          <IpamTab pools={pools.data?.items ?? []} onRequest={requestIpam} />
          <GovernancePanel
            scope="ipam"
            members={members.data?.items ?? []}
            rules={[]}
            claims={claims.data?.items ?? []}
            pools={pools.data?.items ?? []}
            guestAddresses={guestAddresses.data?.items ?? []}
            ipamFocus={ipamFocus ?? undefined}
            localNodeId={node.data?.node_id ?? null}
          />
        </>
      )}
      </ReadGate>
    </>
  )
}
