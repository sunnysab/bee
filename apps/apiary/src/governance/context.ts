/**
 * 管理页共用的上下文：当前签名者、读权限、快照与「能不能提交」。
 *
 * 三种「不能改」在这里区分（`governance-ui.md` §6.1）：
 *
 * - **未接入**：`apiary.health` 失败 / `signer_ready:false` → 写方法必然
 *   `SIGNER_UNAVAILABLE`。
 * - **只读·无权**：读列表被 `PERMISSION_DENIED`。这与「本机没有这条记录」必须分开显示。
 * - **可读·不可写**：能读，但表单需要的 capability 不在自己的授权里。表单仍可填、
 *   草稿仍可保存/导出，只禁提交。
 *
 * 另外两个硬性前提：`management.self.next_author_seq` 读不到、或管理面没有签名者时，
 * 一律禁止起草——猜作者序号会导致 `MANAGEMENT_AUTHOR_EQUIVOCATION`，代价是作者被
 * 永久隔离。
 */

import { useQuery } from '@tanstack/react-query'
import { useCallback, useMemo } from 'react'
import { api } from '../api/client'
import { RpcError } from '../api/bridge'
import type {
  AclRule,
  GuestAddressStatusRecord,
  Head,
  IpamClaim,
  IpamPool,
  ManagementSelf,
  MemberRecord,
} from '../api/types'
import type { Page } from '../api/types'
import {
  useAclRules,
  useGuestAddresses,
  useIpamClaims,
  useIpamPools,
  useManagementHead,
  useMembers,
} from '../api/queries'
import { useConnection, useManagementSelf } from '../state/connection'
import { chooseProof, requiredCapability } from './model'
import type { GovernanceKind, ProofChoice } from './model'

/** 管理面健康快照；`signer_ready` 决定写方法是否可用。 */
export interface BridgeHealth {
  signer_ready?: boolean
  signer_state?: string
  signer_path?: string
}

export function useBridgeHealth() {
  const attached = useConnection((state) => state.attached)
  return useQuery<BridgeHealth>({
    queryKey: ['bridge.health'],
    queryFn: () => api.health(),
    enabled: attached,
    refetchInterval: attached ? 30_000 : false,
    retry: false,
  })
}

/** 读权限结果：成功是 `ok`，被拒是 `denied`，其余按错误展示。 */
export type ReadAccess<T> =
  | { kind: 'loading' }
  | { kind: 'ok'; data: T }
  | { kind: 'denied'; capability: string }
  | { kind: 'error'; error: Error }

export interface GovernanceSnapshot {
  head: (Head & { network: string; epoch: string; local_root?: boolean; realm?: string | null }) | null
  members: readonly MemberRecord[]
  rules: readonly AclRule[]
  claims: readonly IpamClaim[]
  pools: readonly IpamPool[]
  guestAddresses: readonly GuestAddressStatusRecord[]
}

export interface GovernanceContext {
  self: ManagementSelf | undefined
  selfError: Error | null
  health: BridgeHealth | undefined
  healthError: Error | null
  snapshot: GovernanceSnapshot
  membersAccess: ReadAccess<readonly MemberRecord[]>
  rulesAccess: ReadAccess<readonly AclRule[]>
  claimsAccess: ReadAccess<readonly IpamClaim[]>
  poolsAccess: ReadAccess<readonly IpamPool[]>
  guestAddressesAccess: ReadAccess<readonly GuestAddressStatusRecord[]>
  /** 写方法是否可用：管理面在、签名密钥就绪。 */
  canSign: boolean
  /** 不能签名时的原因；可签名时为 `null`。 */
  signerBlockedReason: string | null
  /** 不能起草的硬阻断（作者序号读不到等）。 */
  draftBlockedReason: string | null
  /** 这套动作的 proof 选择；无权限时为 `null`。 */
  proofFor: (kind: GovernanceKind, resource: string | null) => ProofChoice | null
  nowSeconds: number
}

/** 把分页查询与 `PERMISSION_DENIED` 分开：拒绝绝不渲染成「暂无数据」。 */
function accessOf<T>(
  query: { data: T | undefined; error: Error | null; isPending: boolean },
  capability: string,
): ReadAccess<T> {
  if (query.data !== undefined) return { kind: 'ok', data: query.data }
  if (query.error) {
    if (query.error instanceof RpcError && query.error.code === 'PERMISSION_DENIED') {
      return { kind: 'denied', capability }
    }
    return { kind: 'error', error: query.error }
  }
  if (query.isPending) return { kind: 'loading' }
  return { kind: 'loading' }
}

export function useGovernanceContext(): GovernanceContext {
  const self = useManagementSelf()
  const health = useBridgeHealth()
  const head = useManagementHead()
  const members = useMembers()
  const rules = useAclRules()
  const claims = useIpamClaims()
  const pools = useIpamPools()
  const guestAddresses = useGuestAddresses()

  const selfData = self.data
  const canSign = health.data?.signer_ready !== false
  const signerBlockedReason = useMemo(() => {
    if (health.data?.signer_ready !== false) return null
    return '当前无法签署操作，请联系管理员。'
  }, [health.data?.signer_ready])

  const draftBlockedReason = useMemo(() => {
    if (signerBlockedReason) return signerBlockedReason
    if (!head.data) return '暂时无法修改，请稍后重试。'
    if (!selfData) return '暂时无法修改，请稍后重试。'
    const seq = Number(selfData.next_author_seq)
    if (!Number.isSafeInteger(seq) || seq <= 0) {
      return '暂时无法修改，请稍后重试。'
    }
    return null
  }, [signerBlockedReason, head.data, selfData])

  const membersAccess = accessOf<Page<MemberRecord>>(members, 'MANAGE_MEMBERS')
  const rulesAccess = accessOf<Page<AclRule>>(rules, 'MANAGE_ACL')
  const claimsAccess = accessOf<Page<IpamClaim>>(claims, 'ALLOCATE_ADDRESSES')
  const poolsAccess = accessOf<Page<IpamPool>>(pools, 'MANAGE_IP_POOLS')
  const guestAddressesAccess = accessOf<Page<GuestAddressStatusRecord>>(guestAddresses, 'ALLOCATE_ADDRESSES')

  // `CapabilityGrant` 与 `ManagementSelfGrant` 形状相同，这里只用授权判定需要的字段。
  const grants = selfData?.grants ?? []

  const proofFor = useCallback(
    (kind: GovernanceKind, resource: string | null): ProofChoice | null => {
      if (!selfData) return null
      return chooseProof(selfData.root, grants, requiredCapability(kind).mask, resource)
    },
    [selfData, grants],
  )

  return {
    self: selfData,
    selfError: self.error,
    health: health.data,
    healthError: health.error,
    snapshot: {
      head: head.data ?? null,
      members: membersAccess.kind === 'ok' ? membersAccess.data.items : [],
      rules: rulesAccess.kind === 'ok' ? rulesAccess.data.items : [],
      claims: claimsAccess.kind === 'ok' ? claimsAccess.data.items : [],
      pools: poolsAccess.kind === 'ok' ? poolsAccess.data.items : [],
      guestAddresses: guestAddressesAccess.kind === 'ok' ? guestAddressesAccess.data.items : [],
    },
    membersAccess:
      membersAccess.kind === 'ok'
        ? { kind: 'ok', data: membersAccess.data.items }
        : membersAccess,
    rulesAccess:
      rulesAccess.kind === 'ok' ? { kind: 'ok', data: rulesAccess.data.items } : rulesAccess,
    claimsAccess:
      claimsAccess.kind === 'ok' ? { kind: 'ok', data: claimsAccess.data.items } : claimsAccess,
    poolsAccess:
      poolsAccess.kind === 'ok' ? { kind: 'ok', data: poolsAccess.data.items } : poolsAccess,
    guestAddressesAccess:
      guestAddressesAccess.kind === 'ok'
        ? { kind: 'ok', data: guestAddressesAccess.data.items }
        : guestAddressesAccess,
    canSign,
    signerBlockedReason,
    draftBlockedReason,
    proofFor,
    nowSeconds: Math.floor(Date.now() / 1000),
  }
}
