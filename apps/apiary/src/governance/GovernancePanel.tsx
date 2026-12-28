/**
 * 管理面板：把一个页面的表单、草稿队列与提交入口绑在一起。
 *
 * 成员页与 ACL tab 各挂一个，输入不同但读同一份上下文与草稿队列。顶部信息条按
 * `governance-ui.md` §6 区分三种「不能改」：未接入 / 只读·无权 / 可读·不可写；
 * `PERMISSION_DENIED` 绝不渲染成「暂无数据」。
 */

import { useCallback, useEffect, useMemo, useState } from 'react'
import { loadAllPages } from '../api/paging'
import { api } from '../api/client'
import { useGovernanceContext } from './context'
import type { GovernanceKind } from './model'
import { KIND_LABEL } from './model'
import { checkEpoch, useDraftQueue } from './draft'
import { DraftQueue } from './DraftQueue'
import { AclForm } from './AclForm'
import { IpamForm } from './IpamForm'
import type { IpamFocus } from './IpamForm'
import { MemberForm } from './MemberForm'
import { PeeringForm } from './PeeringForm'
import { InfoBar } from './Fields'
import { preflight, signatureDigest, staleness } from './submit'
import type { Snapshot } from './submit'
import type { HungVerdict } from './authorSeq'
import { useGovernanceSubmit } from './useSubmit'
import { useConnection } from '../state/connection'
import type { AclRule, GuestAddressStatusRecord, IpamClaim, IpamPool, MemberRecord } from '../api/types'

/** 从管理面/节点的错误对象里读 RPC 错误码。 */
function codeOf(error: unknown): string | undefined {
  if (typeof error !== 'object' || error === null || !('code' in error)) return undefined
  const code = (error as { code?: unknown }).code
  return typeof code === 'string' ? code : undefined
}

export function GovernancePanel({
  scope,
  members,
  rules,
  claims = [],
  pools = [],
  guestAddresses = [],
  ipamFocus,
  localNodeId,
}: {
  scope: 'members' | 'acl' | 'ipam' | 'peering'
  members: readonly MemberRecord[]
  rules: readonly AclRule[]
  claims?: readonly IpamClaim[]
  pools?: readonly IpamPool[]
  guestAddresses?: readonly GuestAddressStatusRecord[]
  ipamFocus?: IpamFocus | undefined
  localNodeId: string | null
}) {
  const context = useGovernanceContext()
  const submit = useGovernanceSubmit()
  const items = useDraftQueue((state) => state.items)
  const bind = useDraftQueue((state) => state.bind)
  const states = useDraftQueue((state) => state.states)
  const epoch = useDraftQueue((state) => state.epoch)
  const boundCrossEpoch = useDraftQueue((state) => state.crossEpoch)
  const claimAuthorSeq = useDraftQueue((state) => state.claimAuthorSeq)
  const hung = useDraftQueue((state) => state.hung)
  const settleHung = useDraftQueue((state) => state.settleHung)
  const [checking, setChecking] = useState(false)
  const [feedback, setFeedback] = useState<string | null>(null)

  const head = context.snapshot.head
  useEffect(() => {
    if (head) bind(head.network, head.epoch)
  }, [bind, head])

  // 页面上的草稿由多个表单产生；ACL/IPAM 各自有自己的 proof 需求，这里按页面选一个
  // 「代表动作」只用于说明文案与默认档位，逐项 proof 仍走 proofFor。
  const previewKind: GovernanceKind =
    scope === 'members'
      ? 'member.add'
      : scope === 'acl'
        ? 'acl.put'
        : scope === 'peering'
          ? 'peering.relation'
          : 'ipam.pool'
  const crossEpoch = boundCrossEpoch || checkEpoch(epoch, head?.epoch)
  // 已在途（等待管理根）的项不再参与下一批：它们的 op 已经发出去了。悬挂账本是
  // 持久化的，所以刷新后也能把这条挡住，而不是只看内存里的 `states`。
  const hungItemIds = new Set(hung.map((entry) => entry.item_id))
  const pendingItems = items.filter(
    (item) => states[item.id] !== 'queued' && !hungItemIds.has(item.id),
  )
  const snapshot: Snapshot = useMemo(
    () => ({
      head,
      members,
      rules,
      claims: claims.map((claim) => ({ claim: claim.claim, pool: claim.pool })),
      pools: pools.map((pool) => ({
        pool: pool.pool,
        realm: pool.realm,
        address: pool.address,
        prefix_len: pool.prefix_len,
      })),
      guestAddresses: guestAddresses.map((status) => ({
        claim: status.claim,
        pool: status.pool,
        generation: status.generation,
      })),
      grants: context.self?.grants ?? [],
      // 「读到了，而且确实是空的」才算可核对；只读·无权时列表是空数组但不能当事实。
      membersRead: context.membersAccess.kind === 'ok',
      rulesRead: context.rulesAccess.kind === 'ok',
      claimsRead: context.claimsAccess.kind === 'ok',
      poolsRead: context.poolsAccess.kind === 'ok',
      guestAddressesRead: context.guestAddressesAccess.kind === 'ok',
    }),
    [
      head,
      members,
      rules,
      claims,
      pools,
      guestAddresses,
      context.self,
      context.membersAccess,
      context.rulesAccess,
      context.claimsAccess,
      context.poolsAccess,
      context.guestAddressesAccess,
    ],
  )

  // 只读档位：先看硬阻断（未接入 / 作者序号），再看动作所需的 capability。
  const kind = previewKind
  // 本页动作的最小资源：成员恒为全网，ACL 需要覆盖任一条目的资源，池跟池 ID。
  const pageProof = context.proofFor(kind, null)
  const draftBlocked = context.draftBlockedReason
  const writeBlocked = pageProof === null
  const canDraft = draftBlocked === null

  // 悬挂项：上一批已发出、尚未确认落盘。提交前必须结算，否则新批次可能复用同一格序号。
  const hungBlocked = hung.length > 0
  const hungReason = hungBlocked
    ? '请查询在途操作，确认结果前不要重提。'
    : null

  // 逐项解析 proof：同一批草稿可能跨两种动作与不同资源。
  const proofFor = (item: (typeof items)[number]): string | null => {
    const choice = context.proofFor(item.kind, item.resource)
    if (!choice) return null
    return choice.proof
  }

  const submitReason = draftBlocked
    ?? (writeBlocked
      ? '没有权限修改，需要管理员授权。'
      : null)
    ?? (crossEpoch ? '网络配置已变化，请重新创建草稿。' : null)
    ?? hungReason

  /**
   * 结算悬挂项：逐条查 `op_status`，已落盘的从账本摘掉，其余保持阻断。
   *
   * 这一步用 `management.op_status`（成员 socket 免认证），任何身份都能查自己的 op。
   */
  const settle = useCallback(async () => {
    if (!hung.length || useConnection.getState().switchBlocked) return
    useConnection.getState().setSwitchBlocked(true)
    setChecking(true)
    try {
      const verdicts: Record<string, HungVerdict> = {}
      const details = new Map<string, string>()
      const effects = new Map<string, boolean>()
      let signatures: Set<string> | undefined
      for (const entry of hung) {
        const id = entry.op_id ?? entry.id
        try {
          if (entry.op_id === null) {
            // 无受理回执时不能拿请求键冒充 op_id。日志未命中不代表未提交。
            if (!signatures) {
              signatures = new Set<string>()
              const commits = await loadAllPages(api.commits)
              for (const { op } of commits.items) signatures.add(await signatureDigest(op.signature))
            }
            verdicts[id] = entry.signatureDigest && signatures.has(entry.signatureDigest) ? 'committed' : 'unknown'
            if (verdicts[id] === 'committed') details.set(id, '已提交，生效状态未知')
          } else {
            const status = await api.opStatus(entry.op_id)
            verdicts[id] = status.committed ? 'committed' : status.state === 'queued' ? 'queued' : 'unknown'
            if (status.committed) {
              effects.set(id, status.materialized)
              details.set(id, status.materialized ? '已提交，已生效' : '已提交，尚未生效')
            }
          }
        } catch (error) {
          verdicts[id] = codeOf(error) === 'MANAGEMENT_UNAVAILABLE' ? 'frozen' : 'unknown'
        }
      }
      const queue = useDraftQueue.getState()
      if (queue.hung !== hung) return
      const gate = settleHung(verdicts)
      if (queue.batch) {
        queue.setBatch(queue.batch.map((outcome) => {
          const entry = hung.find((op) => op.item_id === outcome.item.id)
          if (!entry) return outcome
          const id = entry.op_id ?? entry.id
          const state = verdicts[id]
          const materialized = effects.get(id)
          return {
            ...outcome,
            state: state === 'committed' || state === 'queued' ? state : 'unknown',
            detail: details.get(id) ?? (state === 'queued' ? '等待管理根' : '结果未知'),
            ...(materialized === undefined ? {} : { materialized }),
          }
        }), queue.stoppedAt)
      }
      setFeedback([...details].map(([id, detail]) => `${id}：${detail}`).concat(gate.reason ?? []).join('；'))
    } finally {
      setChecking(false)
      useConnection.getState().setSwitchBlocked(false)
    }
  }, [hung, settleHung])

  const batchPreflight = crossEpoch
    ? '网络配置已变化，请重新创建草稿。'
    : hungBlocked
      ? hungReason
      : pendingItems.length > 0 ? preflight(pendingItems, snapshot) : null
  const draftStaleness = (item: (typeof items)[number]) => {
    const stale = staleness(item, snapshot)
    if (!stale) return null
    // 只有当前页能核对的动作才给具体原因；其余交给提交时的整批预检。
    return stale
  }

  return (
    <div className="flex flex-col gap-8">
      {draftBlocked ? (
        <InfoBar tone="denied" title="只读：本机暂不能签署管理操作">
          {draftBlocked}
        </InfoBar>
      ) : writeBlocked ? (
        <InfoBar tone="denied" title="没有权限修改">需要管理员授权。</InfoBar>
      ) : null}

      {scope === 'members' ? (
        <MemberForm
          members={members}
          localNodeId={localNodeId}
          nowSeconds={context.nowSeconds}
          draftBlockedReason={draftBlocked}
          canDraft={canDraft}
          onDrafted={() => setFeedback(`已加入草稿：${KIND_LABEL['member.add']}`)}
        />
      ) : scope === 'acl' ? (
        <AclForm
          rules={rules}
          members={members}
          nowSeconds={context.nowSeconds}
          draftBlockedReason={draftBlocked}
          canDraft={canDraft}
          onDrafted={() => setFeedback(`已加入草稿：${KIND_LABEL['acl.put']}`)}
        />
      ) : scope === 'peering' ? (
        <PeeringForm
          nowSeconds={context.nowSeconds}
          draftBlockedReason={draftBlocked}
          canDraft={canDraft}
          onDrafted={() => setFeedback('已加入草稿：跨网关系或策略')}
        />
      ) : (
        <IpamForm
          pools={pools}
          claims={claims}
          guestAddresses={guestAddresses}
          realm={context.snapshot.head?.realm ?? null}
          nowSeconds={context.nowSeconds}
          draftBlockedReason={draftBlocked}
          canDraft={canDraft}
          focus={ipamFocus}
          onDrafted={() => setFeedback('已加入草稿：IPAM 变更')}
        />
      )}

      {feedback ? (
        <span className="break-all text-[12.5px] text-[var(--muted-fg)]">{feedback}</span>
      ) : null}

      {submit.failure ? <InfoBar tone="warning" title="提交中断">{submit.failure}</InfoBar> : null}

      <DraftQueue
        staleness={draftStaleness}
        preflight={batchPreflight}
        busy={submit.busy}
        onSubmit={() => {
          const self = context.self
          if (!self || useDraftQueue.getState().hung.length > 0) return
          if (useConnection.getState().switchBlocked) return
          useConnection.getState().setSwitchBlocked(true)
          void (async () => {
            try {
              // 1. 重读链上序号：挂载时的 `self` 可能是几十秒前的快照。链上值在排队期间
              //    不前进，但一旦落盘就跳到最新；用旧值会白白浪费序号（还算安全），用错
              //    方向则会复用——所以每次提交都现读一次。
              let chainNext: string | null = null
              try {
                chainNext = (await api.managementSelf()).next_author_seq
              } catch {
                // 读不到就交给水位兜底；两者都缺时 claimAuthorSeq 一律返回 null。
              }

              // 2. 认领序号：链上值、本地水位、悬挂序号取最大者。
              const authorSeq = claimAuthorSeq(chainNext, pendingItems.length)
              if (authorSeq === null) {
                setFeedback('暂时无法提交，请稍后重试。')
                return
              }
              setFeedback(null)
              await submit.run({
                items: pendingItems,
                snapshot,
                authorPublic: self.public,
                authorSeq,
                proofFor,
                preflight: submitReason ?? batchPreflight,
              })
            } finally {
              useConnection.getState().setSwitchBlocked(false)
            }
          })()
        }}
        submitDisabledReason={submitReason}
        checking={checking}
        onCheck={settle}
        hung={hung}
      />

    </div>
  )
}
