/**
 * 治理面板：把一个页面的表单、草稿队列与提交入口绑在一起。
 *
 * 成员页与 ACL tab 各挂一个，输入不同但读同一份上下文与草稿队列。顶部信息条按
 * `governance-ui.md` §6 区分三种「不能改」：未接入 / 只读·无权 / 可读·不可写；
 * `PERMISSION_DENIED` 绝不渲染成「暂无数据」。
 */

import { useEffect, useMemo, useState } from 'react'
import { useGovernanceContext } from './context'
import type { GovernanceKind } from './model'
import { KIND_LABEL } from './model'
import { checkEpoch, useDraftQueue } from './draft'
import { DraftQueue } from './DraftQueue'
import { AclForm } from './AclForm'
import { MemberForm } from './MemberForm'
import { InfoBar } from './Fields'
import { preflight, staleness } from './submit'
import type { Snapshot } from './submit'
import { useGovernanceSubmit } from './useSubmit'
import type { MemberRecord, AclRule } from '../api/types'

export function GovernancePanel({
  scope,
  members,
  rules,
  localNodeId,
}: {
  scope: 'members' | 'acl'
  members: readonly MemberRecord[]
  rules: readonly AclRule[]
  localNodeId: string | null
}) {
  const context = useGovernanceContext()
  const submit = useGovernanceSubmit()
  const items = useDraftQueue((state) => state.items)
  const bind = useDraftQueue((state) => state.bind)
  const states = useDraftQueue((state) => state.states)
  const network = useDraftQueue((state) => state.network)
  const epoch = useDraftQueue((state) => state.epoch)
  const boundCrossEpoch = useDraftQueue((state) => state.crossEpoch)
  const claimAuthorSeq = useDraftQueue((state) => state.claimAuthorSeq)
  const [feedback, setFeedback] = useState<string | null>(null)

  const head = context.snapshot.head
  useEffect(() => {
    if (head) bind(head.network, head.epoch)
  }, [bind, head])

  const crossEpoch = boundCrossEpoch || checkEpoch(epoch, head?.epoch)
  // 已在途（等待治理根）的项不再参与下一批：它们的 op 已经发出去了。
  const pendingItems = items.filter((item) => states[item.id] !== 'queued')
  const snapshot: Snapshot = useMemo(
    () => ({
      head,
      members,
      rules,
      grants: context.self?.grants ?? [],
      // 「读到了，而且确实是空的」才算可核对；只读·无权时列表是空数组但不能当事实。
      membersRead: context.membersAccess.kind === 'ok',
      rulesRead: context.rulesAccess.kind === 'ok',
    }),
    [head, members, rules, context.self, context.membersAccess, context.rulesAccess],
  )

  // 只读档位：先看硬阻断（未接入 / 作者序号），再看动作所需的 capability。
  const kind: GovernanceKind = scope === 'members' ? 'member.add' : 'acl.put'
  const capability = scope === 'members' ? 'MANAGE_MEMBERS' : 'MANAGE_ACL'
  // 本页动作的最小资源：成员恒为全网，ACL 需要覆盖任一条目的资源。
  const pageProof = context.proofFor(kind, null)
  const readDenied =
    scope === 'members' ? context.membersAccess.kind === 'denied' : context.rulesAccess.kind === 'denied'
  const draftBlocked = context.draftBlockedReason
  const writeBlocked = pageProof === null
  const canDraft = draftBlocked === null

  // 逐项解析 proof：同一批草稿可能跨两种动作与不同资源。
  const proofFor = (item: (typeof items)[number]): string | null => {
    const choice = context.proofFor(item.kind, item.resource)
    if (!choice) return null
    return choice.proof
  }

  const submitReason = draftBlocked
    ?? (writeBlocked
      ? `当前身份缺少 ${capability}。GUI 只能以桥的 admin 密钥身份提交，不能换人代签。`
      : null)
    ?? (crossEpoch ? '草稿来自另一个 epoch，已整批失效，只允许查看或导出。' : null)

  const batchPreflight = crossEpoch ? '跨 epoch，草稿已失效' : preflight(pendingItems, snapshot)
  const draftStaleness = (item: (typeof items)[number]) => {
    const stale = staleness(item, snapshot)
    if (!stale) return null
    // 只有当前页能核对的动作才给具体原因；其余交给提交时的整批预检。
    return stale
  }

  return (
    <div className="flex flex-col gap-8">
      {draftBlocked ? (
        <InfoBar tone="denied" title="只读：本机暂不能签署治理操作">
          {draftBlocked}
        </InfoBar>
      ) : writeBlocked ? (
        <InfoBar
          tone="denied"
          title={`当前身份对本页只读：缺少 ${capability}`}
        >
          表单可填、草稿可保存与导出，但提交按钮禁用。需治理根提交一条{' '}
          <span className="font-mono">grant_capability</span>（mask 覆盖该能力，scope 全网），或由已获
          授权者在其范围内向下授权。
        </InfoBar>
      ) : null}

      {scope === 'members' ? (
        <MemberForm
          members={members}
          localNodeId={localNodeId}
          nowSeconds={context.nowSeconds}
          draftBlockedReason={draftBlocked}
          readDenied={readDenied}
          canDraft={canDraft}
          onDrafted={() => setFeedback(`已加入草稿：${KIND_LABEL['member.add']}`)}
        />
      ) : (
        <AclForm
          rules={rules}
          members={members}
          nowSeconds={context.nowSeconds}
          draftBlockedReason={draftBlocked}
          canDraft={canDraft}
          onDrafted={() => setFeedback(`已加入草稿：${KIND_LABEL['acl.put']}`)}
        />
      )}

      {feedback ? (
        <span className="text-[12.5px] text-[var(--success-text)]">{feedback}</span>
      ) : null}

      {submit.failure ? <InfoBar tone="warning" title="提交中断">{submit.failure}</InfoBar> : null}

      <DraftQueue
        staleness={draftStaleness}
        preflight={batchPreflight}
        busy={submit.busy}
        onSubmit={() => {
          if (!context.self) return
          // 作者序号从本地水位认领：批次受理但未落盘时，链上序号不会前进，
          // 直接复用它会让两批 op 撞同一个序号，作者被永久隔离。
          const authorSeq = claimAuthorSeq(context.self.next_author_seq, pendingItems.length)
          if (authorSeq === null) {
            setFeedback('无法认领作者序号，暂不能提交')
            return
          }
          setFeedback(null)
          void submit.run({
            items: pendingItems,
            snapshot,
            authorPublic: context.self.public,
            authorSeq,
            proofFor,
            preflight: submitReason ?? batchPreflight,
          })
        }}
        head={head}
        submitDisabledReason={submitReason}
        localRoot={head?.local_root === true}
      />

      {network ? null : (
        <span className="text-[12.5px] text-[var(--muted-fg)]">
          尚未读到本机网络标识，草稿暂存在本地待绑定。
        </span>
      )}
    </div>
  )
}
