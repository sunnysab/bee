import { useMutation } from '@tanstack/react-query'
import { useNavigate, useSearch } from '@tanstack/react-router'
import { useState } from 'react'
import { api } from '../../api/client'
import { useAclRules, useIpamClaims, useNeighbors, usePaths } from '../../api/queries'
import type { MemberRecord } from '../../api/types'
import { useNodeStatus } from '../../state/connection'
import { formatUnixSeconds, shortHex } from '../../lib/format'
import { failureOf } from '../../lib/query'
import { PERMANENT, memberRemoveAction, newDraftId } from '../../governance/model'
import { useDraftQueue } from '../../governance/draft'
import { useGovernanceContext } from '../../governance/context'
import { ActionError } from '../../shell/ActionError'
import { Button } from '../../shell/controls'
import { Drawer } from '../../shell/Drawer'
import { QueryFallback } from '../../shell/queryState'
import { Empty } from '../../shell/primitives'

export function MembersTab({ members, localId }: { members: readonly MemberRecord[]; localId: string | null }) {
  const search = useSearch({ from: '/members' }) as { tab?: string; member?: string }
  const navigate = useNavigate()
  const neighbors = useNeighbors()
  const paths = usePaths()
  const claims = useIpamClaims()
  const acl = useAclRules()
  const local = useNodeStatus()
  const addDraft = useDraftQueue((state) => state.add)
  const { draftBlockedReason } = useGovernanceContext()
  const [drafted, setDrafted] = useState(false)
  const disconnect = useMutation({ mutationFn: (peer: string) => api.disconnectPeer(peer) })
  const selected = members.find((member) => member.node === search.member)
  const select = (member?: string) => {
    setDrafted(false)
    navigate({ to: '/members', search: { ...search, tab: 'members', member } })
  }
  const claimsFailure = failureOf(claims)
  const aclFailure = failureOf(acl)
  const pathsFailure = failureOf(paths)
  const pathsKnown = failureOf(paths) === 'ready'
  const neighborFor = (id: string) => neighbors.data?.items.find((item) => item.node === id)
  const memberPaths = (id: string) => (paths.data?.items ?? []).filter((path) => path.peer === id)
  const aliasFor = (id: string) => id === localId ? local.data?.alias : neighborFor(id)?.alias
  const addressFor = (id: string) => id === localId
    ? local.data?.node_ipv6 ?? local.data?.node_ipv4
    : neighborFor(id)?.node_ipv6 ?? neighborFor(id)?.node_ipv4 ?? claims.data?.items.find((claim) => claim.node === id)?.address
  const statusFor = (id: string) => id === localId ? '本机' : !pathsKnown ? '未知' : memberPaths(id).length ? '可达' : '不可达'
  const kindFor = (id: string) => {
    if (!pathsKnown) return '—'
    const kinds = memberPaths(id)
    return [kinds.some((path) => path.kind === 'direct') ? '直连' : '', kinds.some((path) => path.kind === 'relay') ? '中继' : ''].filter(Boolean).join(' / ') || '—'
  }
  const nameFor = (id: string) => aliasFor(id) || shortHex(id)

  return <>
    {members.length === 0 ? <Empty>没有成员。</Empty> : <>
      <div className="hidden overflow-x-auto md:block">
        <table className="w-full text-left text-base">
          <thead><tr className="border-b border-[var(--border)] text-[var(--muted-fg)]"><th className="p-3">别名</th><th className="p-3">地址</th><th className="p-3">可达状态</th><th className="p-3">连接</th><th className="p-3">路径数</th><th className="p-3">最后活跃</th></tr></thead>
          <tbody>{members.map((member) => <tr key={member.node} className="border-b border-[var(--border)]">
            <td className="p-3"><button className="text-[var(--honey-text)]" onClick={() => select(member.node)}>{nameFor(member.node)}</button></td>
            <td className="break-all p-3">{addressFor(member.node) || '—'}</td><td className="p-3">{statusFor(member.node)}</td><td className="p-3">{kindFor(member.node)}</td><td className="p-3">{pathsKnown ? memberPaths(member.node).length : '—'}</td><td className="p-3">—</td>
          </tr>)}</tbody>
        </table>
      </div>
      <div className="grid gap-3 md:hidden">{members.map((member) => <button type="button" key={member.node} onClick={() => select(member.node)} className="flex min-w-0 flex-col gap-2 rounded-xl bg-[var(--panel)] p-4 text-left text-base">
        <span className="flex w-full justify-between gap-3"><strong>{nameFor(member.node)}</strong><span>{statusFor(member.node)}</span></span>
        <span className="w-full break-all">{addressFor(member.node) || '—'}</span>
        <span>{kindFor(member.node)} · 路径 {pathsKnown ? memberPaths(member.node).length : '—'} · 最后活跃 —</span>
      </button>)}</div>
    </>}
    <Drawer open={!!search.member} onClose={() => select()} title={selected ? nameFor(selected.node) : '成员'}>
      {selected ? <div className="flex flex-col gap-4 text-base">
        <div className="break-all"><strong>NodeID</strong><div>{selected.node}</div></div>
        <div className="break-all"><strong>地址</strong><div>{addressFor(selected.node) || '—'}</div></div>
        <div><strong>可达状态</strong><div>{statusFor(selected.node)}</div></div>
        <div><strong>票据有效期</strong><div>{selected.expires === PERMANENT ? '永久' : formatUnixSeconds(selected.expires)}</div></div>
        <div><strong>地址保留</strong>{claimsFailure !== 'ready' ? <QueryFallback failure={claimsFailure} error={claims.error} capability="ALLOCATE_ADDRESSES" /> : claims.data?.items.filter((claim) => claim.node === selected.node).map((claim) => <div key={claim.claim} className="break-all">{claim.address}</div>)}{claimsFailure === 'ready' && !claims.data?.items.some((claim) => claim.node === selected.node) ? <div>—</div> : null}</div>
        <div><strong>访问规则</strong>{aclFailure !== 'ready' ? <QueryFallback failure={aclFailure} error={acl.error} capability="MANAGE_ACL" /> : acl.data?.items.filter((rule) => rule.resource === selected.resource || rule.subject === selected.node).map((rule) => <div key={rule.rule} className="break-all">{rule.effect === 'allow' ? '允许' : rule.effect === 'deny' ? '拒绝' : rule.effect} · {shortHex(rule.subject)}</div>)}{aclFailure === 'ready' && !acl.data?.items.some((rule) => rule.resource === selected.resource || rule.subject === selected.node) ? <div>—</div> : null}</div>
        <div><strong>路径</strong>{pathsFailure !== 'ready' ? <QueryFallback failure={pathsFailure} error={paths.error} capability="DELEGATE_ADMIN" /> : memberPaths(selected.node).map((path) => <div key={path.path} className="break-all">{path.kind === 'direct' ? '直连' : '中继'} · {path.remote}</div>)}{pathsKnown && memberPaths(selected.node).length === 0 ? <div>—</div> : null}</div>
        {selected.node !== localId ? <div className="flex flex-wrap gap-3">
          <Button disabled={disconnect.isPending} onClick={() => disconnect.mutate(selected.node)}>断开连接</Button>
          <Button disabled={drafted || draftBlockedReason !== null} onClick={() => { addDraft({ id: newDraftId(), kind: 'member.remove', action: memberRemoveAction(selected.node), expectedOp: selected.op, resource: selected.resource, summary: `移除成员 ${shortHex(selected.node)}`, before: '现有成员', createdAt: Date.now() }); setDrafted(true) }}>{drafted ? '已加入草稿' : '移除成员'}</Button>
        </div> : null}
        {disconnect.isError ? <ActionError error={disconnect.error} /> : null}
        {disconnect.isSuccess ? <div>已请求断开。</div> : null}
      </div> : <Empty>未找到该成员。</Empty>}
    </Drawer>
  </>
}
