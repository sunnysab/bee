/**
 * 成员增删表单。
 *
 * 字段与校验照 `governance-ui.md` §3.1：
 *
 * | 字段 | 来源 | 校验 |
 * | --- | --- | --- |
 * | `node` | 加：手填/粘贴；删：`members.list.items[].node` | 64 字符小写 hex、非全零、不等于本机 node_id |
 * | `expires` | 手填，默认永久 | 未来或 `PERMANENT`；`0` 非法 |
 * | `relay` / `data` | 开关 | 至少一项为真的提示（不是硬校验） |
 *
 * 「加」不是隐藏「删」的另一个入口：两个动作各占一个 tab，因为它们需要的输入不同。
 */

import { useMemo, useState } from 'react'
import { UserMinus, UserPlus } from 'lucide-react'
import type { MemberRecord } from '../api/types'
import { shortHex } from '../lib/format'
import { Button, Select } from '../shell/controls'
import { Empty, Section } from '../shell/primitives'
import { cn } from '../lib/cn'
import {
  KIND_LABEL,
  PERMANENT,
  isNonZeroHex,
  isTerm,
  memberAddAction,
  memberRemoveAction,
  newDraftId,
} from './model'
import type { DraftItem } from './model'
import { useDraftQueue } from './draft'
import { Field, FormStack, HexInput, InfoBar, TermField, Toggle } from './Fields'

export function MemberForm({
  members,
  localNodeId,
  nowSeconds,
  draftBlockedReason,
  readDenied,
  canDraft,
  onDrafted,
}: {
  members: readonly MemberRecord[]
  localNodeId: string | null
  nowSeconds: number
  draftBlockedReason: string | null
  readDenied: boolean
  canDraft: boolean
  onDrafted: () => void
}) {
  const [mode, setMode] = useState<'add' | 'remove'>('add')
  const add = useDraftQueue((state) => state.add)

  return (
    <Section title="成员变更" meta={<span className="text-[12.5px] text-[var(--muted-fg)]">每次提交 1 op</span>}>
      {draftBlockedReason ? <InfoBar tone="denied" title="暂不能起草">{draftBlockedReason}</InfoBar> : null}

      <div className="flex items-center gap-4 border-b border-[var(--border)]">
        {(['add', 'remove'] as const).map((value) => (
          <button
            key={value}
            type="button"
            onClick={() => setMode(value)}
            className={cn(
              'flex items-center gap-1.5 border-b-2 pb-2 text-[15px] transition-colors',
              mode === value
                ? 'border-[var(--honey)] font-semibold text-[var(--fg)]'
                : 'border-transparent text-[var(--muted-fg)] hover:text-[var(--fg)]',
            )}
          >
            {value === 'add' ? <UserPlus size={16} strokeWidth={1.75} /> : <UserMinus size={16} strokeWidth={1.75} />}
            {value === 'add' ? '添加成员' : '移除成员'}
          </button>
        ))}
      </div>

      {mode === 'add' ? (
        <AddMember
          members={members}
          localNodeId={localNodeId}
          nowSeconds={nowSeconds}
          canDraft={canDraft}
          onDraft={(item) => {
            add(item)
            onDrafted()
          }}
        />
      ) : readDenied ? (
        <Empty>本机不给这个身份读成员表：移除成员需要先能看到候选。</Empty>
      ) : (
        <RemoveMember
          members={members}
          canDraft={canDraft}
          nowSeconds={nowSeconds}
          onDraft={(item) => {
            add(item)
            onDrafted()
          }}
        />
      )}
    </Section>
  )
}

function AddMember({
  members,
  localNodeId,
  nowSeconds,
  canDraft,
  onDraft,
}: {
  members: readonly MemberRecord[]
  localNodeId: string | null
  nowSeconds: number
  canDraft: boolean
  onDraft: (item: DraftItem) => void
}) {
  const [node, setNode] = useState('')
  const [expires, setExpires] = useState(PERMANENT)
  const [relay, setRelay] = useState(true)
  const [data, setData] = useState(true)

  const existing = members.find((member) => member.node === node)
  const nodeError = useMemo(() => {
    if (node === '') return null
    if (!isNonZeroHex(node, 32)) return '必须是 64 个小写十六进制字符且不全为零'
    if (node === localNodeId) return '不能添加本机节点自己'
    return null
  }, [node, localNodeId])
  const termError = expires === '' ? null : isTerm(expires, nowSeconds) ? null : '必须是未来的时间，或「永久」'
  const suggestion = !relay && !data && node !== '' ? 'relay 与 data 都为假时，该成员无法转发或承载数据。' : null
  const blocking = node === '' || nodeError !== null || termError !== null || expires === ''

  return (
    <FormStack>
      <Field
        label="目标节点 NodeId"
        source="手填"
        error={nodeError}
        hint="目标节点的 NodeID，来自对方 bee member status 的输出；不是公钥。"
      >
        <HexInput value={node} onChange={setNode} bytes={32} disabled={!canDraft} />
      </Field>

      {existing ? (
        <InfoBar tone="info" title="该成员已在治理表中，本次将覆盖其声明">
          已存在节点 {shortHex(existing.node)}；添加会按新值覆盖有效期与 relay/data。
        </InfoBar>
      ) : null}

      <TermField
        label="有效期"
        source="手填"
        value={expires}
        onChange={setExpires}
        nowSeconds={nowSeconds}
        disabled={!canDraft}
      />

      <div className="flex flex-wrap gap-6">
        <Toggle label="relay" checked={relay} onChange={setRelay} disabled={!canDraft} />
        <Toggle label="data" checked={data} onChange={setData} disabled={!canDraft} />
      </div>
      {suggestion ? <span className="text-[12.5px] text-[var(--muted-fg)]">{suggestion}</span> : null}

      <Button
        variant="primary"
        size="sm"
        className="self-start"
        disabled={!canDraft || blocking}
        onClick={() => {
          onDraft({
            id: newDraftId(),
            kind: 'member.add',
            action: memberAddAction(node, expires, relay, data),
            expectedOp: null,
            resource: existing?.resource ?? null,
            summary: `+ 节点 ${shortHex(node)} · relay ${relay ? '开' : '关'} · data ${data ? '开' : '关'} · ${
              expires === PERMANENT ? '永久' : '约定期限'
            }`,
            before: existing
              ? `已有声明 · relay ${existing.relay ? '开' : '关'} · data ${existing.data ? '开' : '关'}`
              : '无',
            createdAt: Date.now(),
          })
          setNode('')
        }}
      >
        加入草稿
      </Button>
      <span className="text-[12.5px] text-[var(--muted-fg)]">{KIND_LABEL['member.add']} · 需要全网范围的 MANAGE_MEMBERS</span>
    </FormStack>
  )
}

function RemoveMember({
  members,
  nowSeconds,
  canDraft,
  onDraft,
}: {
  members: readonly MemberRecord[]
  nowSeconds: number
  canDraft: boolean
  onDraft: (item: DraftItem) => void
}) {
  const [node, setNode] = useState('')
  const selected = members.find((member) => member.node === node)
  const expired = selected ? Number(selected.expires) * 1000 <= nowSeconds * 1000 : false

  return (
    <FormStack>
      <Field label="成员" source="来自 members.list" hint="列表只含未移除的成员；按 NodeID 选择。">
        <Select value={node} onChange={(event) => setNode(event.target.value)} disabled={!canDraft}>
          <option value="">选择成员</option>
          {members.map((member) => (
            <option key={member.node} value={member.node}>
              {shortHex(member.node, 8, 6)}
              {member.expires === PERMANENT ? ' · 永久' : ' · 有期限'}
            </option>
          ))}
        </Select>
      </Field>

      {members.length === 0 ? <Empty>本机成员表为空。</Empty> : null}

      {selected ? (
        <div className="flex flex-col gap-1 rounded-[var(--radius-control)] bg-[var(--panel)] px-3 py-2">
          <span className="text-[12.5px] text-[var(--muted-fg)]">
            目标版本，写进 claims.parents
          </span>
          <span className="break-all font-mono text-[12.5px]">{shortHex(selected.op, 10, 8)}</span>
          {expired ? (
            <span className="text-[12.5px] text-[var(--warning-text)]">
              该成员当前已过期，但仍在治理表中；移除是安全的。
            </span>
          ) : null}
        </div>
      ) : null}

      <div className="flex flex-wrap items-center gap-3">
        <Button
          variant="primary"
          size="sm"
          disabled={!canDraft || selected === undefined}
          onClick={() => {
            if (!selected) return
            onDraft({
              id: newDraftId(),
              kind: 'member.remove',
              action: memberRemoveAction(selected.node),
              expectedOp: selected.op,
              resource: selected.resource,
              summary: `− 节点 ${shortHex(selected.node)}`,
              before: `现存成员 · 到期 ${selected.expires === PERMANENT ? '永久' : '有期限'}`,
              createdAt: Date.now(),
            })
            setNode('')
          }}
        >
          加入草稿
        </Button>
        <span className="text-[12.5px] text-[var(--muted-fg)]">
          {KIND_LABEL['member.remove']} · 不释放成员槽位；槽位按曾声明的 NodeID 计
        </span>
      </div>
    </FormStack>
  )
}
