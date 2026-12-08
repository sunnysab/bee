/** 在线添加成员。移除操作位于成员详情。 */

import { useMemo, useState } from 'react'
import type { MemberRecord } from '../api/types'
import { shortHex } from '../lib/format'
import { Button } from '../shell/controls'
import { Section } from '../shell/primitives'
import {
  PERMANENT,
  isNonZeroHex,
  isTerm,
  memberAddAction,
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
  canDraft,
  onDrafted,
}: {
  members: readonly MemberRecord[]
  localNodeId: string | null
  nowSeconds: number
  draftBlockedReason: string | null
  canDraft: boolean
  onDrafted: () => void
}) {
  const add = useDraftQueue((state) => state.add)

  return (
    <Section title="添加成员">
      {draftBlockedReason ? <InfoBar tone="denied" title="暂不能起草">{draftBlockedReason}</InfoBar> : null}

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
  const suggestion = !relay && !data && node !== '' ? '该成员无法转发或承载数据。' : null
  const blocking = node === '' || nodeError !== null || termError !== null || expires === ''

  return (
    <FormStack>
      <Field
        label="目标节点 NodeId"

        error={nodeError}
        hint="目标节点的 NodeID，来自对方 bee member status 的输出；不是公钥。"
      >
        <HexInput value={node} onChange={setNode} bytes={32} disabled={!canDraft} />
      </Field>

      {existing ? (
        <InfoBar tone="info" title="该成员已在管理表中，本次将覆盖其声明">
          已存在节点 {shortHex(existing.node)}；添加会覆盖现有成员配置。
        </InfoBar>
      ) : null}

      <TermField
        label="有效期"

        value={expires}
        onChange={setExpires}
        nowSeconds={nowSeconds}
        disabled={!canDraft}
      />

      <div className="flex flex-wrap gap-6">
        <Toggle label="中继" checked={relay} onChange={setRelay} disabled={!canDraft} />
        <Toggle label="数据" checked={data} onChange={setData} disabled={!canDraft} />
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
            summary: `+ 成员 ${shortHex(node)} · 中继 ${relay ? '开' : '关'} · 数据 ${data ? '开' : '关'} · ${
              expires === PERMANENT ? '永久' : '约定期限'
            }`,
            before: existing
              ? `已有声明 · 中继 ${existing.relay ? '开' : '关'} · 数据 ${existing.data ? '开' : '关'}`
              : '无',
            createdAt: Date.now(),
          })
          setNode('')
        }}
      >
        加入草稿
      </Button>
    </FormStack>
  )
}

