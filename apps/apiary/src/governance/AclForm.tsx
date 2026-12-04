/**
 * ACL 规则表单：增 / 改（`PutAclRule`）与删（`RemoveAclRule`）。
 *
 * 字段照 `governance-ui.md` §3.2：
 *
 * | 字段 | 来源 |
 * | --- | --- |
 * | `rule` | 新增随机生成并冻结；修改复用 `acl.rules.items[].rule` |
 * | `subject` | `members.list.items[].node` |
 * | `resource` | `members.list.items[].resource`（服务端派生的 `node_resource`），**不手填** |
 * | `effect` | 选择 |
 * | `valid_until` | 手填，默认永久 |
 *
 * 删除必须把规则当前 `op` 冻结进草稿，提交前重读 `acl.rules` 核对；变了就标「已过期」，
 * 否则服务端会以 `MANAGEMENT_STALE_RULE_EXPECTED` 拒绝。
 */

import { useMemo, useState } from 'react'
import { PencilLine, Trash2 } from 'lucide-react'
import type { AclRule, MemberRecord } from '../api/types'
import { shortHex } from '../lib/format'
import { Button, Select } from '../shell/controls'
import { Empty, Section } from '../shell/primitives'
import { cn } from '../lib/cn'
import {
  KIND_LABEL,
  PERMANENT,
  aclPutAction,
  aclRemoveAction,
  isNonZeroHex,
  isTerm,
  newDraftId,
  randomRuleId,
} from './model'
import type { DraftItem } from './model'
import { useDraftQueue } from './draft'
import { Field, FormStack, InfoBar, TermField } from './Fields'

export function AclForm({
  rules,
  members,
  nowSeconds,
  draftBlockedReason,
  canDraft,
  onDrafted,
}: {
  rules: readonly AclRule[]
  members: readonly MemberRecord[]
  nowSeconds: number
  draftBlockedReason: string | null
  canDraft: boolean
  onDrafted: () => void
}) {
  const [mode, setMode] = useState<'put' | 'remove'>('put')
  const add = useDraftQueue((state) => state.add)

  return (
    <Section title="规则变更" meta={<span className="text-[12.5px] text-[var(--muted-fg)]">每次提交 1 op</span>}>
      {draftBlockedReason ? <InfoBar tone="denied" title="暂不能起草">{draftBlockedReason}</InfoBar> : null}

      <div className="flex items-center gap-4 border-b border-[var(--border)]">
        {(['put', 'remove'] as const).map((value) => (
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
            {value === 'put' ? (
              <PencilLine size={16} strokeWidth={1.75} />
            ) : (
              <Trash2 size={16} strokeWidth={1.75} />
            )}
            {value === 'put' ? '写入 / 修改规则' : '删除规则'}
          </button>
        ))}
      </div>

      {mode === 'put' ? (
        <PutRule
          rules={rules}
          members={members}
          nowSeconds={nowSeconds}
          canDraft={canDraft}
          onDraft={(item) => {
            add(item)
            onDrafted()
          }}
        />
      ) : (
        <RemoveRule
          rules={rules}
          canDraft={canDraft}
          onDraft={(item) => {
            add(item)
            onDrafted()
          }}
        />
      )}
    </Section>
  )
}

function PutRule({
  rules,
  members,
  nowSeconds,
  canDraft,
  onDraft,
}: {
  rules: readonly AclRule[]
  members: readonly MemberRecord[]
  nowSeconds: number
  canDraft: boolean
  onDraft: (item: DraftItem) => void
}) {
  const nodeRules = rules.filter((rule) => rule.kind === 'node')
  const [editing, setEditing] = useState('')
  const [subjectNode, setSubjectNode] = useState('')
  const [effect, setEffect] = useState<'allow' | 'deny'>('allow')
  const [validUntil, setValidUntil] = useState(PERMANENT)

  const existing = nodeRules.find((rule) => rule.rule === editing)
  const member = members.find((candidate) => candidate.node === subjectNode)
  // 编辑已有规则时，主体与资源锁定为规则现值，避免把「改 effect」变成「换对象」。
  const subject = existing ? existing.subject : member?.node ?? ''
  const resource = existing ? existing.resource : member?.resource ?? ''

  const resourceError = useMemo(() => {
    if (resource === '') return null
    return isNonZeroHex(resource, 16) ? null : '资源 ID 必须是 32 个小写十六进制字符且不全为零'
  }, [resource])
  const termError = validUntil === '' ? null : isTerm(validUntil, nowSeconds) ? null : '必须是未来的时间，或「永久」'
  const blocking =
    resourceError !== null || termError !== null || validUntil === '' || subject === '' || resource === ''

  return (
    <FormStack>
      <Field
        label="修改已有规则"
        source="来自 acl.rules"
        hint="留空则新建；选择后按该 rule 覆写全部字段。"
      >
        <Select value={editing} onChange={(event) => setEditing(event.target.value)} disabled={!canDraft}>
          <option value="">新建规则</option>
          {nodeRules.map((rule) => (
            <option key={rule.rule} value={rule.rule}>
              {shortHex(rule.rule, 4, 4)} · {rule.effect === 'allow' ? '允许' : '拒绝'} ·{' '}
              {shortHex(rule.subject, 6, 4)} → {shortHex(rule.resource, 4, 4)}
            </option>
          ))}
        </Select>
      </Field>

      {existing ? (
        <div className="flex flex-wrap items-center gap-2 rounded-[var(--radius-control)] bg-[var(--panel)] px-3 py-2 text-[12.5px] text-[var(--muted-fg)]">
          <span>当前</span>
          <span className="font-mono">{existing.effect === 'allow' ? 'allow' : 'deny'}</span>
          <span>→ 改为</span>
          <span className="font-mono text-[var(--fg)]">{effect}</span>
        </div>
      ) : null}

      <Field
        label="主体节点"
        source="来自 members.list"
        hint={existing ? '修改既有规则时，主体锁定为规则现值。' : 'ACL 的 subject 是 NodeID。'}
      >
        {existing ? (
          <span className="break-all font-mono text-[15px]">{existing.subject}</span>
        ) : (
          <Select
            value={subjectNode}
            onChange={(event) => setSubjectNode(event.target.value)}
            disabled={!canDraft}
          >
            <option value="">选择成员</option>
            {members.map((candidate) => (
              <option key={candidate.node} value={candidate.node}>
                {shortHex(candidate.node, 8, 6)}
              </option>
            ))}
          </Select>
        )}
      </Field>

      <Field
        label="资源 ID"
        source="派生"
        error={resourceError}
        hint="成员行的 resource 是服务端派生的 node_resource(node)，ACL 规则直接用它，不需要手算 BLAKE3。"
      >
        <span className="break-all font-mono text-[15px]">{resource || '—'}</span>
      </Field>

      <Field label="效果" source="手填">
        <Select
          value={effect}
          onChange={(event) => setEffect(event.target.value === 'deny' ? 'deny' : 'allow')}
          disabled={!canDraft}
        >
          <option value="allow">allow · 允许</option>
          <option value="deny">deny · 拒绝</option>
        </Select>
      </Field>

      <TermField
        label="有效至"
        source="手填"
        value={validUntil}
        onChange={setValidUntil}
        nowSeconds={nowSeconds}
        disabled={!canDraft}
      />

      <Button
        variant="primary"
        size="sm"
        className="self-start"
        disabled={!canDraft || blocking}
        onClick={() => {
          const rule = existing?.rule ?? randomRuleId()
          onDraft({
            id: newDraftId(),
            kind: 'acl.put',
            action: aclPutAction(rule, subject, resource, effect, validUntil),
            expectedOp: existing?.op ?? null,
            resource,
            summary: `${effect === 'allow' ? '允许' : '拒绝'} ${shortHex(subject, 6, 4)} → 资源 ${shortHex(
              resource,
              4,
              4,
            )}${existing ? '' : `（rule ${shortHex(rule, 4, 4)}）`}`,
            before: existing ? `${existing.effect === 'allow' ? '允许' : '拒绝'} · 有效至 ${existing.valid_until}` : '无',
            createdAt: Date.now(),
          })
          setEditing('')
          setSubjectNode('')
        }}
      >
        加入草稿
      </Button>
      <span className="text-[12.5px] text-[var(--muted-fg)]">
        {KIND_LABEL['acl.put']} · 需要 MANAGE_ACL 且 scope 覆盖该资源
      </span>
    </FormStack>
  )
}

function RemoveRule({
  rules,
  canDraft,
  onDraft,
}: {
  rules: readonly AclRule[]
  canDraft: boolean
  onDraft: (item: DraftItem) => void
}) {
  const [ruleId, setRuleId] = useState('')
  const nodeRules = rules.filter((rule) => rule.kind === 'node')
  const selected = nodeRules.find((rule) => rule.rule === ruleId)

  if (nodeRules.length === 0) {
    return <Empty>没有可删除的节点型规则。packet 规则有独立的字段形状，不在此表单内。</Empty>
  }

  return (
    <FormStack>
      <Field
        label="规则"
        source="来自 acl.rules"
        hint="删除时必须冻结该规则当前的 op（写进 claims.parents），否则服务端回 MANAGEMENT_RULE_EXPECTED_NOT_PARENT。"
      >
        <Select value={ruleId} onChange={(event) => setRuleId(event.target.value)} disabled={!canDraft}>
          <option value="">选择规则</option>
          {nodeRules.map((rule) => (
            <option key={rule.rule} value={rule.rule}>
              {shortHex(rule.rule, 4, 4)} · {rule.effect === 'allow' ? '允许' : '拒绝'} ·{' '}
              {shortHex(rule.subject, 6, 4)} → {shortHex(rule.resource, 4, 4)}
            </option>
          ))}
        </Select>
      </Field>

      {selected ? (
        <div className="flex flex-col gap-1 rounded-[var(--radius-control)] bg-[var(--panel)] px-3 py-2">
          <span className="text-[12.5px] text-[var(--muted-fg)]">冻结的当前版本（expected）</span>
          <span className="break-all font-mono text-[12.5px]">{selected.op}</span>
          <span className="text-[12.5px] text-[var(--muted-fg)]">
            提交前会重读 acl.rules 核对；版本变了就把该项标「已过期」，不提交。
          </span>
        </div>
      ) : null}

      <Button
        variant="primary"
        size="sm"
        className="self-start"
        disabled={!canDraft || !selected}
        onClick={() => {
          if (!selected) return
          onDraft({
            id: newDraftId(),
            kind: 'acl.remove',
            action: aclRemoveAction(selected.rule, selected.op),
            expectedOp: selected.op,
            resource: selected.resource,
            summary: `− 规则 ${shortHex(selected.rule, 4, 4)}· ${selected.effect === 'allow' ? '允许' : '拒绝'} ${shortHex(
              selected.subject,
              6,
              4,
            )}`,
            before: `现存规则 · 有效至 ${selected.valid_until}`,
            createdAt: Date.now(),
          })
          setRuleId('')
        }}
      >
        加入草稿
      </Button>
      <span className="text-[12.5px] text-[var(--muted-fg)]">
        {KIND_LABEL['acl.remove']} · 需要 MANAGE_ACL 且 scope 覆盖该资源
      </span>
    </FormStack>
  )
}
