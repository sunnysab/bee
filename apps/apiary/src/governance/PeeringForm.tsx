/**
 * 跨网关系与四类策略表单：关系、发现、访问、中继、资源以及访问规则删除。
 *
 * 首次创建时 expected_op 使用全零；更新或删除已有对象时填写当前操作 ID，
 * 该 ID 会同时写入动作和 claims.parents。服务端仍负责能力、范围和父依赖校验。
 */

import { useState } from 'react'
import type { Hex16, Hex32 } from '../api/types'
import { Button, Input, Select } from '../shell/controls'
import { Section } from '../shell/primitives'
import {
  PERMANENT,
  ZERO_HEX32,
  isDecimal,
  isHex,
  isNonZeroHex,
  isTerm,
  newDraftId,
  parsePeeringPortRange,
  parsePeeringSelector,
  peeringAccessAction,
  peeringAccessRemoveAction,
  peeringDiscoveryAction,
  peeringRelationAction,
  peeringRelayAction,
  peeringResourcesAction,
  randomRuleId,
} from './model'
import type { DraftItem, GovernanceKind } from './model'
import { useDraftQueue } from './draft'
import { Field, FormStack, HexInput, InfoBar, TermField, Toggle } from './Fields'

type Mode = 'relation' | 'discovery' | 'access' | 'access.remove' | 'relay' | 'resources'

const MODE_LABEL: Record<Mode, string> = {
  relation: '关系',
  discovery: '发现策略',
  access: '访问规则',
  'access.remove': '删除访问规则',
  relay: '中继策略',
  resources: '资源策略',
}

const MODE_KIND: Record<Mode, GovernanceKind> = {
  relation: 'peering.relation',
  discovery: 'peering.discovery',
  access: 'peering.access',
  'access.remove': 'peering.access.remove',
  relay: 'peering.relay',
  resources: 'peering.resources',
}

function uint(value: string, max: number, min = 0): number | null {
  if (!/^(0|[1-9][0-9]*)$/.test(value)) return null
  const parsed = Number(value)
  if (!Number.isSafeInteger(parsed) || parsed < min || parsed > max) return null
  return parsed
}

function positiveDecimal(value: string): boolean {
  return isDecimal(value) && /[1-9]/.test(value)
}

function optionalCidr(value: string): string | null | 'invalid' {
  const text = value.trim()
  if (text === '') return null
  return /^[0-9a-fA-F:.]+\/[0-9]{1,3}$/.test(text) ? text : 'invalid'
}

export function PeeringForm({
  nowSeconds,
  draftBlockedReason,
  canDraft,
  onDrafted,
}: {
  nowSeconds: number
  draftBlockedReason: string | null
  canDraft: boolean
  onDrafted: () => void
}) {
  const add = useDraftQueue((state) => state.add)
  const [mode, setMode] = useState<Mode>('relation')
  const [relation, setRelation] = useState('')
  const [expectedOp, setExpectedOp] = useState<Hex32>(ZERO_HEX32)
  const [enabled, setEnabled] = useState(true)
  const [accessForward, setAccessForward] = useState(true)
  const [relayForward, setRelayForward] = useState(true)
  const [values, setValues] = useState(() => ({
    remoteNetwork: '',
    remoteRoot: '',
    generation: '1',
    notBefore: String(nowSeconds),
    relationExpires: PERMANENT,
    version: '1',
    visibility: 'shared_directory',
    audience: 'all',
    targets: 'all',
    fields: '15',
    dht: 'off',
    validUntil: PERMANENT,
    rule: randomRuleId(),
    direction: 'local_to_remote',
    effect: 'allow',
    subject: 'all',
    target: 'all',
    source: '',
    destination: '',
    protocol: '6',
    sourcePorts: 'any',
    destinationPorts: 'any',
    role: 'borrow',
    members: 'all',
    providers: 'all',
    maxCircuits: '16',
    maxPending: '32',
    maxQueuedBytes: '1048576',
    maxBytesPerSec: '1048576',
    maxSessions: '64',
  }))
  const set = (key: keyof typeof values, value: string) =>
    setValues((previous) => ({ ...previous, [key]: value }))

  const relationError =
    relation === '' ? '必须填写关系 ID' : isNonZeroHex(relation, 32) ? null : '必须是 64 位小写十六进制且不全零'
  const expectedError = isHex(expectedOp, 32) ? null : '必须是 64 位小写十六进制'
  const termError = isTerm(values.validUntil, nowSeconds) ? null : '必须是未来的时间，或「永久」'
  const relationTermError =
    values.relationExpires === PERMANENT || isTerm(values.relationExpires, nowSeconds)
      ? null
      : '必须是未来的时间，或「永久」'
  const audience = parsePeeringSelector(values.audience)
  const targets = parsePeeringSelector(values.targets)
  const subject = parsePeeringSelector(values.subject)
  const target = parsePeeringSelector(values.target)
  const members = parsePeeringSelector(values.members)
  const providers = parsePeeringSelector(values.providers)
  const sourcePorts = parsePeeringPortRange(values.sourcePorts)
  const destinationPorts = parsePeeringPortRange(values.destinationPorts)
  const source = optionalCidr(values.source)
  const destination = optionalCidr(values.destination)
  const version = positiveDecimal(values.version)
  const generation = positiveDecimal(values.generation)
  const protocol = uint(values.protocol, 255)
  const fields = uint(values.fields, 15)
  const maxCircuits = uint(values.maxCircuits, 65535)
  const maxPending = uint(values.maxPending, 65535)
  const maxSessions = uint(values.maxSessions, 65535)
  const maxQueuedBytes = uint(values.maxQueuedBytes, 0xffff_ffff)
  const maxBytesPerSec = uint(values.maxBytesPerSec, 0xffff_ffff)
  const ruleError = isNonZeroHex(values.rule, 16) ? null : '必须是 32 位小写十六进制且不全零'

  let error: string | null = null
  if (mode !== 'relation' && relationError) error = `关系 ID：${relationError}`
  else if (expectedError) error = `当前操作 ID：${expectedError}`
  else if (mode === 'relation') {
    if (!isHex(values.remoteNetwork, 6)) error = '远端网络必须是 12 位小写十六进制'
    else if (!isNonZeroHex(values.remoteRoot, 32)) error = '远端根必须是 64 位非零小写十六进制'
    else if (!generation) error = '代数必须是正整数'
    else if (!isDecimal(values.notBefore) || !positiveDecimal(values.notBefore)) error = '生效时间必须是正整数'
    else if (relationTermError) error = relationTermError
    else if (
      values.relationExpires !== PERMANENT &&
      Number(values.relationExpires) <= Number(values.notBefore)
    ) {
      error = '关系过期时间必须晚于生效时间'
    }
  } else if (mode === 'discovery') {
    if (!version) error = '版本必须是正整数'
    else if (!audience) error = '受众选择器无效'
    else if (!targets) error = '目标选择器无效'
    else if (fields === null) error = '发现字段位图必须是 0 到 15'
    else if (termError) error = termError
  } else if (mode === 'access') {
    if (ruleError) error = ruleError
    else if (!version) error = '版本必须是正整数'
    else if (!subject) error = '主体选择器无效'
    else if (!target) error = '目标选择器无效'
    else if (source === 'invalid') error = '源 CIDR 无效'
    else if (destination === 'invalid') error = '目的 CIDR 无效'
    else if (protocol === null) error = '协议号必须在 0 到 255'
    else if (!sourcePorts) error = '源端口必须是 any 或 start:end'
    else if (!destinationPorts) error = '目的端口必须是 any 或 start:end'
    else if (termError) error = termError
  } else if (mode === 'access.remove') {
    if (ruleError) error = ruleError
  } else if (mode === 'relay') {
    if (!version) error = '版本必须是正整数'
    else if (!members) error = '成员选择器无效'
    else if (!providers) error = '提供者选择器无效'
    else if (maxCircuits === null) error = '最大通道数无效'
    else if (maxPending === null) error = '最大待建连接数无效'
    else if (maxQueuedBytes === null) error = '最大队列字节数无效'
    else if (maxBytesPerSec === null) error = '最大每秒字节数无效'
    else if (termError) error = termError
  } else {
    if (!version) error = '版本必须是正整数'
    else if (maxSessions === null) error = '最大会话数无效'
    else if (maxCircuits === null) error = '最大通道数无效'
    else if (maxPending === null) error = '最大待建连接数无效'
    else if (maxQueuedBytes === null) error = '最大队列字节数无效'
    else if (maxBytesPerSec === null) error = '最大每秒字节数无效'
    else if (termError) error = termError
  }

  const submit = () => {
    if (error !== null) return
    const expectedParent = isNonZeroHex(expectedOp, 32) ? (expectedOp as Hex32) : null
    const relationId = relation as Hex32
    const rule = values.rule as Hex16
    let kind: GovernanceKind
    let action: DraftItem['action']
    let summary: string
    switch (mode) {
      case 'relation':
        kind = MODE_KIND[mode]
        action = peeringRelationAction({
          relationNetwork: values.remoteNetwork,
          remoteRoot: values.remoteRoot,
          generation: values.generation,
          notBefore: values.notBefore,
          expires: values.relationExpires,
          expectedOp,
          enabled,
        })
        summary = `关系 ${values.remoteNetwork} → 根 ${values.remoteRoot.slice(0, 12)}…`
        break
      case 'discovery':
        kind = MODE_KIND[mode]
        action = peeringDiscoveryAction({
          relation: relationId,
          version: values.version,
          visibility: values.visibility as 'on_demand' | 'list_allowed' | 'shared_directory',
          audience: audience!,
          targets: targets!,
          fields: fields!,
          dht: values.dht as 'off' | 'lookup' | 'announce',
          validUntil: values.validUntil,
          expectedOp,
          enabled,
        })
        summary = `发现策略 · 关系 ${relationId.slice(0, 12)}… · v${values.version}`
        break
      case 'access':
        kind = MODE_KIND[mode]
        action = peeringAccessAction({
          rule,
          relation: relationId,
          direction: values.direction as 'local_to_remote' | 'remote_to_local',
          effect: values.effect as 'allow' | 'deny',
          subject: subject!,
          target: target!,
          source: source === 'invalid' ? null : source,
          destination: destination === 'invalid' ? null : destination,
          protocol: protocol!,
          sourcePorts: sourcePorts!,
          destinationPorts: destinationPorts!,
          version: values.version,
          validUntil: values.validUntil,
          expectedOp,
        })
        summary = `访问规则 ${values.effect} · ${values.direction} · ${rule.slice(0, 8)}…`
        break
      case 'access.remove':
        kind = MODE_KIND[mode]
        action = peeringAccessRemoveAction(relationId, rule, expectedOp)
        summary = `删除访问规则 ${rule.slice(0, 8)}…`
        break
      case 'relay':
        kind = MODE_KIND[mode]
        action = peeringRelayAction({
          relation: relationId,
          role: values.role as 'borrow' | 'provide',
          version: values.version,
          members: members!,
          providers: providers!,
          maxCircuits: maxCircuits!,
          maxPending: maxPending!,
          maxQueuedBytes: maxQueuedBytes!,
          maxBytesPerSec: maxBytesPerSec!,
          validUntil: values.validUntil,
          expectedOp,
          enabled,
        })
        summary = `中继策略 ${values.role} · 关系 ${relationId.slice(0, 12)}…`
        break
      case 'resources':
        kind = MODE_KIND[mode]
        action = peeringResourcesAction({
          relation: relationId,
          version: values.version,
          accessForward,
          relayForward,
          maxSessions: maxSessions!,
          maxCircuits: maxCircuits!,
          maxPending: maxPending!,
          maxQueuedBytes: maxQueuedBytes!,
          maxBytesPerSec: maxBytesPerSec!,
          validUntil: values.validUntil,
          expectedOp,
          enabled,
        })
        summary = `资源策略 · 访问转发 ${accessForward ? '开' : '关'} · 中继转发 ${relayForward ? '开' : '关'}`
        break
    }
    add({
      id: newDraftId(),
      kind,
      action,
      expectedOp: expectedParent,
      summary,
      before: expectedParent ? '更新现有对象' : '无',
      resource: null,
      createdAt: Date.now(),
    })
    if (mode === 'access') set('rule', randomRuleId())
    onDrafted()
  }

  const selectorHint =
    '节点 64 位十六进制、guest:<GuestID>、guest:*、group:N / group:N:future、group:any、all 或 all:current'

  return (
    <Section title="跨网关系与策略" meta={<span className="text-[12.5px] text-[var(--muted-fg)]">每次提交 1 op</span>}>
      {draftBlockedReason ? <InfoBar tone="denied" title="暂不能起草">{draftBlockedReason}</InfoBar> : null}
      <FormStack>
        <Field label="动作类型">
          <Select value={mode} onChange={(event) => setMode(event.target.value as Mode)} disabled={!canDraft}>
            {(Object.keys(MODE_LABEL) as Mode[]).map((value) => (
              <option key={value} value={value}>
                {MODE_LABEL[value]}
              </option>
            ))}
          </Select>
        </Field>

        {mode !== 'relation' ? (
          <Field label="关系 ID" error={relation ? relationError : null} hint="由双方网络与信任根派生的 32 字节标识">
            <HexInput bytes={32} value={relation} onChange={setRelation} disabled={!canDraft} />
          </Field>
        ) : null}

        <Field
          label="当前操作 ID（expected_op）"
          error={expectedError}
          hint="首次创建保持全零；更新或删除时填写对象当前提交的操作 ID。"
        >
          <HexInput bytes={32} value={expectedOp} onChange={(value) => setExpectedOp(value as Hex32)} disabled={!canDraft} />
        </Field>

        {mode === 'relation' ? (
          <>
            <Field label="远端网络 ID" error={values.remoteNetwork && !isHex(values.remoteNetwork, 6) ? '必须是 12 位小写十六进制' : null}>
              <HexInput bytes={6} value={values.remoteNetwork} onChange={(value) => set('remoteNetwork', value)} disabled={!canDraft} />
            </Field>
            <Field label="远端网络根" error={values.remoteRoot && !isNonZeroHex(values.remoteRoot, 32) ? '必须是 64 位非零小写十六进制' : null}>
              <HexInput bytes={32} value={values.remoteRoot} onChange={(value) => set('remoteRoot', value)} disabled={!canDraft} />
            </Field>
            <Field label="代数 generation" hint="整数，每次重新批准关系时递增">
              <Input value={values.generation} onChange={(event) => set('generation', event.target.value)} disabled={!canDraft} />
            </Field>
            <Field label="生效时间（Unix 秒）">
              <Input value={values.notBefore} onChange={(event) => set('notBefore', event.target.value)} disabled={!canDraft} />
            </Field>
            <TermField label="关系过期" value={values.relationExpires} onChange={(value) => set('relationExpires', value)} nowSeconds={nowSeconds} disabled={!canDraft} />
          </>
        ) : null}

        {mode === 'discovery' ? (
          <>
            <Field label="策略版本 version">
              <Input value={values.version} onChange={(event) => set('version', event.target.value)} disabled={!canDraft} />
            </Field>
            <Field label="可见性">
              <Select value={values.visibility} onChange={(event) => set('visibility', event.target.value)} disabled={!canDraft}>
                <option value="on_demand">on_demand · 按需</option>
                <option value="list_allowed">list_allowed · 允许列表</option>
                <option value="shared_directory">shared_directory · 共享目录</option>
              </Select>
            </Field>
            <Field label="受众选择器" error={values.audience && !audience ? selectorHint : null} hint={selectorHint}>
              <Input value={values.audience} onChange={(event) => set('audience', event.target.value)} disabled={!canDraft} />
            </Field>
            <Field label="目标选择器" error={values.targets && !targets ? selectorHint : null} hint={selectorHint}>
              <Input value={values.targets} onChange={(event) => set('targets', event.target.value)} disabled={!canDraft} />
            </Field>
            <Field label="字段位图 fields" hint="bit0 成员、bit1 服务、bit2 候选、bit3 转发">
              <Input value={values.fields} onChange={(event) => set('fields', event.target.value)} disabled={!canDraft} />
            </Field>
            <Field label="关系 DHT 模式" hint="治理权限上限；本机仍需显式绑定执行模式">
              <Select value={values.dht} onChange={(event) => set('dht', event.target.value)} disabled={!canDraft}>
                <option value="off">off · 禁用</option>
                <option value="lookup">lookup · 仅查询</option>
                <option value="announce">announce · 公告并查询</option>
              </Select>
            </Field>
            <TermField label="有效至" value={values.validUntil} onChange={(value) => set('validUntil', value)} nowSeconds={nowSeconds} disabled={!canDraft} />
          </>
        ) : null}

        {mode === 'access' || mode === 'access.remove' ? (
          <Field label="规则 ID" error={values.rule && ruleError ? ruleError : null}>
            <HexInput bytes={16} value={values.rule} onChange={(value) => set('rule', value)} disabled={!canDraft} />
            {mode === 'access' ? (
              <Button variant="secondary" size="sm" className="mt-1 self-start" disabled={!canDraft} onClick={() => set('rule', randomRuleId())}>
                生成新规则 ID
              </Button>
            ) : null}
          </Field>
        ) : null}

        {mode === 'access' ? (
          <>
            <Field label="策略版本 version">
              <Input value={values.version} onChange={(event) => set('version', event.target.value)} disabled={!canDraft} />
            </Field>
            <Field label="方向">
              <Select value={values.direction} onChange={(event) => set('direction', event.target.value)} disabled={!canDraft}>
                <option value="local_to_remote">local_to_remote · 本网到远端</option>
                <option value="remote_to_local">remote_to_local · 远端到本网</option>
              </Select>
            </Field>
            <Field label="效果">
              <Select value={values.effect} onChange={(event) => set('effect', event.target.value)} disabled={!canDraft}>
                <option value="allow">allow · 允许</option>
                <option value="deny">deny · 拒绝</option>
              </Select>
            </Field>
            <Field label="主体选择器" error={values.subject && !subject ? selectorHint : null} hint={selectorHint}>
              <Input value={values.subject} onChange={(event) => set('subject', event.target.value)} disabled={!canDraft} />
            </Field>
            <Field label="目标选择器" error={values.target && !target ? selectorHint : null} hint={selectorHint}>
              <Input value={values.target} onChange={(event) => set('target', event.target.value)} disabled={!canDraft} />
            </Field>
            <Field label="源 CIDR（可选）" error={source === 'invalid' ? '格式应为 IPv4/IPv6/前缀长度' : null}>
              <Input value={values.source} onChange={(event) => set('source', event.target.value)} disabled={!canDraft} />
            </Field>
            <Field label="目的 CIDR（可选）" error={destination === 'invalid' ? '格式应为 IPv4/IPv6/前缀长度' : null}>
              <Input value={values.destination} onChange={(event) => set('destination', event.target.value)} disabled={!canDraft} />
            </Field>
            <Field label="协议号" hint="0 任意、1 ICMP、6 TCP、17 UDP、58 ICMPv6">
              <Input value={values.protocol} onChange={(event) => set('protocol', event.target.value)} disabled={!canDraft} />
            </Field>
            <Field label="源端口范围" error={!sourcePorts ? '必须是 any 或 start:end' : null}>
              <Input value={values.sourcePorts} onChange={(event) => set('sourcePorts', event.target.value)} disabled={!canDraft} />
            </Field>
            <Field label="目的端口范围" error={!destinationPorts ? '必须是 any 或 start:end' : null}>
              <Input value={values.destinationPorts} onChange={(event) => set('destinationPorts', event.target.value)} disabled={!canDraft} />
            </Field>
            <TermField label="有效至" value={values.validUntil} onChange={(value) => set('validUntil', value)} nowSeconds={nowSeconds} disabled={!canDraft} />
          </>
        ) : null}

        {mode === 'relay' ? (
          <>
            <Field label="策略版本 version">
              <Input value={values.version} onChange={(event) => set('version', event.target.value)} disabled={!canDraft} />
            </Field>
            <Field label="角色">
              <Select value={values.role} onChange={(event) => set('role', event.target.value)} disabled={!canDraft}>
                <option value="borrow">borrow · 借用</option>
                <option value="provide">provide · 提供</option>
              </Select>
            </Field>
            <Field label="成员选择器" error={values.members && !members ? selectorHint : null} hint={selectorHint}>
              <Input value={values.members} onChange={(event) => set('members', event.target.value)} disabled={!canDraft} />
            </Field>
            <Field label="提供者选择器" error={values.providers && !providers ? selectorHint : null} hint={selectorHint}>
              <Input value={values.providers} onChange={(event) => set('providers', event.target.value)} disabled={!canDraft} />
            </Field>
            <Field label="最大通道数">
              <Input value={values.maxCircuits} onChange={(event) => set('maxCircuits', event.target.value)} disabled={!canDraft} />
            </Field>
            <Field label="最大待建连接">
              <Input value={values.maxPending} onChange={(event) => set('maxPending', event.target.value)} disabled={!canDraft} />
            </Field>
            <Field label="最大排队字节">
              <Input value={values.maxQueuedBytes} onChange={(event) => set('maxQueuedBytes', event.target.value)} disabled={!canDraft} />
            </Field>
            <Field label="每秒最大字节">
              <Input value={values.maxBytesPerSec} onChange={(event) => set('maxBytesPerSec', event.target.value)} disabled={!canDraft} />
            </Field>
            <TermField label="有效至" value={values.validUntil} onChange={(value) => set('validUntil', value)} nowSeconds={nowSeconds} disabled={!canDraft} />
          </>
        ) : null}

        {mode === 'resources' ? (
          <>
            <Field label="策略版本 version">
              <Input value={values.version} onChange={(event) => set('version', event.target.value)} disabled={!canDraft} />
            </Field>
            <Toggle label="参与访问转发" checked={accessForward} onChange={setAccessForward} disabled={!canDraft} />
            <Toggle label="参与中继转发" checked={relayForward} onChange={setRelayForward} disabled={!canDraft} />
            <Field label="最大会话数">
              <Input value={values.maxSessions} onChange={(event) => set('maxSessions', event.target.value)} disabled={!canDraft} />
            </Field>
            <Field label="最大通道数">
              <Input value={values.maxCircuits} onChange={(event) => set('maxCircuits', event.target.value)} disabled={!canDraft} />
            </Field>
            <Field label="最大待建连接">
              <Input value={values.maxPending} onChange={(event) => set('maxPending', event.target.value)} disabled={!canDraft} />
            </Field>
            <Field label="最大排队字节">
              <Input value={values.maxQueuedBytes} onChange={(event) => set('maxQueuedBytes', event.target.value)} disabled={!canDraft} />
            </Field>
            <Field label="每秒最大字节">
              <Input value={values.maxBytesPerSec} onChange={(event) => set('maxBytesPerSec', event.target.value)} disabled={!canDraft} />
            </Field>
            <TermField label="有效至" value={values.validUntil} onChange={(value) => set('validUntil', value)} nowSeconds={nowSeconds} disabled={!canDraft} />
          </>
        ) : null}

        {mode === 'relation' || mode === 'discovery' || mode === 'relay' || mode === 'resources' ? (
          <Toggle label="启用该关系或策略" checked={enabled} onChange={setEnabled} disabled={!canDraft} />
        ) : null}

        {error ? <span className="text-[12.5px] text-[var(--destructive-text)]">{error}</span> : null}
        <Button variant="primary" size="sm" className="self-start" disabled={!canDraft || error !== null} onClick={submit}>
          加入草稿
        </Button>
      </FormStack>
    </Section>
  )
}
