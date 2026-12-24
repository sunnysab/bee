/**
 * IPAM 表单：设置地址池（`SetIpPool`）与释放地址（`ReleaseAddress`）。
 *
 * 字段照 `governance-ui.md` §3.3，来源与校验与 `ipam.ts` 一一对应：
 *
 * | 字段 | 来源 | 校验 |
 * | --- | --- | --- |
 * | `pool` | 改：`ipam.pools.items[].pool`；建：随机生成并冻结 | 非零 Hex16 |
 * | `realm` | `management.head.realm` | 非零；本机没有 realm 时阻断 |
 * | `address` / `prefix_len` | 手填 `地址/前缀` | 无主机位、v6 ≥ 48 且 ULA、不与 VIP 或同 realm 池重叠 |
 * | `kind` | 选择 | `member` / `guest` |
 * | `lease_secs` | 手填，默认 3600 | 非零 u32 |
 *
 * 释放是「释放一条已分配的地址声明」，不是删池：`ReleaseAddress` 只带 `claim`，作用域
 * 由服务端按已提交声明的池判定。删池没有对应动作，`SetIpPool` 是覆盖而非删除。
 */

import { useMemo, useState } from 'react'
import { Boxes, Trash2, UserRound } from 'lucide-react'
import type { GuestAddressStatusRecord, IpamClaim, IpamPool } from '../api/types'
import { formatUnixSeconds, shortHex } from '../lib/format'
import { Button, Input, Select } from '../shell/controls'
import { Empty, Section } from '../shell/primitives'
import { cn } from '../lib/cn'
import { PERMANENT, isDecimal, isNonZeroHex, isTerm, newDraftId, randomRuleId } from './model'
import type { DraftItem } from './model'
import { useDraftQueue } from './draft'
import { Field, FormStack, HexInput, InfoBar, TermField } from './Fields'
import { parseCidr, poolProblem, releaseAddressAction, setGuestAddressAction, setIpPoolAction } from './ipam'

const DEFAULT_LEASE = 3600

/** 从列表行跳进表单时预选的对象；`nonce` 变化才会重新应用一次。 */
export interface IpamFocus {
  mode: 'pool' | 'release' | 'guest-address'
  pool?: string
  claim?: string
  nonce: number
}

export function IpamForm({
  pools,
  claims,
  guestAddresses,
  realm,
  nowSeconds,
  draftBlockedReason,
  canDraft,
  focus,
  onDrafted,
}: {
  pools: readonly IpamPool[]
  claims: readonly IpamClaim[]
  guestAddresses: readonly GuestAddressStatusRecord[]
  /** 本机 realm；`null` 表示本机没有可用的 realm，无法声明池。 */
  realm: string | null
  nowSeconds: number
  draftBlockedReason: string | null
  canDraft: boolean
  focus?: IpamFocus | undefined
  onDrafted: () => void
}) {
  const [mode, setMode] = useState<'pool' | 'release' | 'guest-address'>(focus?.mode ?? 'pool')
  // 行内「编辑 / 释放」只在同一挂载内改变 focus；用 nonce 跟随一次，避免把用户后来的
  // 手动切换又拽回去。
  const [applied, setApplied] = useState(focus?.nonce ?? 0)
  if (focus && focus.nonce !== applied) {
    setApplied(focus.nonce)
    setMode(focus.mode)
  }
  const add = useDraftQueue((state) => state.add)

  return (
    <Section
      title="IPAM 变更"
      meta={<span className="text-[12.5px] text-[var(--muted-fg)]">每次提交 1 op</span>}
    >
      {draftBlockedReason ? <InfoBar tone="denied" title="暂不能起草">{draftBlockedReason}</InfoBar> : null}

      <div className="flex flex-wrap items-center gap-4 border-b border-[var(--border)]">
        {(['pool', 'release', 'guest-address'] as const).map((value) => (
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
            {value === 'pool' ? (
              <Boxes size={16} strokeWidth={1.75} />
            ) : value === 'release' ? (
              <Trash2 size={16} strokeWidth={1.75} />
            ) : (
              <UserRound size={16} strokeWidth={1.75} />
            )}
            {value === 'pool' ? '设置地址池' : value === 'release' ? '释放地址' : '声明访客地址'}
          </button>
        ))}
      </div>

      {mode === 'pool' ? (
        <SetPool
          key={focus?.nonce ?? 0}
          pools={pools}
          realm={realm}
          canDraft={canDraft}
          initialPool={focus?.mode === 'pool' ? focus.pool : undefined}
          onDraft={(item) => {
            add(item)
            onDrafted()
          }}
        />
      ) : mode === 'guest-address' ? (
        <SetGuestAddressForm
          key={focus?.nonce ?? 0}
          pools={pools}
          guestAddresses={guestAddresses}
          realm={realm}
          nowSeconds={nowSeconds}
          canDraft={canDraft}
          initialClaim={focus?.mode === 'guest-address' ? focus.claim : undefined}
          onDraft={(item) => {
            add(item)
            onDrafted()
          }}
        />
      ) : (
        <ReleaseClaim
          key={focus?.nonce ?? 0}
          claims={claims}
          guestAddresses={guestAddresses}
          nowSeconds={nowSeconds}
          canDraft={canDraft}
          initialClaim={focus?.mode === 'release' ? focus.claim : undefined}
          onDraft={(item) => {
            add(item)
            onDrafted()
          }}
        />
      )}
    </Section>
  )
}

function SetPool({
  pools,
  realm,
  canDraft,
  initialPool,
  onDraft,
}: {
  pools: readonly IpamPool[]
  realm: string | null
  canDraft: boolean
  initialPool?: string | undefined
  onDraft: (item: DraftItem) => void
}) {
  const seeded = pools.find((pool) => pool.pool === initialPool)
  const [editing, setEditing] = useState(seeded?.pool ?? '')
  const [cidrText, setCidrText] = useState(
    seeded ? `${seeded.address}/${seeded.prefix_len}` : '',
  )
  const [kind, setKind] = useState<'member' | 'guest'>(seeded?.kind === 'guest' ? 'guest' : 'member')
  const [lease, setLease] = useState(String(seeded?.lease_secs ?? DEFAULT_LEASE))
  // 新建池的 ID 在进入表单时就冻结：预览、校验与最终草稿必须是同一个值。
  const [poolId, setPoolId] = useState(randomRuleId)

  const existing = pools.find((pool) => pool.pool === editing)
  const effectivePool = existing?.pool ?? poolId

  const parsed = useMemo(() => (cidrText.trim() ? parseCidr(cidrText) : null), [cidrText])
  const cidrError = parsed && !parsed.ok ? parsed.reason : null
  const leaseValue = Number(lease)
  const leaseError =
    lease === '' ? null : /^(0|[1-9][0-9]*)$/.test(lease) && leaseValue > 0 && leaseValue <= 4294967295
      ? null
      : '租期必须是 1–4294967295 之间的十进制秒'
  const problem =
    parsed?.ok === true && realm
      ? poolProblem(parsed.cidr, realm, pools, effectivePool)
      : null

  const blocking =
    realm === null || cidrText.trim() === '' || parsed?.ok !== true || cidrError !== null || leaseError !== null || lease === '' || problem !== null

  return (
    <FormStack>
      {realm === null ? (
        <InfoBar tone="warning" title="本机读不到 realm，无法声明地址池">
          地址池必须落在本机 realm 里；realm 只从 `management.head.realm` 读取。若本机尚未
          配置 realm，请先用 <span className="font-mono">bee admin ipam set-pool</span> 之外的本机
          安装流程配置，或由已有管理端提交。
        </InfoBar>
      ) : null}

      <Field
        label="修改已有池"

        hint={
          existing
            ? '选择后按该 pool ID 覆盖全部字段；同一 pool ID 的重复声明是替换。'
            : '留空则新建：池 ID 在加入草稿时生成并冻结。'
        }
      >
        <Select
          value={editing}
          onChange={(event) => {
            setEditing(event.target.value)
            const selected = pools.find((pool) => pool.pool === event.target.value)
            if (selected) {
              setCidrText(`${selected.address}/${selected.prefix_len}`)
              setKind(selected.kind === 'guest' ? 'guest' : 'member')
              setLease(String(selected.lease_secs))
            }
          }}
          disabled={!canDraft}
        >
          <option value="">新建池</option>
          {pools.map((pool) => (
            <option key={pool.pool} value={pool.pool}>
              {pool.address}/{pool.prefix_len} · {pool.kind} · {shortHex(pool.pool, 4, 4)}
            </option>
          ))}
        </Select>
      </Field>

      <Field
        label="地址 / 前缀"

        error={cidrError}
        hint="必须是网络前缀，不带主机位。v6 只接受 ULA fd00::/8 且前缀不小于 48。"
      >
        <Input
          value={cidrText}
          disabled={!canDraft}
          spellCheck={false}
          autoComplete="off"
          placeholder="10.88.0.0/24 或 fd00:42::/64"
          onChange={(event) => setCidrText(event.target.value)}
          className="w-full font-mono"
        />
      </Field>

      <Field label="池 ID">
        <span className="break-all font-mono text-[15px]">{effectivePool}</span>
      </Field>

      <Field label="realm" error={realm === null ? '本机没有可用 realm' : null}>
        <span className="break-all font-mono text-[15px]">{realm ?? '—'}</span>
      </Field>

      <Field label="类型">
        <Select
          value={kind}
          onChange={(event) => setKind(event.target.value === 'guest' ? 'guest' : 'member')}
          disabled={!canDraft}
        >
          <option value="member">member · 成员地址</option>
          <option value="guest">guest · 访客地址</option>
        </Select>
      </Field>

      <Field
        label="租期 秒"

        error={leaseError}
        hint="声明里的租期上限；成员实际申请与续租仍由本机策略决定。"
      >
        <Input
          value={lease}
          disabled={!canDraft}
          inputMode="numeric"
          onChange={(event) => setLease(event.target.value.trim())}
          className="w-[160px] font-mono"
        />
      </Field>

      {problem ? <InfoBar tone="warning" title="这个池不会被服务端接受">{problem}</InfoBar> : null}

      <div className="flex flex-wrap items-center gap-3">
        <Button
          variant="primary"
          size="sm"
          disabled={!canDraft || blocking || parsed?.ok !== true || realm === null}
          onClick={() => {
            if (parsed?.ok !== true || realm === null) return
            onDraft({
              id: newDraftId(),
              kind: 'ipam.pool',
              action: setIpPoolAction(effectivePool, realm, parsed.cidr, kind, leaseValue),
              expectedOp: null,
              resource: effectivePool,
              summary: `地址池 ${parsed.cidr.address}/${parsed.cidr.prefixLen} · ${kind} · ${leaseValue}s`,
              before: existing
                ? `${existing.address}/${existing.prefix_len} · ${existing.kind} · ${existing.lease_secs}s`
                : '无',
              createdAt: Date.now(),
            })
            setEditing('')
            setPoolId(randomRuleId())
            setCidrText('')
            setLease(String(DEFAULT_LEASE))
          }}
        >
          加入草稿
        </Button>
      </div>
    </FormStack>
  )
}

function SetGuestAddressForm({
  pools,
  guestAddresses,
  realm,
  nowSeconds,
  canDraft,
  initialClaim,
  onDraft,
}: {
  pools: readonly IpamPool[]
  guestAddresses: readonly GuestAddressStatusRecord[]
  realm: string | null
  nowSeconds: number
  canDraft: boolean
  initialClaim?: string | undefined
  onDraft: (item: DraftItem) => void
}) {
  const guestPools = useMemo(() => pools.filter((pool) => pool.kind === 'guest'), [pools])
  const initial = guestAddresses.find((status) => status.claim === initialClaim)
  const [editing, setEditing] = useState(initial?.claim ?? '')
  const [claim, setClaim] = useState(initial?.claim ?? randomRuleId())
  const [pool, setPool] = useState(initial?.pool ?? guestPools[0]?.pool ?? '')
  const [guestPublic, setGuestPublic] = useState(initial?.guest_public ?? '')
  const [guestAddress, setGuestAddress] = useState(initial?.guest_address ?? '')
  const [generation, setGeneration] = useState(
    initial ? String(Number(initial.generation) + 1) : '1',
  )
  const [validUntil, setValidUntil] = useState(initial?.valid_until ?? PERMANENT)

  const existing = guestAddresses.find((status) => status.claim === editing)
  const effectiveRealm = existing?.realm ?? realm
  const poolValid = guestPools.some((candidate) => candidate.pool === pool) || existing !== undefined
  const generationNumber = Number(generation)
  const generationError =
    generation === '' || !isDecimal(generation) || generationNumber <= 0 || !Number.isSafeInteger(generationNumber)
      ? 'generation 必须是正整数'
      : null
  const blocking =
    !canDraft ||
    effectiveRealm === null ||
    !isNonZeroHex(claim, 16) ||
    !isNonZeroHex(guestPublic, 32) ||
    !poolValid ||
    generationError !== null ||
    !isTerm(validUntil, nowSeconds)

  return (
    <FormStack>
      {effectiveRealm === null ? (
        <InfoBar tone="warning" title="本机读不到 realm，无法声明访客地址">
          realm 只从 `management.head.realm` 读取；若本机尚未配置 realm，请由已有管理端提交。
        </InfoBar>
      ) : null}
      {guestPools.length === 0 && !existing ? (
        <InfoBar tone="warning" title="没有 Guest 地址池">
          先在「设置地址池」里声明 kind = guest 的地址池，再声明访客固定或动态地址。
        </InfoBar>
      ) : null}

      <Field
        label="修改已有声明"
        hint="选择后按 claim ID 覆盖，必须使用更大的 generation；留空则新建。"
      >
        <Select
          value={editing}
          disabled={!canDraft}
          onChange={(event) => {
            const value = event.target.value
            setEditing(value)
            const selected = guestAddresses.find((status) => status.claim === value)
            if (selected) {
              setClaim(selected.claim)
              setPool(selected.pool)
              setGuestPublic(selected.guest_public)
              setGuestAddress(selected.guest_address ?? '')
              setGeneration(String(Number(selected.generation) + 1))
              setValidUntil(selected.valid_until)
            } else {
              setClaim(randomRuleId())
              setPool(guestPools[0]?.pool ?? '')
              setGuestPublic('')
              setGuestAddress('')
              setGeneration('1')
              setValidUntil(PERMANENT)
            }
          }}
        >
          <option value="">新建声明</option>
          {guestAddresses.map((status) => (
            <option key={status.claim} value={status.claim}>
              {status.effective_address ?? status.guest_address ?? '动态'} · {shortHex(status.guest_public, 4, 4)} ·{' '}
              {status.expired ? '已过期' : (status.phase ?? '已声明')}
            </option>
          ))}
        </Select>
      </Field>

      <Field label="claim ID" hint="新声明在此表单打开时生成并冻结；已有声明沿用原 ID。">
        <span className="break-all font-mono text-[15px]">{claim}</span>
      </Field>

      <Field label="Guest 身份公钥">
        <HexInput
          value={guestPublic}
          onChange={setGuestPublic}
          bytes={32}
          disabled={!canDraft || existing !== undefined}
        />
      </Field>

      <Field label="地址池" error={poolValid ? null : '请选择 Guest 地址池'}>
        <Select value={pool} onChange={(event) => setPool(event.target.value)} disabled={!canDraft || existing !== undefined}>
          <option value="">选择 Guest 池</option>
          {guestPools.map((candidate) => (
            <option key={candidate.pool} value={candidate.pool}>
              {candidate.address}/{candidate.prefix_len} · {shortHex(candidate.pool, 4, 4)}
            </option>
          ))}
        </Select>
      </Field>

      <Field label="固定地址（可选）" hint="留空表示动态分配，由持有池分配权限的成员选址；固定地址必须位于所选池内。">
        <Input
          value={guestAddress}
          disabled={!canDraft}
          spellCheck={false}
          autoComplete="off"
          placeholder="10.99.1.2 或 fd00:42::2"
          onChange={(event) => setGuestAddress(event.target.value.trim())}
          className="w-full font-mono"
        />
      </Field>

      <Field label="generation" error={generationError}>
        <Input
          value={generation}
          disabled={!canDraft}
          inputMode="numeric"
          onChange={(event) => setGeneration(event.target.value.trim())}
          className="w-[160px] font-mono"
        />
      </Field>

      <TermField label="声明有效期" value={validUntil} onChange={setValidUntil} nowSeconds={nowSeconds} disabled={!canDraft} />

      <div className="flex flex-wrap items-center gap-3">
        <Button
          variant="primary"
          size="sm"
          disabled={blocking || effectiveRealm === null}
          onClick={() => {
            if (effectiveRealm === null || blocking) return
            const fixed = guestAddress.trim() || null
            onDraft({
              id: newDraftId(),
              kind: 'ipam.guest_address',
              action: setGuestAddressAction(claim, effectiveRealm, pool, guestPublic, fixed, generation, validUntil),
              expectedOp: null,
              resource: pool,
              summary: `访客地址 ${shortHex(guestPublic, 4, 4)} · ${fixed ?? '动态'} · ${shortHex(claim, 4, 4)}`,
              before: existing
                ? `${existing.effective_address ?? existing.guest_address ?? '动态'} · gen ${existing.generation}`
                : '无',
              createdAt: Date.now(),
            })
            setEditing('')
            setClaim(randomRuleId())
            setGuestPublic('')
            setGuestAddress('')
            setGeneration('1')
            setValidUntil(PERMANENT)
            setPool(guestPools[0]?.pool ?? '')
          }}
        >
          加入草稿
        </Button>
      </div>
    </FormStack>
  )
}

function ReleaseClaim({
  claims,
  guestAddresses,
  nowSeconds,
  canDraft,
  initialClaim,
  onDraft,
}: {
  claims: readonly IpamClaim[]
  guestAddresses: readonly GuestAddressStatusRecord[]
  nowSeconds: number
  canDraft: boolean
  initialClaim?: string | undefined
  onDraft: (item: DraftItem) => void
}) {
  const options = [
    ...claims.map((claim) => ({
      claim: claim.claim,
      pool: claim.pool,
      address: claim.address,
      node: claim.node,
      kind: claim.kind,
      valid_until: claim.valid_until,
    })),
    ...guestAddresses.map((status) => ({
      claim: status.claim,
      pool: status.pool,
      address: status.effective_address ?? status.guest_address ?? '动态地址',
      node: status.guest_public,
      kind: 'guest-address',
      valid_until: status.valid_until,
    })),
  ]
  const [claimId, setClaimId] = useState(
    options.some((claim) => claim.claim === initialClaim) ? (initialClaim ?? '') : '',
  )
  const selected = options.find((claim) => claim.claim === claimId)
  const expired = selected ? Number(selected.valid_until) <= nowSeconds : false

  if (options.length === 0) {
    return (
      <Empty>
        本机没有可释放的地址声明。释放只针对已提交的声明，可从 ipam.claims 或 guest.addresses 查看；地址池本身没有删除动作。
      </Empty>
    )
  }

  return (
    <FormStack>
      <Field
        label="地址声明"

        hint="释放只作用于该声明，不删除地址池；作用域由服务端按声明所在的池判定。"
      >
        <Select value={claimId} onChange={(event) => setClaimId(event.target.value)} disabled={!canDraft}>
          <option value="">选择声明</option>
          {options.map((claim) => (
            <option key={claim.claim} value={claim.claim}>
              {claim.address} · {shortHex(claim.node, 6, 4)} · {claim.kind}
            </option>
          ))}
        </Select>
      </Field>

      {selected ? (
        <div className="flex flex-col gap-1 rounded-[var(--radius-control)] bg-[var(--panel)] px-3 py-2">
          <span className="text-[12.5px] text-[var(--muted-fg)]">地址池</span>
          <span className="break-all font-mono text-[12.5px]">{selected.pool}</span>
          <span className="text-[12.5px] text-[var(--muted-fg)]">
            有效至 {selected.valid_until === PERMANENT ? '永久' : formatUnixSeconds(selected.valid_until)}
            {expired ? ' · 已过期；释放仍是安全的收尾' : ''}
          </span>
        </div>
      ) : null}

      <div className="flex flex-wrap items-center gap-3">
        <Button
          variant="primary"
          size="sm"
          disabled={!canDraft || !selected}
          onClick={() => {
            if (!selected) return
            onDraft({
              id: newDraftId(),
              kind: 'ipam.release',
              action: releaseAddressAction(selected.claim),
              expectedOp: null,
              resource: selected.pool,
              summary: `释放 ${selected.address} · ${shortHex(selected.claim, 4, 4)}`,
              before: `声明有效至 ${selected.valid_until}`,
              createdAt: Date.now(),
            })
            setClaimId('')
          }}
        >
          加入草稿
        </Button>
      </div>
    </FormStack>
  )
}
