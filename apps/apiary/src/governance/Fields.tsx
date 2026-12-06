/**
 * 治理表单的共用控件：字段（含来源标注与本地校验）、期限输入、只读提示条。
 *
 * 所有文案都只出现在这三处之一，页面不再各自发明一套。字段来源是固定词汇：
 * `来自 members.list` / `来自 acl.rules` / `来自 ipam.pools` / `来自 ipam.claims` /
 * `手填` / `派生` / `随机生成`。
 */

import { Info } from 'lucide-react'
import type { ReactNode } from 'react'
import { cn } from '../lib/cn'
import { Input, Select } from '../shell/controls'
import { PERMANENT, isTerm, localInputToSeconds, secondsToLocalInput } from './model'

/** 字段来源标注：治理表单的固定词汇，新增来源时同步这里。 */
export type FieldSource =
  | '来自 members.list'
  | '来自 acl.rules'
  | '来自 ipam.pools'
  | '来自 ipam.claims'
  | '手填'
  | '派生'
  | '随机生成'

export function SourceTag({ source }: { source: FieldSource }) {
  return <span className="text-[12.5px] text-[var(--subtle-fg)]">{source}</span>
}

/**
 * 一个字段：标签 + 来源 + 输入 + 行内错误。
 *
 * 错误只在该字段非空且不合法时出现，避免空表单一片红。
 */
export function Field({
  label,
  source,
  error,
  hint,
  children,
}: {
  label: ReactNode
  source?: FieldSource | undefined
  error?: string | null | undefined
  hint?: ReactNode
  children: ReactNode
}) {
  return (
    <label className="flex min-w-0 flex-col gap-1">
      <span className="flex flex-wrap items-baseline justify-between gap-x-3">
        <span className="text-[15px] text-[var(--fg)]">{label}</span>
        {source ? <SourceTag source={source} /> : null}
      </span>
      {children}
      {hint ? <span className="text-[12.5px] text-[var(--muted-fg)]">{hint}</span> : null}
      {error ? <span className="text-[12.5px] text-[var(--destructive-text)]">{error}</span> : null}
    </label>
  )
}

/** 十六进制输入：等宽、小写、自动去空格；不合法时给出长度提示。 */
export function HexInput({
  value,
  onChange,
  bytes,
  placeholder,
  disabled,
}: {
  value: string
  onChange: (value: string) => void
  bytes: number
  placeholder?: string
  disabled?: boolean
}) {
  return (
    <Input
      value={value}
      disabled={disabled}
      spellCheck={false}
      autoComplete="off"
      placeholder={placeholder ?? `${bytes * 2} 个小写十六进制字符`}
      onChange={(event) => onChange(event.target.value.replace(/\s+/g, '').toLowerCase())}
      className="w-full font-mono"
    />
  )
}

/**
 * 期限字段：`datetime-local` 或「永久」二选一。
 *
 * 服务端要求规范十进制秒，`0` 直接拒绝；`datetime-local` 只是输入手段，值永远以
 * 十进制秒写进 op。禁止把空值当成永久：空就是缺值。
 */
export function TermField({
  label,
  source,
  value,
  onChange,
  nowSeconds,
  disabled,
}: {
  label: ReactNode
  source?: FieldSource | undefined
  value: string
  onChange: (value: string) => void
  nowSeconds: number
  disabled?: boolean
}) {
  const permanent = value === PERMANENT
  const error = value === '' ? null : isTerm(value, nowSeconds) ? null : '必须是未来的时间，或「永久」'
  return (
    <Field label={label} source={source} error={error}>
      <div className="flex flex-wrap items-center gap-2">
        <Select
          value={permanent ? 'permanent' : 'timed'}
          disabled={disabled}
          onChange={(event) => {
            // 切到「指定时间」先给一个合法默认（一小时后），空值不是合法期限。
            if (event.target.value === 'permanent') onChange(PERMANENT)
            else onChange(String(nowSeconds + 3_600))
          }}
          className="w-[112px] shrink-0"
        >
          <option value="permanent">永久</option>
          <option value="timed">指定时间</option>
        </Select>
        {permanent ? (
          <span className="text-[15px] text-[var(--muted-fg)]">不过期</span>
        ) : (
          <Input
            type="datetime-local"
            disabled={disabled}
            value={secondsToLocalInput(value)}
            onChange={(event) => {
              const seconds = localInputToSeconds(event.target.value)
              onChange(seconds ?? '')
            }}
            className="min-w-0 flex-1"
          />
        )}
      </div>
    </Field>
  )
}

/** 只读提示条：不是错误，不用破坏性颜色；`denied` 时给「如何获得」。 */
export function InfoBar({
  tone = 'info',
  title,
  children,
  action,
}: {
  tone?: 'info' | 'denied' | 'warning'
  title: ReactNode
  children?: ReactNode
  action?: ReactNode
}) {
  return (
    <div
      className={cn(
        'flex flex-col gap-1 rounded-[var(--radius-group)] border-l-2 bg-[var(--surface)] px-4 py-3',
        tone === 'denied' && 'border-[var(--warning)]',
        tone === 'info' && 'border-[var(--border-strong)]',
        tone === 'warning' && 'border-[var(--destructive)]',
      )}
    >
      <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
        <Info size={16} strokeWidth={1.75} className="shrink-0 text-[var(--muted-fg)]" />
        <span className="text-[15px] text-[var(--fg)]">{title}</span>
        {action}
      </div>
      {children ? <div className="text-[12.5px] text-[var(--muted-fg)]">{children}</div> : null}
    </div>
  )
}

/** 只读原因：区分「本机没有这条记录」与「本机不给你看」。 */
export function ReadDenied({
  capability,
  children,
}: {
  capability: string
  children?: ReactNode
}) {
  return (
    <InfoBar tone="denied" title={`本机不给这个身份读：缺少 ${capability}`}>
      {children ?? (
        <>
          <span className="font-mono">PERMISSION_DENIED</span> 与本机「没有记录」是两件事，这里只
          说明是权限问题。需治理根提交一条 <span className="font-mono">grant_capability</span>
          授权，mask 覆盖该能力、scope 覆盖全网，或由已获授权者在其范围内向下授权。
        </>
      )}
    </InfoBar>
  )
}

/** 勾选：整行可点，触屏 44 高。 */
export function Toggle({
  label,
  checked,
  onChange,
  disabled,
}: {
  label: ReactNode
  checked: boolean
  onChange: (checked: boolean) => void
  disabled?: boolean
}) {
  return (
    <label className="flex min-h-10 cursor-pointer items-center gap-2.5 text-[15px] max-md:min-h-11">
      <input
        type="checkbox"
        checked={checked}
        disabled={disabled}
        onChange={(event) => onChange(event.target.checked)}
        className="size-4 shrink-0 accent-[var(--honey)] max-md:size-5"
      />
      {label}
    </label>
  )
}

/** 表单控件容器：一列，段之间 16。 */
export function FormStack({ children }: { children: ReactNode }) {
  return <div className="flex max-w-[560px] flex-col gap-4">{children}</div>
}
