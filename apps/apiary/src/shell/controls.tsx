import type { ButtonHTMLAttributes, InputHTMLAttributes, ReactNode, SelectHTMLAttributes } from 'react'
import { cn } from '../lib/cn'

type ButtonVariant = 'primary' | 'secondary' | 'ghost' | 'text'

interface ButtonProps extends ButtonHTMLAttributes<HTMLButtonElement> {
  variant?: ButtonVariant
  size?: 'sm' | 'md'
  icon?: ReactNode
}

const variantClass: Record<ButtonVariant, string> = {
  /* 主按钮是界面上唯一实心强调色：honey 底 + 深色字。 */
  primary:
    'bg-[var(--honey)] text-[var(--primary-fg)] border border-transparent hover:brightness-105 active:brightness-95',
  secondary:
    'bg-transparent text-[var(--fg)] border border-[var(--border-strong)] hover:bg-[var(--hover)]',
  ghost: 'bg-transparent text-[var(--muted-fg)] hover:bg-[var(--hover)] hover:text-[var(--fg)]',
  text: 'bg-transparent text-[var(--fg)] hover:text-[var(--honey-text)] px-0',
}

/** 控件高 34；移动端点按区放大到 44（高度与左右 padding）。 */
export function Button({ variant = 'secondary', size = 'md', icon, className, children, ...rest }: ButtonProps) {
  return (
    <button
      type="button"
      {...rest}
      className={cn(
        'inline-flex shrink-0 items-center justify-center gap-2 rounded-[var(--radius-control)] whitespace-nowrap transition-[background,filter,color] duration-150',
        'disabled:cursor-not-allowed disabled:opacity-45',
        size === 'md'
          ? 'h-[34px] px-4 text-[15px] max-md:h-11 max-md:px-4'
          : 'h-8 px-2.5 max-md:h-11 max-md:px-3',
        variantClass[variant],
        className,
      )}
    >
      {icon}
      {children}
    </button>
  )
}

/** 纯文字动作：无边框、无底色，用于行内与标题右侧。 */
export function TextButton({
  className,
  children,
  ...rest
}: ButtonHTMLAttributes<HTMLButtonElement>) {
  return (
    <button
      type="button"
      {...rest}
      className={cn(
        'shrink-0 whitespace-nowrap text-[15px] text-[var(--muted-fg)] transition-colors duration-150 hover:text-[var(--fg)] disabled:opacity-45',
        className,
      )}
    >
      {children}
    </button>
  )
}

export function Input({ className, ...rest }: InputHTMLAttributes<HTMLInputElement>) {
  return (
    <input
      {...rest}
      className={cn(
        'h-[34px] min-w-0 rounded-[var(--radius-control)] border border-[var(--border-strong)] bg-[var(--surface)] px-3 text-[15px] text-[var(--fg)] placeholder:text-[var(--subtle-fg)]',
        'max-md:h-11',
        className,
      )}
    />
  )
}

export function Select({ className, children, ...rest }: SelectHTMLAttributes<HTMLSelectElement>) {
  return (
    <select
      {...rest}
      className={cn(
        'h-[34px] min-w-0 appearance-none rounded-[var(--radius-control)] border border-[var(--border-strong)] bg-[var(--surface)] pl-3 pr-7 text-[15px] text-[var(--fg)]',
        'max-md:h-11',
        'bg-[linear-gradient(45deg,transparent_50%,var(--muted-fg)_50%),linear-gradient(135deg,var(--muted-fg)_50%,transparent_50%)] bg-[length:4px_4px,4px_4px] bg-[position:calc(100%-12px)_12px,calc(100%-7px)_12px] bg-no-repeat',
        className,
      )}
    >
      {children}
    </select>
  )
}

interface SwitchProps {
  checked: boolean
  onChange: (checked: boolean) => void
  label: string
}

/** 开关：轨道 24×14，圆点 10；不用彩色胶囊。 */
export function Switch({ checked, onChange, label }: SwitchProps) {
  return (
    <label className="inline-flex cursor-pointer items-center gap-2.5 text-[15px] text-[var(--muted-fg)] max-md:min-h-11">
      <button
        type="button"
        role="switch"
        aria-checked={checked}
        aria-label={label}
        onClick={() => onChange(!checked)}
        className={cn(
          'relative h-5 w-9 shrink-0 rounded-full border transition-colors duration-150',
          checked
            ? 'border-[var(--honey)] bg-[var(--honey)]'
            : 'border-[var(--border-strong)] bg-[var(--surface)]',
        )}
      >
        <span
          className={cn(
            'absolute top-1/2 size-3.5 -translate-y-1/2 rounded-full transition-all duration-150',
            checked ? 'left-[calc(100%-2px)] -translate-x-full bg-[var(--primary-fg)]' : 'left-0.5 bg-[var(--subtle-fg)]',
          )}
        />
      </button>
      {label}
    </label>
  )
}
