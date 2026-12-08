import { isTauri } from '@tauri-apps/api/core'
import { getCurrentWindow } from '@tauri-apps/api/window'
import { Minus, Square, X } from 'lucide-react'
import { useState } from 'react'

function isDesktopTauri(): boolean {
  return isTauri() && !/Android/i.test(navigator.userAgent)
}

export function WindowControls() {
  const [failed, setFailed] = useState(false)
  if (!isDesktopTauri()) return null
  const window = getCurrentWindow()
  const run = (action: () => Promise<void>) => {
    setFailed(false)
    void action().catch((error: unknown) => {
      console.error('窗口操作失败', error)
      setFailed(true)
    })
  }
  const buttonClass = 'flex size-8 shrink-0 items-center justify-center rounded-[var(--radius-control)] text-[var(--muted-fg)] hover:bg-[var(--hover)] hover:text-[var(--fg)]'
  return (
    <div className="order-1 flex shrink-0 items-center md:order-none">
      {failed ? <span role="alert" className="text-[var(--destructive-text)]">窗口操作失败</span> : null}
      <button type="button" aria-label="最小化" title="最小化" className={buttonClass} onClick={() => run(() => window.minimize())}><Minus size={16} /></button>
      <button type="button" aria-label="最大化或还原" title="最大化或还原" className={buttonClass} onClick={() => run(() => window.toggleMaximize())}><Square size={16} /></button>
      <button type="button" aria-label="关闭窗口" title="关闭窗口" className={buttonClass} onClick={() => run(() => window.close())}><X size={16} /></button>
    </div>
  )
}

export function GateChrome() {
  if (!isDesktopTauri()) return null
  return (
    <header data-tauri-drag-region className="fixed inset-x-0 top-0 z-50 flex h-10 items-center bg-[var(--bg)] px-2">
      <div data-tauri-drag-region className="h-full flex-1" />
      <WindowControls />
    </header>
  )
}
