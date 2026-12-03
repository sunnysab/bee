import { Outlet } from '@tanstack/react-router'
import { useEffect, useState } from 'react'
import { getBridge } from '../api/bridge'
import { useConnection } from '../state/connection'
import { cn } from '../lib/cn'
import { Sidebar } from './Sidebar'
import { MobileMoreSheet, MobileNav, Topbar } from './Topbar'
import { Button } from './controls'
import { Dot } from './primitives'

/** 应用骨架：侧栏 + 顶栏 + 可滚动内容区；未连接时显示一条只读提示。 */
export function AppShell() {
  const attached = useConnection((state) => state.attached)
  const detect = useConnection((state) => state.detect)
  const attach = useConnection((state) => state.attach)
  const [moreOpen, setMoreOpen] = useState(false)

  useEffect(() => {
    let stopped = false

    const probe = () => {
      if (stopped) return
      const bridge = getBridge()
      if (!bridge) {
        detect()
        return
      }
      if (useConnection.getState().attached) return
      if (bridge.info) {
        bridge
          .info()
          .then((info) => {
            if (!stopped) attach(info)
          })
          .catch(() => {
            if (!stopped) attach({ version: '', socket: 'member.sock' })
          })
      } else {
        attach({ version: '', socket: 'member.sock' })
      }
    }

    probe()
    const timer = window.setInterval(probe, 2_000)
    return () => {
      stopped = true
      window.clearInterval(timer)
    }
  }, [attach, detect])

  return (
    <div className="flex h-dvh overflow-hidden bg-[var(--bg)] text-[var(--fg)]">
      <div className="hidden md:flex">
        <Sidebar />
      </div>
      <div className="flex min-w-0 flex-1 flex-col">
        <Topbar />
        {!attached ? (
          <div className="flex shrink-0 flex-wrap items-center gap-x-3 gap-y-1 border-b border-[var(--border)] bg-[var(--surface)] px-4 py-1.5">
            <span className="flex items-center gap-1.5 text-[12px] font-medium">
              <Dot tone="idle" />
              未连接节点
            </span>
            <span className="text-[11px] text-[var(--muted-fg)]">
              等待 bee-node 注入 <span className="font-mono">window.__apiary</span>，界面只显示本机骨架。
            </span>
            <Button
              variant="text"
              size="sm"
              className="ml-auto text-[11px] text-[var(--honey-text)]"
              onClick={() => detect()}
            >
              重新检测
            </Button>
          </div>
        ) : null}
        <main className="min-h-0 flex-1 overflow-y-auto">
          <div
            className={cn(
              'mx-auto flex w-full max-w-none flex-col gap-5 px-4 py-4 md:px-5',
              'pb-[calc(16px+env(safe-area-inset-bottom))] md:pb-6',
            )}
          >
            <Outlet />
          </div>
        </main>
        <MobileNav onMore={() => setMoreOpen(true)} />
      </div>
      <MobileMoreSheet open={moreOpen} onClose={() => setMoreOpen(false)} />
    </div>
  )
}
