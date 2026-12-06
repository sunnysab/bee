import { Outlet } from '@tanstack/react-router'
import { useEffect, useState } from 'react'
import { cn } from '../lib/cn'
import { useConnection } from '../state/connection'
import { Sidebar } from './Sidebar'
import { MobileMoreSheet, MobileNav, Topbar } from './Topbar'
import { Button } from './controls'
import { Dot } from './primitives'
import { ManagementBanner } from './capacity'
import { GroupJoinPanel } from './GroupJoinPanel'
import { isGroupPermissionFailure } from './groupJoin'

/**
 * 未连接时的复探节奏。
 *
 * 桥由 systemd socket activation 按连接拉起：socket 存在时每次探测都会让单元短暂
 * 拉起一个以 `bee` 身份运行的进程。因此失败后按 2s→4s→8s→15s→30s 退避，既能在
 * 用户启动 `bee-apiary.socket` 后自动接上，又不会长期每两秒拉起一个进程。
 * 已连接时不做后台轮询：需要时点状态点手动重新探测。
 */
const PROBE_BACKOFF_MS = [2_000, 4_000, 8_000, 15_000, 30_000]

/** 应用骨架：侧栏 + 顶栏 + 可滚动内容区；未连接时显示一条只读提示。 */
export function AppShell() {
  const status = useConnection((state) => state.status)
  const failure = useConnection((state) => state.failure)
  const probe = useConnection((state) => state.probe)
  const groupJoin = status === 'unavailable' && isGroupPermissionFailure(failure)
  const [moreOpen, setMoreOpen] = useState(false)

  useEffect(() => {
    let stopped = false
    let timer = 0
    let failures = 0

    const schedule = () => {
      if (stopped) return
      const delay = PROBE_BACKOFF_MS[Math.min(failures, PROBE_BACKOFF_MS.length - 1)] ?? 30_000
      timer = window.setTimeout(() => {
        void tick(true)
      }, delay)
    }

    const tick = async (silent: boolean) => {
      if (stopped) return
      await probe(silent)
      if (stopped) return
      if (useConnection.getState().status === 'connected') {
        failures = 0
        return
      }
      failures += 1
      schedule()
    }

    // 首次探测不静默：界面要从「正在连接…」开始，而不是先亮一下「未连接」。
    void tick(false)
    return () => {
      stopped = true
      window.clearTimeout(timer)
    }
  }, [probe])

  return (
    <div
      className="flex h-dvh overflow-hidden bg-[var(--bg)] text-[var(--fg)]"
      style={{ paddingTop: 'var(--safe-top)', paddingLeft: 'var(--safe-left)', paddingRight: 'var(--safe-right)' }}
    >
      <div className="hidden md:flex">
        <Sidebar />
      </div>
      <div className="flex min-w-0 flex-1 flex-col">
        <Topbar />
        <ManagementBanner />
        {groupJoin ? (
          <div className="min-h-0 shrink overflow-y-auto">
            <GroupJoinPanel />
          </div>
        ) : null}
        {status === 'probing' ? (
          <div className="flex shrink-0 flex-wrap items-center gap-x-3 gap-y-1 border-b border-[var(--border)] bg-[var(--surface)] px-4 py-1.5">
            <span className="flex items-center gap-2 text-[15px] font-medium">
              <Dot tone="idle" />
              正在连接…
            </span>
            <span className="text-[12.5px] text-[var(--muted-fg)]">
              正在探测本机特权桥 <span className="font-mono">/run/apiary/apiary.sock</span>。
            </span>
          </div>
        ) : null}
        {status === 'unavailable' ? (
          <div className="flex shrink-0 flex-wrap items-center gap-x-3 gap-y-1 border-b border-[var(--border)] bg-[var(--surface)] px-4 py-1.5">
            <span className="flex items-center gap-2 text-[15px] font-medium">
              <Dot tone="idle" />
              未连接节点
            </span>
            <span className="text-[12.5px] text-[var(--muted-fg)]">
              {groupJoin
                ? '本机没有可用的节点链路，页面只显示本机骨架。'
                : '本机没有可用的节点链路，页面只显示本机骨架；原因见下方提示。'}
            </span>
            <Button
              variant="text"
              size="sm"
              className="ml-auto text-[12.5px] text-[var(--honey-text)]"
              onClick={() => {
                void probe()
              }}
            >
              重新检测
            </Button>
          </div>
        ) : null}
        <main className="min-h-0 flex-1 overflow-y-auto">
          <div
            className={cn(
              'mx-auto flex w-full max-w-none flex-col gap-6 px-4 py-5 md:px-7',
              'pb-[calc(24px_+_56px_+_var(--safe-bottom))] md:pb-6',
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
