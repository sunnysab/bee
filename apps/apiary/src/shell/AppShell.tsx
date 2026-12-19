import { Outlet } from '@tanstack/react-router'
import { useEffect, useState } from 'react'
import { useLocation } from '@tanstack/react-router'
import { cn } from '../lib/cn'
import { useConnection } from '../state/connection'
import { Sidebar } from './Sidebar'
import { MobileNav, Topbar } from './Topbar'
import { getBridge } from '../api/bridge'
import type { SessionUser } from '../api/bridge'
import { ManagementBanner, useManagementStop } from './capacity'
import { ConnectionGate, ConnectionGateProbing, NoNetworksGate } from './ConnectionGate'
import { ManagedGate } from './ManagedGate'
import { gateState, needsSessionUser } from './gate'
import { GateChrome } from './WindowControls'

/**
 * 未连接时的复探节奏。
 *
 * 桥由 systemd socket activation 按需拉起单个服务进程：socket 存在时探测连接会让
 * 服务短暂以 `bee` 身份运行，最后一个连接结束后退出。因此失败后按 2s→4s→8s→15s→30s
 * 退避，既能在用户启动 `bee-apiary.socket` 后自动接上，又不会长期每两秒拉起一次服务。
 * 已连接时不做后台轮询：需要时点状态点手动重新探测。
 */
const PROBE_BACKOFF_MS = [2_000, 4_000, 8_000, 15_000, 30_000]

/**
 * 应用骨架。
 *
 * 连不上本机管理桥时，整个界面换成一张门禁页：此时所有导航项点了都是同一个错误，
 * 给侧栏与页面只会让每条页面各报一次同一条错误。`ManagementBanner` 只在已连接后
 * 出现——那是「节点连上了但管理面冻结」，与门禁不是一回事。
 */
export function AppShell() {
  const status = useConnection((state) => state.status)
  const offlineTools = useLocation({ select: (location) => location.pathname === '/network-tools' || (location.pathname === '/settings' && (location.search.tab === 'create' || location.search.tab === 'join')) })
  const isTopology = useLocation({ select: (location) => location.pathname === '/topology' })
  const failure = useConnection((state) => state.failure)
  const noNetworks = useConnection((state) => state.noNetworks)
  const noEnabledNetworks = useConnection((state) => state.noEnabledNetworks)
  const probe = useConnection((state) => state.probe)
  // `undefined` = 尚未读到；`null` = 已落定但读不到。两者不能混用：前者不能下结论。
  const [user, setUser] = useState<SessionUser | null | undefined>(undefined)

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

  // 门禁页要显示真实登录名与 apiary 组成员关系；读不到时退回占位符。
  // 只在挂载时读一次：补充组在进程启动时就固定了，重读不会改变判定。
  // 无论桥缺失、成功还是失败都必须落定，否则门禁会永远停在「正在连接…」。
  useEffect(() => {
    let live = true
    const bridge = getBridge()
    if (!bridge?.sessionUser) {
      setUser(null) // 浏览器预览 / 外壳没有这个能力
      return
    }
    bridge
      .sessionUser()
      .then((session) => {
        if (live) setUser(session ?? null)
      })
      .catch(() => {
        if (live) setUser(null)
      })
    return () => {
      live = false
    }
  }, [])

  const gate = gateState(status, failure, user ?? null, noNetworks || noEnabledNetworks)
  // 钩子必须在早返回之前调用；未连接时查询是 disabled 的，判定只会得到 null。
  const stop = useManagementStop()

  // 组判定尚未落定时，不能先渲染「不在组里」——那是假事实。`probing` 的整屏
  // 占位只显示「正在连接…」，与门禁自身的探测态一致。
  if (!offlineTools && needsSessionUser(failure) && user === undefined) return <><GateChrome /><ConnectionGateProbing /></>
  if (!offlineTools && gate.kind === 'probing') return <><GateChrome /><ConnectionGateProbing /></>
  if (!offlineTools && gate.kind === 'blocked') return <><GateChrome /><ConnectionGate state={gate} user={user ?? null} /></>
  if (!offlineTools && gate.kind === 'no-networks') return <><GateChrome /><NoNetworksGate /></>
  // 第二道门禁：管理面终态停止时，9 个路由的读都会被拒绝，照常渲染只会画假空表。
  // `busy` 与读不到 node.status 不是终态，继续渲染页面，只保留横幅。
  if (!offlineTools && !isTopology && stop?.terminal) return <><GateChrome /><ManagedGate stop={stop} /></>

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
        {!isTopology ? <ManagementBanner /> : null}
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
        <MobileNav />
      </div>
    </div>
  )
}
