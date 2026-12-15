import { useEffect, useState } from 'react'
import { Power } from 'lucide-react'
import type { AndroidBridge } from '../api/bridge'
import { Brandmark } from './Brandmark'
import { Button } from './controls'

type VpnState = Awaited<ReturnType<AndroidBridge['vpnState']>>

export function AndroidVpn() {
  const [vpn, setVpn] = useState<VpnState>()
  const [pending, setPending] = useState(false)
  const [error, setError] = useState('')

  // WebView 可能在前端挂载后才注入桥。先订阅，再读取快照，避免覆盖更新的广播。
  useEffect(() => {
    let unsubscribe: (() => void) | undefined
    let current = true
    function connect() {
      const bridge = window.__apiary
      if (!bridge || !('android' in bridge) || unsubscribe) return
      unsubscribe = bridge.subscribe(({ type, payload }) => {
        if (type !== 'vpn.state' || !payload || typeof payload !== 'object' ||
            !('state' in payload) || typeof payload.state !== 'string' ||
            !('message' in payload) || typeof payload.message !== 'string') return
        current = false
        setVpn({ state: payload.state, message: payload.message })
        setPending(false)
        setError('')
      })
      void bridge.vpnState().then(
        (state) => { if (current) setVpn(state) },
        () => { if (current) setError('无法读取 VPN 状态，请重新打开应用。') },
      )
    }
    window.addEventListener('apiary-ready', connect)
    connect()
    return () => {
      current = false
      unsubscribe?.()
      window.removeEventListener('apiary-ready', connect)
    }
  }, [])

  const ready = vpn?.state === 'ready'
  async function toggle() {
    const bridge = window.__apiary
    if (!bridge || !('android' in bridge)) return
    setPending(true)
    setError('')
    try {
      if (ready) await bridge.stop()
      else await bridge.start()
    } catch {
      setPending(false)
      setError('无法发送 VPN 请求，请重试。')
    }
  }

  return (
    <main className="flex min-h-dvh flex-col justify-center px-5 py-8">
      <section className="mx-auto flex w-full max-w-sm flex-col gap-6 rounded-[var(--radius-group)] border bg-[var(--panel)] p-6">
        <Brandmark />
        <div>
          <h1 className="text-xl font-semibold">本机 VPN</h1>
          <p role="status" className="mt-2 break-words text-[var(--muted-fg)]">
            {vpn?.message ?? '正在读取 VPN 状态…'}
          </p>
        </div>
        {error && <p role="alert" className="text-[var(--destructive-text)]">{error}</p>}
        <Button variant={ready ? 'secondary' : 'primary'} icon={<Power size={18} />}
          disabled={!vpn || pending || vpn.state === 'starting'} onClick={() => void toggle()}>
          {pending ? '等待系统响应…' : ready ? '停止 VPN' : '启动 VPN'}
        </Button>
      </section>
    </main>
  )
}
