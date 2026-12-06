import { ShieldAlert } from 'lucide-react'
import { useEffect, useRef, useState } from 'react'
import { getBridge } from '../api/bridge'
import type { JoinGroupOutcome } from '../api/bridge'
import { cn } from '../lib/cn'
import { copyToClipboard } from '../lib/format'
import { Button } from './controls'
import {
  GROUP_JOIN_FOCUS_EVENT,
  GROUP_JOIN_PANEL_ID,
  joinGroupCommand,
} from './groupJoin'
import { Dot, FactRow, Section } from './primitives'

/** 面板阶段：未操作、等待授权、成功、失败。 */
type Phase =
  | { kind: 'idle' }
  | { kind: 'joining' }
  | { kind: 'done'; outcome: JoinGroupOutcome }
  | { kind: 'failed'; message: string }

/** 从 Tauri / 桥抛出的错误里取可读消息。 */
function messageOf(error: unknown): string {
  if (typeof error === 'object' && error !== null && 'message' in error) {
    const message = Reflect.get(error, 'message')
    if (typeof message === 'string' && message.trim().length > 0) return message
  }
  return '加入 apiary 组失败'
}

/**
 * 因权限拒绝无法连接桥时的可操作面板。
 *
 * 只在探测结果是 `PERMISSION_DENIED` 时由 [`AppShell`] 挂载。加入组后进程的补充组
 * 不会更新，所以成功态只说明「注销并重新登录」；不提供假的「立刻重连」或无效的
 * 「重启 Apiary」按钮。
 */
export function GroupJoinPanel() {
  const [user, setUser] = useState<string | null>(null)
  const [phase, setPhase] = useState<Phase>({ kind: 'idle' })
  const [copied, setCopied] = useState(false)
  const [flashing, setFlashing] = useState(false)
  const panel = useRef<HTMLElement>(null)
  const flashTimer = useRef(0)

  const command = joinGroupCommand(user)
  const bridge = getBridge()
  const canJoin = typeof bridge?.joinGroup === 'function'
  const joining = phase.kind === 'joining'

  useEffect(() => {
    let live = true
    void bridge
      ?.sessionUser?.()
      .then((name) => {
        if (live) setUser(name)
      })
      .catch(() => {
        // 读不到用户名只影响回退命令里的占位符，不影响面板本身。
      })
    return () => {
      live = false
    }
    // 用户名只在挂载时读一次：登录身份不会在窗口内变化。
  }, [])

  useEffect(() => {
    if (!copied) return
    const timer = window.setTimeout(() => setCopied(false), 1500)
    return () => window.clearTimeout(timer)
  }, [copied])

  useEffect(() => {
    const onFocus = () => {
      panel.current?.scrollIntoView({ behavior: 'smooth', block: 'nearest' })
      setFlashing(true)
      window.clearTimeout(flashTimer.current)
      flashTimer.current = window.setTimeout(() => setFlashing(false), 1600)
    }
    window.addEventListener(GROUP_JOIN_FOCUS_EVENT, onFocus)
    return () => {
      window.removeEventListener(GROUP_JOIN_FOCUS_EVENT, onFocus)
      window.clearTimeout(flashTimer.current)
    }
  }, [])

  const copy = () => {
    copyToClipboard(command)
      .then(() => setCopied(true))
      .catch(() => setCopied(false))
  }

  const join = async () => {
    const joinGroup = bridge?.joinGroup
    if (!joinGroup) {
      setPhase({
        kind: 'failed',
        message: '当前外壳没有提供管理员授权入口，请用下面的命令手动加入',
      })
      return
    }
    setPhase({ kind: 'joining' })
    try {
      const outcome = await joinGroup()
      setPhase({ kind: 'done', outcome })
    } catch (error) {
      setPhase({ kind: 'failed', message: messageOf(error) })
    }
  }

  return (
    <section
      id={GROUP_JOIN_PANEL_ID}
      ref={panel}
      aria-labelledby={`${GROUP_JOIN_PANEL_ID}-title`}
      className={cn(
        'shrink-0 border-b border-[var(--border)] bg-[var(--surface)] px-4 py-4 transition-shadow md:px-7',
        flashing && 'shadow-[inset_0_0_0_2px_var(--honey)]',
      )}
    >
      <div className="mx-auto flex min-w-0 w-full flex-col">
        <Section
          title={<span id={`${GROUP_JOIN_PANEL_ID}-title`}>当前用户不在 apiary 组</span>}
          icon={<ShieldAlert size={18} strokeWidth={2} aria-hidden />}
        >
          <p className="max-w-[80ch] text-[15px] text-[var(--muted-fg)]">
            桥的控制 socket 权限是 <span className="font-mono text-[var(--fg)]">bee:apiary 0660</span>
            ，组外用户连不上。这是本机的权限配置，不是节点故障。
          </p>

          <div className="flex flex-col">
            <FactRow label="登录用户" mono>
              {user ?? '<你的用户名>'}
            </FactRow>
            <FactRow label="手动命令" mono>
              {command}
            </FactRow>
          </div>

          {phase.kind === 'done' ? (
            <div className="flex max-w-[80ch] flex-col gap-2">
              <p className="flex items-center gap-2 text-[15px] font-medium text-[var(--fg)]">
                <Dot tone="success" />
                {phase.outcome.outcome === 'already'
                  ? '当前用户已在 apiary 组。'
                  : `已加入 apiary 组${phase.outcome.user ? `（${phase.outcome.user}）` : ''}。`}
              </p>
              <p className="text-[15px] text-[var(--muted-fg)]">
                请注销并重新登录后再打开 Apiary。进程的补充组在登录时固定，重启 Apiary
                不会更新它；重新登录后本面板会自动消失。
              </p>
            </div>
          ) : (
            <>
              {phase.kind === 'failed' ? (
                <p className="flex items-start gap-2 text-[15px] text-[var(--destructive-text)]">
                  <Dot tone="destructive" className="mt-1.5" />
                  <span className="min-w-0 break-words">{phase.message}</span>
                </p>
              ) : null}

              <div className="flex flex-wrap items-center gap-3">
                {phase.kind === 'failed' ? (
                  <>
                    <Button variant="primary" onClick={copy}>
                      {copied ? '已复制' : '复制命令'}
                    </Button>
                    <Button variant="secondary" onClick={() => void join()}>
                      重试授权
                    </Button>
                  </>
                ) : (
                  <>
                    <Button variant="primary" disabled={!canJoin || joining} onClick={() => void join()}>
                      {joining ? '等待管理员授权…' : '加入 apiary 组（需要管理员授权）'}
                    </Button>
                    <Button variant="secondary" onClick={copy}>
                      {copied ? '已复制' : '复制命令'}
                    </Button>
                  </>
                )}
              </div>

              {!canJoin ? (
                <p className="text-[12.5px] text-[var(--muted-fg)]">
                  当前外壳没有提供授权入口；把上面的命令粘贴到终端执行即可。
                </p>
              ) : null}
            </>
          )}
        </Section>
      </div>
    </section>
  )
}
