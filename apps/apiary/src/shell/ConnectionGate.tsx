import { useEffect, useState } from 'react'
import { Link } from '@tanstack/react-router'
import { getBridge } from '../api/bridge'
import type { JoinGroupOutcome, SessionUser } from '../api/bridge'
import { copyToClipboard } from '../lib/format'
import { cn } from '../lib/cn'
import { useConnection } from '../state/connection'
import { Button } from './controls'
import { Dot, FactRow } from './primitives'
import type { GateState } from './gate'
import { Brandmark } from './Brandmark'
import {
  joinFailureCopy,
  RELOGIN_HINT,
  RETRY_STILL_BLOCKED,
} from './gate'

/** 卡片阶段：未操作、等待授权、成功、失败。 */
type Phase =
  | { kind: 'idle' }
  | { kind: 'joining' }
  | { kind: 'done'; outcome: JoinGroupOutcome }
  | { kind: 'failed'; message: string; promoteCopy: boolean }

/** 从桥抛出的错误里取码与消息；桥错误体与 RpcError 都带这两个字段。 */
function fieldsOf(error: unknown): { code: string; message: string } {
  if (typeof error !== 'object' || error === null) {
    return { code: '', message: '加入 apiary 组失败' }
  }
  const code = Reflect.get(error, 'code')
  const message = Reflect.get(error, 'message')
  return {
    code: typeof code === 'string' ? code : '',
    message: typeof message === 'string' ? message : '加入 apiary 组失败',
  }
}

/**
 * 「连不上本机管理桥」的整屏门禁。
 *
 * 此时所有导航项点了都是同一个错误，所以不给侧栏与顶栏，也不渲染任何页面；
 * 卡片只有事实行与按钮，没有解释性段落。
 */
export function ConnectionGate({
  state,
  user,
}: {
  state: Extract<GateState, { kind: 'blocked' }>
  user: SessionUser | null
}) {
  const { copy: text, blocked } = state
  const probe = useConnection((s) => s.probe)
  const [phase, setPhase] = useState<Phase>({ kind: 'idle' })
  const [copied, setCopied] = useState(false)
  const [retried, setRetried] = useState(false)

  const bridge = getBridge()
  const canJoin = text.canJoin && typeof bridge?.joinGroup === 'function'
  const joining = phase.kind === 'joining'

  useEffect(() => {
    if (!copied) return
    const timer = window.setTimeout(() => setCopied(false), 1500)
    return () => window.clearTimeout(timer)
  }, [copied])

  const copy = (value: string) => {
    copyToClipboard(value)
      .then(() => setCopied(true))
      .catch(() => setCopied(false))
  }

  const join = async () => {
    const joinGroup = bridge?.joinGroup
    if (!joinGroup) {
      setPhase({
        kind: 'failed',
        message: '当前外壳没有授权入口，请把下面的命令粘贴到终端执行。',
        promoteCopy: true,
      })
      return
    }
    setPhase({ kind: 'joining' })
    try {
      setPhase({ kind: 'done', outcome: await joinGroup() })
    } catch (error) {
      const { code, message } = fieldsOf(error)
      setPhase({ kind: 'failed', ...joinFailureCopy(code, message) })
    }
  }

  const retry = async () => {
    setRetried(false)
    // 静默探测：非静默会把 status 翻到 `probing`，AppShell 换掉整张卡片，
    // 这里刚算出的结果就丢了。
    await probe(true)
    setRetried(true)
  }

  const exit = () => {
    // 只有 Tauri 外壳能退进程；浏览器预览里没有这个接口。
    void bridge?.exit?.().catch(() => {})
  }

  return (
    <div
      className="flex min-h-dvh w-full items-center justify-center overflow-x-hidden bg-[var(--bg)] px-4 py-8 text-[var(--fg)]"
      style={{ paddingTop: 'calc(var(--safe-top) + 32px)', paddingBottom: 'calc(var(--safe-bottom) + 32px)' }}
    >
      <div className="flex w-full max-w-[520px] min-w-0 flex-col gap-6 rounded-[var(--radius-group)] border border-[var(--border)] bg-[var(--panel)] p-5 md:p-7">
        <Brandmark />
        <Link to="/network-tools" className="text-lg font-semibold text-[var(--honey-text)]">网络管理</Link>

        <h1 className="text-[20px] font-semibold">
          {phase.kind === 'done'
            ? phase.outcome.outcome === 'already'
              ? '当前用户已在 apiary 组'
              : '已加入 apiary 组'
            : text.title}
        </h1>

        {phase.kind === 'done' ? null : (
          <div className="flex flex-col">
            <FactRow label="原因" labelWidth="96px">
              {text.reason}
            </FactRow>
            {text.authorizer ? (
              <FactRow label="谁能授权" labelWidth="96px">
                {text.authorizer}
              </FactRow>
            ) : null}
            {text.recovery ? (
              <FactRow label="恢复" labelWidth="96px">
                {text.recovery}
              </FactRow>
            ) : null}
            {text.impact ? (
              <FactRow label="影响" labelWidth="96px">
                {text.impact}
              </FactRow>
            ) : null}
            {blocked === 'group' ? (
              <FactRow label="登录用户" labelWidth="96px" mono>
                {user?.name ?? '<你的用户名>'}
              </FactRow>
            ) : null}
          </div>
        )}

        {phase.kind === 'done' ? (
          <div className="flex flex-col gap-3">
            <FactRow label="生效" labelWidth="96px">
              {RELOGIN_HINT}
            </FactRow>
            <Button variant="primary" onClick={exit}>
              退出 Apiary
            </Button>
          </div>
        ) : (
          <>
            {phase.kind === 'failed' ? (
              <p className="flex items-start gap-2 text-[15px] text-[var(--destructive-text)]">
                <Dot tone="destructive" className="mt-1.5" />
                <span className="min-w-0 break-words">{phase.message}</span>
              </p>
            ) : null}

            {text.command ? (
              <div className="flex flex-col gap-2">
                {/* 命令在自己的行上占满宽度：窄屏塞进 96px 标签右侧会从中间断词。 */}
                <div className="flex min-w-0 flex-col gap-1">
                  <span className="text-[12.5px] text-[var(--muted-fg)]">手动命令</span>
                  <span className="min-w-0 break-all rounded-[var(--radius-control)] bg-[var(--surface)] px-2 py-1 font-mono text-[15px]">
                    {text.command}
                  </span>
                  {text.commandNote ? (
                    <span className="text-[12.5px] text-[var(--muted-fg)]">{text.commandNote}</span>
                  ) : null}
                </div>
                <div className="flex flex-wrap items-center gap-3">
                  {canJoin && phase.kind !== 'failed' ? (
                    <Button variant="primary" disabled={joining} onClick={() => void join()}>
                      {joining ? '等待授权…' : '加入 apiary 组'}
                    </Button>
                  ) : null}
                  <Button
                    variant={
                      !canJoin || (phase.kind === 'failed' && phase.promoteCopy)
                        ? 'primary'
                        : 'secondary'
                    }
                    onClick={() => copy(text.command ?? '')}
                  >
                    {copied ? '已复制' : '复制命令'}
                  </Button>
                </div>
              </div>
            ) : null}

            <div className="flex flex-col gap-2">
              <div className="flex flex-wrap items-center gap-3">
                {phase.kind === 'failed' && canJoin ? (
                  <Button variant="secondary" onClick={() => void join()}>
                    重试授权
                  </Button>
                ) : null}
                {text.canRetry ? (
                  <Button
                    variant={text.command ? 'text' : 'secondary'}
                    className={cn(text.command && 'text-[var(--honey-text)]')}
                    onClick={() => void retry()}
                  >
                    重新检测
                  </Button>
                ) : null}
                {text.canExit ? (
                  <Button variant="secondary" onClick={exit}>
                    退出 Apiary
                  </Button>
                ) : null}
              </div>
              {retried && blocked === 'group' ? (
                <p className="text-[15px] text-[var(--warning-text)]">{RETRY_STILL_BLOCKED}</p>
              ) : null}
            </div>
          </>
        )}
      </div>
    </div>
  )
}

export function NoNetworksGate() {
  const probe = useConnection((state) => state.probe)
  const disabled = useConnection((state) => state.noEnabledNetworks)
  const errors = useConnection((state) => state.errors)

  return (
    <div className="flex min-h-dvh w-full items-center justify-center bg-[var(--bg)] px-4 text-[var(--fg)]">
      <div className="flex w-full max-w-[520px] flex-col gap-6 rounded-[var(--radius-group)] border border-[var(--border)] bg-[var(--panel)] p-5 md:p-7">
        <Brandmark />
        <h1 className="text-[20px] font-semibold">{disabled ? '已配置但未启用' : errors.length > 0 ? '没有可用的网络配置' : '没有已注册的网络'}</h1>
        <p className="text-lg">{disabled ? '本机已配置 bee 网络，但没有启用任何网络。' : errors.length > 0 ? '网络配置无法加载，请先修复下列错误。' : '本机还没有配置任何 bee 网络。'}</p>
        {errors.length > 0 ? <div className="text-[var(--destructive-text)]">配置错误：{errors.map((error) => `${error.instance ?? error.path}: ${error.message}`).join('；')}</div> : null}
        <a className="text-lg font-semibold text-[var(--honey-text)] underline" href="https://github.com/sunnysab/bee/blob/master/docs/apiary-install.md" target="_blank" rel="noreferrer">查看安装文档</a>
        <div><Button variant="secondary" onClick={() => void probe()}>重新检测</Button></div>
      </div>
    </div>
  )
}

/** 门禁的探测态：居中一行，同样不渲染任何页面。 */
export function ConnectionGateProbing() {
  return (
    <div className="flex min-h-dvh w-full items-center justify-center bg-[var(--bg)] px-4 text-[var(--fg)]">
      <p className="flex items-center gap-2 text-[15px]">
        <Dot tone="idle" />
        正在连接…
      </p>
    </div>
  )
}
