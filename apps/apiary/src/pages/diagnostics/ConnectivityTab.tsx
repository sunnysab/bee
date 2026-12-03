import { useState } from 'react'
import { useMutation } from '@tanstack/react-query'
import { api } from '../../api/client'
import { useConnectivity } from '../../api/queries'
import { formatRemaining, formatUnixSeconds } from '../../lib/format'
import { REFRESH_INTERVALS } from '../../lib/labels'
import { Button } from '../../shell/controls'
import { Caption, Dot, Empty, FactRow, Section } from '../../shell/primitives'

const OUTCOME_TONE: Record<string, 'destructive' | 'success' | 'idle'> = {
  proved: 'success',
  failed: 'destructive',
  rejected: 'destructive',
}

/** 连通性：STUN / 映射 / DHT / 打洞，全部来自 connectivity.status。 */
export function ConnectivityTab() {
  const connectivity = useConnectivity()
  const [rotateQueued, setRotateQueued] = useState(false)
  const rotate = useMutation({
    mutationFn: api.rotateDhtSecret,
    onSuccess: () => setRotateQueued(true),
  })

  const status = connectivity.data
  if (!status) return <Empty>读取本机连通性快照…</Empty>

  const dht = status.dht
  const mapping = status.mapping
  const stun = status.stun

  return (
    <>
      <Section title="STUN">
        {stun.length === 0 ? (
          <Empty>尚未配置 STUN 服务器，未做反射观测。</Empty>
        ) : (
          stun.map((observation) => (
            <FactRow key={`${observation.socket}-${observation.server}`} label={observation.server} mono>
              <span className="flex flex-wrap items-center gap-x-3">
                <span>{observation.external}</span>
                <span className="text-[11px] text-[var(--muted-fg)]">
                  {observerDelay(observation.observed_at, observation.expires_at)}
                </span>
              </span>
            </FactRow>
          ))
        )}
      </Section>

      <Section title="映射">
        {mapping ? (
          <>
            <FactRow label="协议">udp</FactRow>
            <FactRow label="外部地址" mono>
              {mapping.external}
            </FactRow>
            <FactRow label="租约剩余">
              {formatRemaining(mapping.expires_at - Date.now())}
            </FactRow>
          </>
        ) : (
          <Empty>没有端口映射观测；开启映射后出现事实。</Empty>
        )}
      </Section>

      <Section
        title="DHT"
        actions={
          <Button
            variant="secondary"
            size="sm"
            disabled={!dht.enabled || rotate.isPending || rotateQueued}
            onClick={() => rotate.mutate()}
          >
            {rotateQueued ? '已排队' : rotate.isPending ? '请求中…' : '立即轮换'}
          </Button>
        }
      >
        <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-[12px]">
          <span>{dht.enabled ? '已启用' : '未启用'}</span>
          <span className="text-[var(--muted-fg)]">
            {dht.local ?? '本地地址未知'}
          </span>
          <span className="text-[var(--muted-fg)]">
            hints {dht.hints_count ?? 0} · sequence {dht.sequence ?? '—'}
          </span>
          {dht.announce_enabled ? (
            <span className="text-[var(--muted-fg)]">公告开启</span>
          ) : (
            <span className="text-[var(--warning-text)]">公告关闭</span>
          )}
          {dht.last_error ? (
            <span className="text-[var(--destructive-text)]">最近错误 {dht.last_error}</span>
          ) : null}
          {rotate.isError ? (
            <span className="text-[var(--destructive-text)]">{rotate.error.message}</span>
          ) : null}
        </div>
      </Section>

      <Section title="打洞">
        {status.punch.length === 0 ? (
          <Empty>没有打洞事务。</Empty>
        ) : (
          <ul className="flex flex-col">
            {status.punch.map((round) => (
              <li
                key={`${round.peer}-${round.transaction}`}
                className="flex min-h-8 items-center gap-3 border-b border-[var(--border)] py-1 last:border-b-0"
              >
                <span className="w-[104px] shrink-0 font-mono text-[11px] text-[var(--subtle-fg)]">
                  {formatUnixSeconds(round.announcement ?? Math.floor(round.deadline_ms / 1000))}
                </span>
                <Dot tone={OUTCOME_TONE[round.state] ?? 'idle'} />
                <span className="min-w-0 flex-1 truncate text-[13px]">
                  {round.reason === 'none' ? round.state : round.reason}
                  <span className="ml-2 text-[11px] text-[var(--muted-fg)]">
                    sent {round.sent} · recv {round.received}
                  </span>
                </span>
                <span className="shrink-0 font-mono text-[11px] text-[var(--subtle-fg)]">
                  gen {round.generation}
                </span>
              </li>
            ))}
          </ul>
        )}
      </Section>

      <Section title="自治探针" divided={false}>
        {status.direct_probe_events.length === 0 ? (
          <Empty>没有直接探测事件。</Empty>
        ) : (
          <ul className="flex flex-col gap-1">
            {status.direct_probe_events.slice(-6).map((event, index) => (
              <li key={`${event}-${index}`} className="font-mono text-[11px] text-[var(--muted-fg)]">
                {event}
              </li>
            ))}
          </ul>
        )}
      </Section>

      <Caption>{REFRESH_INTERVALS.connectivity}</Caption>
    </>
  )
}

function observerDelay(observedAt: number, expiresAt: number): string {
  const age = Math.max(0, Math.round((Date.now() - observedAt) / 1000))
  const remaining = Math.max(0, Math.round((expiresAt - Date.now()) / 1000))
  return `${age} s 前观测 · 租约 ${remaining} s`
}
