import { useNavigate, useSearch } from '@tanstack/react-router'
import { Download, RefreshCw } from 'lucide-react'
import { useConnectivity, usePaths } from '../../api/queries'
import { useNodeStatus } from '../../state/connection'
import { formatSince } from '../../lib/format'
import { useNow } from '../../lib/hooks'
import { downloadJson } from '../../lib/download'
import { Button } from '../../shell/controls'
import { PageHeader, Tabs } from '../../shell/primitives'
import { ReadGate } from '../../shell/queryState'
import { TraceTab } from './TraceTab'
import { ConnectivityTab } from './ConnectivityTab'
import { RoutingTab } from './RoutingTab'

const TABS = [
  { value: 'trace' as const, label: '追踪' },
  { value: 'connectivity' as const, label: '连通性' },
  { value: 'routing' as const, label: '路由' },
]

/** 诊断：追踪（从已有路径推导）与连通性（connectivity.status）。 */
export function DiagnosticsPage() {
  const search = useSearch({ from: '/diagnostics' }) as { tab?: string }
  const navigate = useNavigate()
  const tab =
    search.tab === 'connectivity' ? 'connectivity' : search.tab === 'routing' ? 'routing' : 'trace'
  const node = useNodeStatus()
  const paths = usePaths()
  const connectivity = useConnectivity()
  const now = useNow(1000)

  return (
    <>
      <PageHeader
        title="诊断"
        meta={node.data ? `本机视角 · 最后刷新 ${formatSince(connectivity.dataUpdatedAt || undefined, now)}` : undefined}
        actions={
          <>
            <Button
              variant="secondary"
              size="sm"
              icon={<RefreshCw size={16} strokeWidth={1.75} />}
              onClick={() => {
                void paths.refetch()
                void connectivity.refetch()
              }}
            >
              刷新
            </Button>
            <Button
              variant="secondary"
              size="sm"
              icon={<Download size={16} strokeWidth={1.75} />}
              onClick={() =>
                downloadJson('apiary-diagnostics.json', {
                  exported_at: new Date().toISOString(),
                  paths: paths.data?.items ?? [],
                  connectivity: connectivity.data ?? null,
                })
              }
            >
              导出证据包
            </Button>
          </>
        }
      />

      <Tabs
        items={TABS}
        value={tab}
        onChange={(value) => navigate({ to: '/diagnostics', search: { tab: value } })}
        hideFrom="lg"
      />

      {tab === 'trace' ? (
        // 追踪结果全部来自 `observability.paths`：读不到时不能画「没有可追踪的对端」。
        <ReadGate
          query={paths}
          method="observability.paths"
          capability="DELEGATE_ADMIN"
          loading="读取本机路径…"
        >
          <TraceTab
            paths={paths.data?.items ?? []}
            localId={node.data?.node_id ?? null}
            alias={node.data?.alias ?? '本机'}
          />
        </ReadGate>
      ) : tab === 'routing' ? (
        <ReadGate query={node} method="config.get" loading="读取中…">
          <RoutingTab />
        </ReadGate>
      ) : (
        <ReadGate query={node} method="connectivity.status" loading="读取中…">
          <ConnectivityTab />
        </ReadGate>
      )}
    </>
  )
}
