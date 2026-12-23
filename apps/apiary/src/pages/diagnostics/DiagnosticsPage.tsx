import { useSearch } from '@tanstack/react-router'
import { Download, RefreshCw } from 'lucide-react'
import { useConnectivity, usePaths } from '../../api/queries'
import { useNodeStatus } from '../../state/connection'
import { downloadJson } from '../../lib/download'
import { Button } from '../../shell/controls'
import { PageHeader } from '../../shell/primitives'
import { ReadGate } from '../../shell/queryState'
import { TraceTab } from './TraceTab'
import { ConnectivityTab } from './ConnectivityTab'
import { RoutingTab } from './RoutingTab'
import { DataplaneTab } from './DataplaneTab'
import { PeeringTab } from './PeeringTab'

export function DiagnosticsPage() {
  const { tab } = useSearch({ from: '/diagnostics' })
  const node = useNodeStatus()
  const paths = usePaths()
  const connectivity = useConnectivity()

  return (
    <>
      <PageHeader
        title="诊断"
        actions={
          <>
            <Button
              variant="secondary"
              size="sm"
              icon={<RefreshCw size={16} strokeWidth={1.75} />}
              onClick={() => {
                void node.refetch()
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
      ) : tab === 'dataplane' ? (
        <ReadGate query={node} method="node.status" loading="读取数据面与跨网状态…">
          {node.data && <DataplaneTab node={node.data} />}
        </ReadGate>
      ) : tab === 'peering' ? (
        <ReadGate query={node} method="node.status" loading="读取跨网状态…">
          {node.data && <PeeringTab node={node.data} />}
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
