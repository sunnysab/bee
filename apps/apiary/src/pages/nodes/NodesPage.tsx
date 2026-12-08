import { RefreshCw } from 'lucide-react'
import { usePaths } from '../../api/queries'
import { Button } from '../../shell/controls'
import { PageHeader } from '../../shell/primitives'
import { ReadGate } from '../../shell/queryState'
import { PathTable } from './PathTable'

export function NodesPage() {
  const paths = usePaths()
  return <>
    <PageHeader title="路径" actions={<Button variant="secondary" size="sm" icon={<RefreshCw size={16} />} onClick={() => void paths.refetch()}>刷新</Button>} />
    <ReadGate query={paths} method="observability.paths" capability="DELEGATE_ADMIN" loading="读取路径…">
      <PathTable paths={paths.data?.items ?? []} />
    </ReadGate>
  </>
}
