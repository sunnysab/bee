import type { NodeStatus } from '../../api/types'
import { GovernancePanel } from '../../governance/GovernancePanel'
import { DataplaneTab } from './DataplaneTab'

/** 跨网管理：展示关系、用途、材料与实际路径状态，并提供治理起草入口。 */
export function PeeringTab({ node }: { node: NodeStatus }) {
  return (
    <div className="flex flex-col gap-8">
      <DataplaneTab node={node} />
      <GovernancePanel
        scope="peering"
        members={[]}
        rules={[]}
        localNodeId={node.node_id}
      />
    </div>
  )
}
