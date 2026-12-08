import { useNavigate, useSearch } from '@tanstack/react-router'
import { useTelemetry } from '../api/queries'
import { ALL_NAV_ITEMS } from '../shell/nav'
import { Tabs } from '../shell/primitives'
import { MembersPage } from './members/MembersPage'
import { NetworkOverview } from './members/NetworkOverview'
import { NodesPage } from './nodes/NodesPage'
import { OverviewPage } from './overview/OverviewPage'
import { ObservabilityPage } from './observability/ObservabilityPage'
import { DiagnosticsPage } from './diagnostics/DiagnosticsPage'
import { SecurityPage } from './security/SecurityPage'
import { ConfigSyncPage } from './config-sync/ConfigSyncPage'
import { ConfigPage } from './config/ConfigPage'
import { NetworkToolsPage } from './network/NetworkToolsPage'
import { ServicesTab } from './security/ServicesTab'

function AreaTabs({ area, tab }: { area: 'members' | 'management' | 'diagnostics' | 'settings'; tab: string }) {
  const navigate = useNavigate()
  const item = ALL_NAV_ITEMS.find((entry) => entry.id === area)!
  return <div className="overflow-x-auto"><Tabs items={(item.tabs ?? []).map((entry) => ({ value: entry.id, label: entry.label }))} value={tab} onChange={(value) => navigate({ to: item.path, search: { tab: value } })} /></div>
}

export function OverviewArea() {
  const telemetry = useTelemetry()
  return <><OverviewPage telemetry={telemetry} /><ObservabilityPage telemetry={telemetry} /></>
}

export function MembersArea() {
  const { tab = 'members' } = useSearch({ strict: false }) as { tab?: string }
  return <>
    {tab === 'members' ? <NetworkOverview /> : null}
    <AreaTabs area="members" tab={tab} />
    {tab === 'paths' ? <NodesPage /> : tab === 'packages' ? <NetworkToolsPage scope="members" initial="add" /> : <MembersPage />}
  </>
}

export function ManagementArea() {
  const { tab = 'acl' } = useSearch({ strict: false }) as { tab?: string }
  return <><AreaTabs area="management" tab={tab} />{tab === 'services' ? <ServicesTab /> : tab === 'acl' || tab === 'ipam' ? <SecurityPage /> : <ConfigSyncPage />}</>
}

export function DiagnosticsArea() {
  const { tab = 'trace' } = useSearch({ strict: false }) as { tab?: string }
  return <><AreaTabs area="diagnostics" tab={tab} /><DiagnosticsPage /></>
}

export function SettingsArea() {
  const { tab = 'config' } = useSearch({ strict: false }) as { tab?: string }
  return <><AreaTabs area="settings" tab={tab} />{tab === 'create' || tab === 'join' ? <NetworkToolsPage key={tab} scope="settings" initial={tab} /> : <ConfigPage />}</>
}

