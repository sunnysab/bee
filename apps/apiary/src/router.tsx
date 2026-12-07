import { createRootRoute, createRoute, createRouter, redirect } from '@tanstack/react-router'
import { AppShell } from './shell/AppShell'
import { OverviewPage } from './pages/overview/OverviewPage'
import { TopologyPage } from './pages/topology/TopologyPage'
import { NodesPage } from './pages/nodes/NodesPage'
import { DiagnosticsPage } from './pages/diagnostics/DiagnosticsPage'
import { ObservabilityPage } from './pages/observability/ObservabilityPage'
import { MembersPage } from './pages/members/MembersPage'
import { ConfigSyncPage } from './pages/config-sync/ConfigSyncPage'
import { SecurityPage } from './pages/security/SecurityPage'
import { ConfigPage } from './pages/config/ConfigPage'
import { NetworkToolsPage } from './pages/network/NetworkToolsPage'

/** 页内 tab 走 search 参数，便于深链，且不改变路由层级。 */
const tabSearch = (allowed: readonly string[], fallback: string) => (search: Record<string, unknown>) => {
  const tab = search.tab
  return { tab: typeof tab === 'string' && allowed.includes(tab) ? tab : fallback }
}

const rootRoute = createRootRoute({ component: AppShell })

const indexRoute = createRoute({ getParentRoute: () => rootRoute, path: '/', component: OverviewPage })

const topologyRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: '/topology',
  component: TopologyPage,
})

const nodesRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: '/nodes',
  validateSearch: tabSearch(['nodes', 'paths'], 'nodes'),
  component: NodesPage,
})

const diagnosticsRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: '/diagnostics',
  validateSearch: tabSearch(['trace', 'connectivity', 'routing'], 'trace'),
  component: DiagnosticsPage,
})

const observabilityRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: '/observability',
  component: ObservabilityPage,
})

const membersRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: '/members',
  validateSearch: tabSearch(['members', 'tickets'], 'members'),
  component: MembersPage,
})

const configSyncRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: '/config-sync',
  validateSearch: tabSearch(['commits', 'audit', 'capabilities'], 'commits'),
  component: ConfigSyncPage,
})

const securityRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: '/security',
  validateSearch: tabSearch(['acl', 'ipam'], 'acl'),
  component: SecurityPage,
})

const configRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: '/config',
  component: ConfigPage,
})

const networkToolsRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: '/network-tools',
  component: NetworkToolsPage,
})

const notFoundRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: '/$',
  beforeLoad: () => {
    throw redirect({ to: '/' })
  },
})

const routeTree = rootRoute.addChildren([
  indexRoute,
  topologyRoute,
  nodesRoute,
  diagnosticsRoute,
  observabilityRoute,
  membersRoute,
  configSyncRoute,
  securityRoute,
  configRoute,
  networkToolsRoute,
  notFoundRoute,
])

export const router = createRouter({ routeTree, defaultPreload: 'intent' })

declare module '@tanstack/react-router' {
  interface Register {
    router: typeof router
  }
}
