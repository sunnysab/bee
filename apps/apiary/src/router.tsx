import { createRootRoute, createRoute, createRouter, redirect } from '@tanstack/react-router'
import { AppShell } from './shell/AppShell'
import { DiagnosticsArea, ManagementArea, MembersArea, OverviewArea, SettingsArea } from './pages/Areas'
import { TopologyPage } from './pages/topology/TopologyPage'

const tabSearch = (allowed: readonly string[], fallback: string) => (search: Record<string, unknown>) => ({
  ...search,
  tab: typeof search.tab === 'string' && allowed.includes(search.tab) ? search.tab : fallback,
})
const keepSearch = (search: Record<string, unknown>) => search
const memberSearch = (search: Record<string, unknown>): { tab: string; member?: string | undefined; [key: string]: unknown } => ({
  ...tabSearch(['members', 'tickets', 'paths', 'packages'], 'members')(search),
  member: typeof search.member === 'string' ? search.member : undefined,
})
const legacyTab = (search: object, fallback: string): string => {
  const tab = Reflect.get(search, 'tab')
  return typeof tab === 'string' ? tab : fallback
}

const rootRoute = createRootRoute({ component: AppShell })
const overviewRoute = createRoute({ getParentRoute: () => rootRoute, path: '/overview', validateSearch: keepSearch, component: OverviewArea })
const topologyRoute = createRoute({ getParentRoute: () => rootRoute, path: '/topology', validateSearch: keepSearch, component: TopologyPage })
const membersRoute = createRoute({ getParentRoute: () => rootRoute, path: '/members', validateSearch: memberSearch, component: MembersArea })
const managementRoute = createRoute({ getParentRoute: () => rootRoute, path: '/management', validateSearch: tabSearch(['acl', 'ipam', 'commits', 'audit', 'capabilities'], 'acl'), component: ManagementArea })
const packagesRoute = createRoute({ getParentRoute: () => rootRoute, path: '/packages', beforeLoad: ({ location }) => { throw redirect({ to: '/members', search: { ...location.search, tab: 'packages' } }) } })
const diagnosticsRoute = createRoute({ getParentRoute: () => rootRoute, path: '/diagnostics', validateSearch: tabSearch(['trace', 'connectivity', 'routing', 'dataplane', 'peering'], 'trace'), component: DiagnosticsArea })
const settingsRoute = createRoute({ getParentRoute: () => rootRoute, path: '/settings', validateSearch: tabSearch(['config', 'create', 'join'], 'config'), component: SettingsArea })

const indexRoute = createRoute({ getParentRoute: () => rootRoute, path: '/', beforeLoad: ({ location }) => { throw redirect({ to: '/overview', search: location.search }) } })
const nodesRoute = createRoute({ getParentRoute: () => rootRoute, path: '/nodes', beforeLoad: ({ location }) => { throw redirect({ to: '/members', search: { ...location.search, tab: legacyTab(location.search, '') === 'paths' ? 'paths' : 'members' } }) } })
const observabilityRoute = createRoute({ getParentRoute: () => rootRoute, path: '/observability', beforeLoad: ({ location }) => { throw redirect({ to: '/overview', search: location.search }) } })
const securityRoute = createRoute({ getParentRoute: () => rootRoute, path: '/security', beforeLoad: ({ location }) => { throw redirect({ to: '/management', search: { ...location.search, tab: legacyTab(location.search, 'acl') } }) } })
const configSyncRoute = createRoute({ getParentRoute: () => rootRoute, path: '/config-sync', beforeLoad: ({ location }) => { throw redirect({ to: '/management', search: { ...location.search, tab: legacyTab(location.search, 'commits') } }) } })
const configRoute = createRoute({ getParentRoute: () => rootRoute, path: '/config', beforeLoad: ({ location }) => { throw redirect({ to: '/settings', search: { ...location.search, tab: 'config' } }) } })
const networkToolsRoute = createRoute({ getParentRoute: () => rootRoute, path: '/network-tools', beforeLoad: ({ location }) => { throw redirect({ to: '/settings', search: { ...location.search, tab: legacyTab(location.search, '') === 'join' ? 'join' : 'create' } }) } })
const notFoundRoute = createRoute({ getParentRoute: () => rootRoute, path: '/$', beforeLoad: () => { throw redirect({ to: '/overview' }) } })

const routeTree = rootRoute.addChildren([indexRoute, overviewRoute, topologyRoute, membersRoute, managementRoute, packagesRoute, diagnosticsRoute, settingsRoute, nodesRoute, observabilityRoute, securityRoute, configSyncRoute, configRoute, networkToolsRoute, notFoundRoute])
export const router = createRouter({ routeTree, defaultPreload: 'intent' })

declare module '@tanstack/react-router' {
  interface Register { router: typeof router }
}
