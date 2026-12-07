import type { LucideIcon } from 'lucide-react'
import {
  Activity,
  GitBranch,
  LayoutGrid,
  Server,
  Settings,
  Shield,
  Stethoscope,
  Users,
  Waypoints,
} from 'lucide-react'

export interface NavTab {
  id: string
  label: string
}

export interface NavItem {
  id: string
  label: string
  path: string
  icon: LucideIcon
  tabs?: NavTab[]
}

export interface NavGroup {
  id: string
  items: NavItem[]
}

/** 9 个导航项、三组：观测 / 网络 / 系统。 */
export const NAV_GROUPS: NavGroup[] = [
  {
    id: 'observe',
    items: [
      { id: 'overview', label: '概览', path: '/', icon: LayoutGrid },
      { id: 'topology', label: '拓扑', path: '/topology', icon: Waypoints },
      {
        id: 'nodes',
        label: '节点',
        path: '/nodes',
        icon: Server,
        tabs: [
          { id: 'nodes', label: '节点' },
          { id: 'paths', label: '路径' },
        ],
      },
      {
        id: 'diagnostics',
        label: '诊断',
        path: '/diagnostics',
        icon: Stethoscope,
        tabs: [
          { id: 'trace', label: '追踪' },
          { id: 'connectivity', label: '连通性' },
          { id: 'routing', label: '路由' },
        ],
      },
      { id: 'observability', label: '观测', path: '/observability', icon: Activity },
    ],
  },
  {
    id: 'network',
    items: [
      { id: 'network-tools', label: '网络管理', path: '/network-tools', icon: Waypoints },
      {
        id: 'members',
        label: '成员',
        path: '/members',
        icon: Users,
        tabs: [
          { id: 'members', label: '成员' },
          { id: 'tickets', label: '票据' },
        ],
      },
      {
        id: 'config-sync',
        label: '配置同步',
        path: '/config-sync',
        icon: GitBranch,
        tabs: [
          { id: 'commits', label: '提交' },
          { id: 'audit', label: '审计' },
          { id: 'capabilities', label: '能力' },
        ],
      },
      {
        id: 'security',
        label: '安全',
        path: '/security',
        icon: Shield,
        tabs: [
          { id: 'acl', label: 'ACL' },
          { id: 'ipam', label: 'IPAM' },
        ],
      },
    ],
  },
  {
    id: 'system',
    items: [{ id: 'config', label: '配置', path: '/config', icon: Settings }],
  },
]

export const ALL_NAV_ITEMS = NAV_GROUPS.flatMap((group) => group.items)

/** 当前路径对应的导航项（最长前缀匹配）。 */
export function activeNavItem(pathname: string): NavItem | undefined {
  if (pathname === '/') return ALL_NAV_ITEMS.find((item) => item.path === '/')
  return ALL_NAV_ITEMS.find((item) => item.path !== '/' && pathname.startsWith(item.path))
}
