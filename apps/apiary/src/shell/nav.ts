import type { LucideIcon } from 'lucide-react'
import { Activity, Settings, Shield, Stethoscope, Users, Waypoints } from 'lucide-react'

export interface NavTab { id: string; label: string }
export interface NavItem { id: string; label: string; path: string; icon: LucideIcon; tabs?: NavTab[] }
export interface NavGroup { id: string; label: string; items: NavItem[] }

export const NAV_GROUPS: NavGroup[] = [
  { id: 'monitor', label: '监控', items: [
    { id: 'overview', label: '概览', path: '/overview', icon: Activity },
    { id: 'topology', label: '拓扑', path: '/topology', icon: Waypoints },
  ] },
  { id: 'members', label: '成员', items: [
    { id: 'members', label: '成员', path: '/members', icon: Users, tabs: [
      { id: 'members', label: '成员' }, { id: 'paths', label: '路径' }, { id: 'tickets', label: '票据' }, { id: 'packages', label: '成员包' },
    ] },
  ] },
  { id: 'network', label: '网络配置', items: [
    { id: 'management', label: '管理', path: '/management', icon: Shield, tabs: [
      { id: 'acl', label: '访问规则' }, { id: 'ipam', label: '地址池' }, { id: 'commits', label: '提交历史' }, { id: 'audit', label: '审计' }, { id: 'capabilities', label: '权限' }, { id: 'services', label: '服务' },
    ] },
  ] },
  { id: 'local', label: '本机', items: [
    { id: 'diagnostics', label: '诊断', path: '/diagnostics', icon: Stethoscope, tabs: [
      { id: 'trace', label: '追踪' }, { id: 'connectivity', label: '连通性' }, { id: 'routing', label: '路由' },
      { id: 'dataplane', label: '数据面与跨网' }, { id: 'peering', label: '跨网管理' },
    ] },
    { id: 'settings', label: '设置', path: '/settings', icon: Settings, tabs: [
      { id: 'config', label: '节点配置' }, { id: 'create', label: '创建网络' }, { id: 'join', label: '加入网络' },
    ] },
  ] },
]

export const ALL_NAV_ITEMS = NAV_GROUPS.flatMap((group) => group.items)
export function activeNavItem(pathname: string): NavItem | undefined {
  return ALL_NAV_ITEMS.find((item) => pathname.startsWith(item.path))
}
