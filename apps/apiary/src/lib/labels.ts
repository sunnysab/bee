/** 界面共用的固定文案，避免各处重复字面量。 */
export const DISCONNECTED_LABEL = '未连接节点'

export const REFRESH_INTERVALS = {
  topology: 'TOPO 每 10s 刷新 · 探测 20s',
  paths: '刷新上限 20s · 探测 20s',
  connectivity: 'STUN 事务约 20s · 探测 20s · 自治探针 5s',
} as const
