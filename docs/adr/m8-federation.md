# ADR M8：Federation 仅预留授权边界

Status: accepted / boundary only

本阶段只冻结身份、Realm与授权导出边界，不实现跨网转发或完整Peering运行时；不得把边界文档接受说成Federation功能完成。

## Problem

不同自治网络可能使用重叠地址，不能将相同IP视为相同身份或默认导入对方治理日志。

## Proposal

地址键始终保留完整(NetworkID,RealmID,IP)。PeeringPolicy接口仅表达本地/远端NetworkID、授权资源范围与是否允许服务级导出，默认拒绝；不得由普通Peer输入自动创建跨网Trust、路由或管理员。manage_peering能力不是自动启用跨网通信。

未来优先ServiceID服务级网关/代理，完整L3导入前必须检查同一导入路由视图的CIDR重叠，冲突拒绝。重新编号或显式1:1翻译另写ADR；本阶段不做NAT、不将多个目标默认映射为单源IP。不默认同步完整拓扑/成员/配置日志，只预留受授权的导出记录边界。

## Alternatives considered

直接合并IP路由最省配置但会引入歧义、权限外溢和回程问题；服务级互联的接口更保守，本阶段仅预留。为未来实现通用NAT会扩大范围，拒绝。

## Acceptance criteria

类型和地址查找不丢Network/Realm；策略默认拒绝；无跨网forward/NAT/Trust自动导入路径；CIDR冲突检查有最小自测。

## Risks

接口预留不是Federation已实现声明，不承诺任何跨网互通或旧网络地址自动迁移。
