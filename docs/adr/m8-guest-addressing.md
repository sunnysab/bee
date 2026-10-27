# ADR M8：Guest capability 与短租约的粒度

Status: proposed

等待用户确认，未实现、不得计为Guest IPAM通过。

## 问题

旧M6 Guest最多4个capability；每个独立leaf通道有独立双栈地址对，owned网络路由包含对应source地址，标签与TCP能力绑定到Grant/cap索引。当前M8草案的IPAM key仅(node,pool,family)，无法直接表达同一Guest多个capability的独立临时地址。直接共享IP需要重做源地址选择、共享路由与回收，不能当作简单字段替换，更不能借此削弱现有能力过滤。

## 建议方案（待确认）

Guest临时租约按已验Grant/capability区分；保留原独立leaf通道与配额。不改DATA/Noise/Counter/HopAuth/Label/TCP语义。M8A1仍272B，但Guest authority_proof改为域分离的GrantID/cap索引引用，资源key也纳入该引用；Host的ALLOCATE_ADDRESSES能力仍从当前Root物化配置逐池校验，期限不超过Root委派/GuestPolicy/服务Grant。Guest不取得管理、正式成员或Gossip权限。普通Dynamic的proof与唯一性规则不变。

Guest Bundle可附带本cap的地址事实供客户端配置；它们仅是地址选择，不是资格来源。Member必须用已验证IPAM/Root上限绑定opaque context，不能接纳Peer自报地址以绕过授权。当前派生的Member侧局部alias保留原用途，不作为普通Mesh NodeIP发布。

## 备选

一期托管模式只允许每Guest一个L3 capability，显式拒绝更多capability；未托管M6保持原样。此方案会收缩新模式能力，必须由用户确认，不默认采用。

## 验证要求

同Guest多个capability的独立地址/端口/速率/字节预算不串线；撤销或到期先停止对应数据及owned路由，不能误删其它capability；默认仍禁止Guest Transit/Gossip/管理/横向访问。未经确认不变更共享proof语义。
