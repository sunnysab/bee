# ADR M8：Guest capability 与短租约的粒度

Status: implemented

Guest 的地址租约按已验证 Grant 的单条 capability 分配，每个 capability 保留独立的 leaf 通道、地址对与配额。这是地址层规则，不代表整个 M8 或生产部署通过。

## Problem

M6 Guest 最多 4 个 capability；每个独立 leaf 通道有独立双栈地址对，owned 网络路由包含对应 source 地址，标签与 TCP 能力绑定到 Grant/cap 索引。若 IPAM key 仅是 (node,pool,family)，无法表达同一 Guest 多个 capability 的独立临时地址。直接共享 IP 需要重做源地址选择、共享路由与回收，不能当作简单字段替换，也不能借此削弱现有能力过滤。

## Decision

Guest 临时租约按已验 Grant/capability 区分；保留原独立 leaf 通道与配额。不改 DATA/Noise/Counter/HopAuth/Label/TCP 语义。M8A1 仍 272B，但 Guest authority_proof 改为域分离的 GrantID/cap 索引引用，资源 key 也纳入该引用；Host 的 ALLOCATE_ADDRESSES 能力仍从当前 Root 物化配置逐池校验，期限不超过 Root 委派、GuestPolicy 与服务 Grant。Guest 不取得管理、正式成员或 Gossip 权限。普通 Dynamic 的 proof 与唯一性规则不变。

Guest Bundle 可附带本 cap 的地址事实供客户端配置；它们仅是地址选择，不是资格来源。Member 必须用已验证 IPAM/Root 上限绑定 opaque context，不能接纳 Peer 自报地址以绕过授权。当前派生的 Member 侧局部 alias 保留原用途，不作为普通 Mesh NodeIP 发布。

## 冻结接缝

Guest proof = BLAKE3(`mesh-guest-address-authority-v1\0` || NetworkID || GrantID || cap_index:u8)，cap_index<4。Guest IPAM key 为 (node,pool,family,proof)，普通 Dynamic 的附加 proof 键为 zero，原语义不变。局部镜像为 M8I2，旧 M8I1 的短键不能误读为新键；不自动丢弃旧水位或重建文件。

先用已验 GuestGrant/capability 保留地址无需 Guest PoP 或本地服务 Consent；这只保留资源，不铸造通道许可。实际连接仍须原 GuestVerifier、Consent、PoP、IP/TCP 能力与配额。GuestLease 由 GuestState 在完整 capability 检查后产生，外部不能用裸字段构造。Member 侧局部 alias 保持按 cap 派生，Guest 侧 IPv4/IPv6 由当前 ACTIVE 签名地址事实取代。Bundle 地址只作客户端配置提示，托管 Member 仅接受经 IPAM 验证的绑定。

## Alternatives considered

只允许每 Guest 一个 L3 capability、显式拒绝更多 capability，会收缩能力面，未采用；未托管 M6 保持原样。

## Verification

同 Guest 多个 capability 的独立地址/端口/速率/字节预算不串线；撤销或到期先停止对应数据及 owned 路由，不误删其它 capability；默认仍禁止 Guest Transit/Gossip/管理/横向访问。

## Consequences

每 cap 每族保留一个授权池，优先继续已有池，避免多同族池使寻址永久 pending。当前 leaf 双栈接口要求同时配置 IPv4 与 ULA Guest 池；缺一族明确 pending，不派生 fallback。Guest 地址不进入普通 Node 地址/路由视图，外来已验 lease 事实仅用于跨成员冲突检查。地址元数据按管理版本、M6 持久 generation、秒级时钟与所需 proof 缓存，入站报文不能触发全量重算。

M8I2 旧格式检测失败关闭，不提供删除 M8I1 或安全水位来“修复”启动的方式。重启时不信未恢复的裸 Guest lease，Guest 需重新获取本 cap Bundle 并重新预留地址。地址重新分配可能使现有 cap leaf 需重连，但不改变 Guest 身份、Grant/cap 绑定或普通 Node 的 Session/Counter；旧 tuple 先撤。配置 I/O pending 只暂停现有 Guest 数据，不把等待当成新的许可或强制复位身份。

Guest 进程与本地映射见 [guest-runtime](../guest-runtime.md)，完整授权模型见 [服务与 Guest ADR](m6-service-and-guest.md)。
