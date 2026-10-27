# ADR M8：Guest capability 与短租约的粒度

Status: implemented

用户已明确同意推荐方案（“同意。 /goal-resume”）；per-cap资源、opaque地址绑定、Bundle与owned leaf接线已实现，阶段限定证据见[Gate](../evidence/m8-03/gate-final.json)。这不是整个M8或生产部署通过。

## Problem

旧M6 Guest最多4个capability；每个独立leaf通道有独立双栈地址对，owned网络路由包含对应source地址，标签与TCP能力绑定到Grant/cap索引。当前M8草案的IPAM key仅(node,pool,family)，无法直接表达同一Guest多个capability的独立临时地址。直接共享IP需要重做源地址选择、共享路由与回收，不能当作简单字段替换，更不能借此削弱现有能力过滤。

## Decision

Guest临时租约按已验Grant/capability区分；保留原独立leaf通道与配额。不改DATA/Noise/Counter/HopAuth/Label/TCP语义。M8A1仍272B，但Guest authority_proof改为域分离的GrantID/cap索引引用，资源key也纳入该引用；Host的ALLOCATE_ADDRESSES能力仍从当前Root物化配置逐池校验，期限不超过Root委派/GuestPolicy/服务Grant。Guest不取得管理、正式成员或Gossip权限。普通Dynamic的proof与唯一性规则不变。

Guest Bundle可附带本cap的地址事实供客户端配置；它们仅是地址选择，不是资格来源。Member必须用已验证IPAM/Root上限绑定opaque context，不能接纳Peer自报地址以绕过授权。当前派生的Member侧局部alias保留原用途，不作为普通Mesh NodeIP发布。

## Alternatives considered

一期托管模式只允许每Guest一个L3 capability，显式拒绝更多capability；未托管M6保持原样。此方案会收缩新模式能力，必须由用户确认，不默认采用。

## 冻结接缝

Guest proof = BLAKE3(`mesh-guest-address-authority-v1\0` || NetworkID || GrantID || cap_index:u8)，cap_index<4。Guest IPAM key为(node,pool,family,proof)，普通Dynamic的附加proof键为zero，原语义不变。局部镜像升为M8I2，不能把旧M8I1的短键误读为新键；不自动丢弃旧水位或重建文件。

先用已验GuestGrant/capability保留地址无需Guest PoP或本地服务Consent；这只保留资源，不铸造通道许可。实际连接仍须原GuestVerifier、Consent、PoP、IP/TCP能力与配额。GuestLease可由GuestState在完整capability检查后产生，外部不能用裸字段构造。Member-side局部alias保持按cap派生，Guest侧IPv4/IPv6由当前ACTIVE签名地址事实取代。Bundle地址只作客户端配置提示，托管Member仅接受经IPAM验证的绑定，不能接纳裸提示。

## Verification

同Guest多个capability的独立地址/端口/速率/字节预算不串线；撤销或到期先停止对应数据及owned路由，不能误删其它capability；默认仍禁止Guest Transit/Gossip/管理/横向访问。共享proof语义仅按本次已批准方案变更。

## Consequences

每cap每族保留一个授权池，优先继续已有池，避免多同族池使寻址永久pending。当前leaf双栈接口要求同时配置IPv4与ULA Guest池；缺一族明确pending，不派生fallback。Guest地址不进入普通Node地址/路由视图，外来已验lease事实仅用于跨成员冲突检查。地址元数据按管理版本/M6持久generation/秒级时钟/所需proof缓存，入站报文不能触发全量重算。

M8I2旧格式检测失败关闭；不指导自动删除M8I1或安全水位来“修复”启动。重启时不信未恢复的裸Guest lease，Guest需重新获取本cap Bundle并重新预留地址。地址重新分配可能使现有cap leaf需重连，但不改变Guest身份、Grant/cap绑定或普通Node的Session/Counter；旧tuple先撤。配置I/O pending只暂停现有Guest数据，不把短暂等待当成新的许可或强制复位身份。
