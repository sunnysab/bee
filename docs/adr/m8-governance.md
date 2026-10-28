# ADR M8：独立管理员身份与单写治理确认

Status: implemented

已按用户确认的长期有效/显式撤销语义冻结并实现；源码与限定验收见M8各阶段及最终Gate。

## Problem

M6 的当前 FullMember 可管理服务 ACL，不等于 M8 的管理员能力模型；把 Principal 直接改名为 NodeID、把治理 Epoch 塞入 M5 revision，都会保留错误的授权边界。分区时任意多写与即时撤销不可兼得。本阶段需要先选一种能解释、能恢复、可验证的治理模型，而不是把安全状态当 LWW Map。

## Proposal

### 身份和提交权

`PrincipalId([u8;32])` 是独立 Rust 类型，值为 BLAKE3(`mesh-principal-v1\0` || Ed25519Public)。与 NodeID 的域分离，不要求管理员是任意一台成员设备；签名私钥可以在不同设备使用，但不得并行复用签发序号。NetworkID 沿用现有网络根派生，不重新生成网络身份。初始化显式固定治理公钥、Epoch=1 与最低检查点，治理公钥不必等于设备密钥或 M5 Authority。更换治理根/迁移 Epoch 必须另有明确受审计的根签检查点，不接受 Peer 自报根。

采用计划建议的单一治理签发者：管理员签名提案 `ConfigOp`，治理签发者对经验证提案追加连续序号、前驱提交 hash、提交时间及第二个域分离签名（seal）。只有完整有效的 seal 链才能 `COMMITTED`；单纯管理员签名或 Gossip 接收只能成为待处理提案。签发者是一个受保护的逻辑签名角色，不是固定地址/固定控制服务器；不能在多台断网设备复制同一根签发状态并并行写。

治理签发端必须持久保留提交序号/前驱和管理员序号指纹，先持久化再发布 seal。接收端复核作者签名、Network、Epoch、因果父、能力证明及提交前状态；不能只因根签名有效跳过权限判断。提案的授权在 seal 提交时间核验；长期配置不依赖承载节点的短期 M5 Ticket，也不因管理员设备离线而过期。

### 能力与作用域

七种 permission 为稳定 bit：manage_members=1、manage_acl=2、allocate_addresses=4、manage_ip_pools=8、publish_services=16、manage_peering=32、delegate_admin=64；未知位拒绝。证明是根已确认的 GrantCapability OpID；root 提案使用零 proof。Scope 仅 Network 或精确 16B Resource，禁止通配字符串。

Grant 包含 subject PrincipalID、permissions 非零 mask、scope、not_before/expires；expires=u64::MAX 表示默认长期有效，有限期限仅由操作员显式指定。非 root 委派必须有有效的 delegate_admin，child mask 为 parent mask 的子集、scope 不扩大、租期不越过 parent，链深最多4。资源权限只作用于本动作的确定资源 key，不以 Peer/源 IP 推断作用域；GrantCapability 的父 proof 必须是已确认祖先。RevokeCapability 为独立动作并保留不可复活墓碑，只允许 root 或有该范围 delegate_admin 且是目标授权链祖先的签发者。撤销传递到后续使用该链的新操作；已由治理根正式确认的历史配置不因原管理员离职而自动删除，删除/撤销具体规则、成员、地址须独立治理操作。

AddMember/RemoveMember 需要 manage_members；PutAclRule/RemoveAclRule/SetGuestPolicy 需要 manage_acl；SetIpPool 需要 manage_ip_pools；ReserveAddress/ReleaseAddress 需要 allocate_addresses。publish_services/manage_peering 的能力可以持久化与校验，但不因此实现本阶段范围外的新发布或跨网转发动作。

ACL 使用固定 RuleID，主体为经过会话认证的 NodeID，资源为明确 ResourceID。不同 rule 可同时匹配；任一有效 Deny 优先于 Allow。RemoveAclRule 必须引用当前该 rule 的版本且有 manage_acl；删除一条 Deny 不自动产生 Allow，不回落旧版本。同规则并发提案由根提交顺序序列化；不同规则并发 Allow/Deny 仍以 Deny 为准。能力过期不擦除已提交配置，成员/Claim/Guest 的业务租期由其自身到期规则控制。

### 分区与生效：用户确认的长期有效语义

用户明确否决过期心跳：配置、管理员授权及正式成员资格默认长期有效、显式撤销；签发者离线时既有网络及基于最后确认配置的新业务正常运行，没有30秒新鲜证明或5分钟宽限。撤销管理员只阻止该授权链的后续操作，不自动删除已由根确认的历史配置。

各节点可离线保存有界签名提案；治理根离线只影响新治理提交，不影响现有授权、成员或已委派池内动态地址管理。恢复后根按提交前状态确认仍有权限的提案。提案默认expires=MAX，不要求离线操作5分钟内重新签名；显式有限期限提案到期仍拒绝。三节点非冲突修改用例检查恢复后物化一致，不把离线提案写盘当作已生效。不实现分布式Quorum或多写者根委派。

收到有效撤销后立即执行；断网且尚未收到撤销的节点继续按最后确认状态运行，不承诺分区即时撤销。缺失父、无已知能力、冲突或损坏状态仍fail-closed，不能把“签发者离线可用”解释为忽略已知撤销。临时访客与显式动态租约仍可到期，普通正式成员不依赖定期续票。M5票据扩展范围见[长期成员ADR](m8-membership-lifetime.md)。

治理/存储不可用、根分叉或有效已确认记录因资源不足无法留存时，M8 托管平面持久进入不可用状态，撤销其路由/允许视图；不停止不属于此模式的旧实验网络。不发布半个物化版本。`COMMITTED` 与 `MATERIALIZED` 分开报告。

### 旧入口边界

M8 仅显式启用，托管模式持久化且启动不可静默降级为 M6 平权模式。托管网络的 ACL/成员/Guest/IPAM 权限从 M8 原子视图导出，旧 publish_policy、接收 M6 Policy/Grant/Exposure、历史恢复及本地旧配置入口均不能单独扩大权限；旧 M6 对象可作原有服务机制，但必须与 M8 的当前允许相交。没有 M8 能力的旧节点不能取得托管管理权限，默认拒绝而非混版本旁路。现有未启用 M8 的 M3～M7 用例保留其语义。

## Alternatives considered

- 无协调的多写者因果日志最适合离线编辑，但撤销与并发委派的有效时点不能仅靠 author_seq 或墙钟解决；本阶段不用这条路径。
- 按资源独占写者可提高分区可用性，但需要委派交接、租期、旧写者 fencing 及跨资源事务；对首版没有必要，先采用单一确认链。
- 直接让根代管理员签一份对象最短，却丢失真实管理员及其能力审计；保留作者签名和根确认两层，仍使用已有 Ed25519 库。

## Acceptance criteria

未授权成员、签名正确但能力不足、错网络、撤销/过期链、越界 scope 或委派范围均拒绝；缺因果依赖不生效，重放100次不重复应用；同作者同序号异文隔离并记录。旧快照不越过已持久 floor，分区不能扩大权限，旧 M6 管理入口不能绕过托管模式。

## Risks

单一确认角色只影响治理写可用性，不是运行时在线控制中心。离线节点不能立即知道撤销，这是用户选择的可用性边界。根私钥泄露属于治理信任根失陷，不由Gossip修复；不实现在线换根或硬件单调存储。独立复核的旧freshness意见由本次明确用户决定取代，不为删除的机制编写续期代码。
