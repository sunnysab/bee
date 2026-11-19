# 项目文档索引

本仓库是受控 Mesh 实验实现，不能据本地验收部署公网 Relay。基线状态见 [中期审计](audit/MIDTERM-AUDIT.md) 和 [功能追踪矩阵](audit/FEATURE-MATRIX.md)；审计后的修复与复验另见 [审计后跟进](audit/FOLLOWUP.md)。历史阶段的 PASS 只约束其各自冻结源码与测试环境。

| 需要了解什么 | 正式入口 |
|---|---|
| 范围内最终交付、实际运行 pins 与残余风险 | [063 最终交付](evidence/post-audit/063-final-delivery/README.md)、[060 Native 现场双时钟](evidence/post-audit/060-native-runtime-receipts/README.md)、[061 四机十轮完整摘要](evidence/post-audit/061-m6-full-binary-pins/README.md)、[062 连续运行与 RSS/FD](evidence/post-audit/062-owned-runtime-soak/README.md) |
| 当前线上格式、兼容性与安全不变量 | [协议索引](protocol.md) |
| 审计后的修复、复验与未决授权 | [审计后跟进](audit/FOLLOWUP.md)、[全量跟进验证](evidence/post-audit/003-complete-followup/validation.json)、[网关矩阵](evidence/post-audit/004-gateway-matrices/validation.json)、[授权后验收](evidence/post-audit/005-authorized-validation/validation.json) |
| 时钟、容量、状态备份/恢复和退出限制 | [运维说明](operations.md)、[离线恢复演练](recovery-drill.md)、[受控恢复证据](evidence/post-audit/006-offline-recovery/validation.json)、[029 当前日志长度校验](evidence/post-audit/029-recovery-msq2-manifest/README.md)、[032 当前MSQ2八case复验](evidence/post-audit/032-current-offline-recovery/README.md)、[B联合验证与复验确认点](rejoin-recovery.md)、[034 B四case执行与父读回（限定执行记录独审接受）](evidence/post-audit/034-owned-rejoin-recovery/README.md)、[显式管理恢复约束](evidence/post-audit/007-explicit-management-restore/validation.json)、[受管成员状态配对](evidence/post-audit/008-managed-member-state-pair/validation.json)、[M6 既有配对核验](evidence/post-audit/009-m6-pair-coverage/validation.json) |
| SDK 本地任务退出完成与限制 | [退出语义](operations.md#6-退出语义)、[设计决定](adr/portmapper-owned-shutdown.md)、[035 实施与软件验证](evidence/post-audit/035-portmapper-owned-shutdown/README.md) |
| 当前架构、风险和未实现能力 | [中期审计](audit/MIDTERM-AUDIT.md) |
| 成员历史管理模式与旧格式兼容 | [模式决定](adr/member-management-history.md)、[014 验证](evidence/post-audit/014-member-management-history/validation.json)、[运维说明](operations.md) |
| 常驻成员、本地查询与信号停止 | [操作说明](member-daemon.md)、[生命周期决定](adr/member-daemon-control.md) |
| 成员自动发现、UDP 打洞、直连与中继 | [成员连通性：配置、诊断和三对实测结果](member-connectivity.md) |
| 正式成员双栈 UDP、ping 与限定 ICMP | [桥接范围](member-daemon.md#ip-桥接范围)、[授权与解析决定](adr/member-ip-bridge.md)、[019 运行证据](evidence/post-audit/019-member-ip-bridge/validation.json) |
| 设备本地生成身份、管理员按公钥签发票据 | [操作说明](node-provisioning.md)、[CLI 决定](adr/node-provisioning-cli.md) |
| 损坏或丢失状态后的新身份重新入网 | [操作说明](member-rejoin.md)、[一次性挑战决定](adr/member-rejoin-fresh-identity.md)、[028 发布与签发错误边界](evidence/post-audit/028-member-rejoin-error-boundaries/README.md)、[030 真实旧成员与无继承基础验证](evidence/post-audit/030-member-rejoin-owned-state/README.md)、[034 隔离副本与新身份联合执行（限定合同完成）](evidence/post-audit/034-owned-rejoin-recovery/README.md) |
| M5 恢复诊断、主动安装准入与旧失败范围 | [诊断决策](adr/m5-recovery-diagnostics.md)、[安装准入修复](adr/m5-install-admission.md)、[010 验证](evidence/post-audit/010-m5-path-admission/validation.json)、[011 已知首发拒绝](evidence/post-audit/011-m5-known-refusals/validation.json)、[012 签发后有界取消](evidence/post-audit/012-m5-failed-install-cancel/validation.json)、[027 安装错误边界补充验证](evidence/post-audit/027-m5-install-error-boundaries/README.md)、[015 新介绍 Cookie 准入](evidence/post-audit/015-m5-introduction-cookie/validation.json)、[016 组件观察](evidence/post-audit/016-m5-receive-observer/validation.json)、[018 Cookie修复后固定源码十轮NAT](evidence/post-audit/018-m5-post-cookie-nat/validation.json)、[059 当前源码原样十轮](evidence/post-audit/059-m5-current-ten/README.md) |
| Feature → 实现 → 测试 → 证据 → Gate | [功能矩阵](audit/FEATURE-MATRIX.md)、[031 文档与归档核对](evidence/post-audit/031-current-state-consistency/README.md) |
| 常驻及桥接交付后的安全与 ASan 复验 | [源码 0c9baa2c 的历史运行证据](evidence/post-audit/current-product-security-0c9baa2c/README.md)、[058 最终源码安全与 ASan](evidence/post-audit/058-final-closeout/security/README.md)、[063 当前交付](evidence/post-audit/063-final-delivery/README.md) |
| 指定源码的产品回归、IP解析与测试夹具验证 | [源码 95959b14 的 CI 记录](evidence/post-audit/current-ci-95959b14/README.md)、[IP 解析器 fuzz](evidence/post-audit/022-member-ip-parser-fuzz/README.md)、[描述符夹具隔离](evidence/post-audit/023-joint-fd-test-isolation/README.md) |
| UPnP 读取与解析资源修复 | [命名空间累计复制预算](evidence/post-audit/024-upnp-xml-namespace-budget/README.md)、[累计实体／节点预算与属性长度复验](evidence/post-audit/025-upnp-xml-entity-budget/README.md)、[HTTP分片及时释放](evidence/post-audit/026-upnp-http-body-budget/README.md) |
| 构建、测试、专用 Harness 和环境限制 | [复验说明](audit/REPRODUCING.md) |
| 删除计划、实际删除、恢复及剩余资产 | [清理报告](audit/CLEANUP-REPORT.md)、[机器清单](audit/cleanup-plan.json) |
| 原中期审计机器可读结论（历史） | [MIDTERM-GATE.json](audit/MIDTERM-GATE.json) |
| 架构与安全决策 | [ADR 目录](adr/) |
| M6 未完成范围 | [M6 closeout](m6-closeout.md) |
| M7 原生收益失败及受控结果 | [M7 closeout](m7-closeout.md) |
| M8 本地交付与限制 | [M8 closeout](m8-closeout.md) |
| Connectivity 的局部交付和未闭合项 | [当前历史总 Gate](evidence/connectivity/final-gate.json)、[实施说明](connectivity-extension-implementation.md)、[036 Ticket续期与M8期限的软件断言](evidence/post-audit/036-native-member-ticket-ceiling/README.md)、[037 Native Ticket负例准备](evidence/post-audit/037-native-ticket-preparation/README.md)、[038 首次Native尝试失败](evidence/post-audit/038-native-ticket-failed/README.md)、[039 tracked周期软件诊断](evidence/post-audit/039-tracked-cycle-diagnostics/README.md)、[040 诊断版Native单次失败](evidence/post-audit/040-native-ticket-diagnostic-failed/README.md)、[041 同head的IPAM组件失效机制](evidence/post-audit/041-ipam-tracked-generation/README.md)、[042 Ticket-only就绪准备](evidence/post-audit/042-ticket-readiness-preparation/README.md)、[043 就绪版Ticket负例限定通过](evidence/post-audit/043-native-ticket-ready/README.md)、[044 业务与默认I/O压力准备](evidence/post-audit/044-native-business-default-rx-preparation/README.md)、[045 默认压力失败与业务未执行](evidence/post-audit/045-native-default-rx-failed/README.md)、[046 默认压力通过与会话红](evidence/post-audit/046-default-rx-pass-and-business-session-red/README.md)、[047 新Ticket业务链通过](evidence/post-audit/047-ticket-data-pass/README.md)、[048 链负例通过与非对称重启红](evidence/post-audit/048-chain-negatives-pass-and-peer-restart-red/README.md)、[049 三协议映射生命周期](evidence/post-audit/049-mapping-lifecycle-current/README.md)、[050 M8 mapping 拒绝](evidence/post-audit/050-mapping-deny-current/README.md)、[051 M8 DHT 拒绝](evidence/post-audit/051-dht-deny-current/README.md)、[052 固定十轮恢复](evidence/post-audit/052-ten-rounds/README.md)、[053 Connectivity 收口对照](evidence/post-audit/053-connectivity-closeout/README.md)、[054 最终源码与交付](evidence/post-audit/054-final-source-delivery/README.md)、[055 四机真实网络十轮](evidence/post-audit/055-m6-real-network/README.md)、[056 真实路由器映射删除](evidence/post-audit/056-real-nat-delete/README.md)、[057 最终head CI归档](evidence/post-audit/057-final-ci/README.md)、[058 最终收口与残余风险](evidence/post-audit/058-final-closeout/README.md) |

`evidence/` 保存原始 Gate、失败记录、抓包、源码与二进制摘要；不能为了缩小仓库删除唯一安全证据。`.artifacts/` 是本地私有原始材料与授权状态，不是缓存，也不作为对外文档。

早期 `v02-progress.md`、`implementation-status.md`、`m4-readiness.md` 等保留独有决策与失败轨迹；它们不是当前项目状态表。现行承载是 UDP 或纯 TCP + 既有 Noise，历史 TLS 证据不代表当前代码仍有 Mesh TLS。
