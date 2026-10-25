# ADR M6：纯 TCP 承载既有 Noise/Mesh 帧

Status: implemented

## Problem

用户已明确选择“纯 TCP + 现有 Noise”，并要求删除TLS有关实现。原目标中的TCP/TLS不再解释为需要额外TLS；既有SDK Node不是新增节点角色，不引入mTLS或额外成员PKI。

## Decision

删除Mesh承载层的Rustls、TLS握手/证书/配置、专属依赖和测试证书。现有Framed的长度前缀、边界、队列、partial/idle、错误和背压规则保持；TCP只搬运协议帧，Noise端到端加密、邻接认证、签名CONTROL、Counter/Replay、HopAuth、Epoch、Path/Label与12B DATA不变。

lab TCP与受HostPermit保护的原生TCP继续显式分离。原生raw I/O、缓存交付、设备/tuple/期限/共享额度守卫保留，不因删除TLS绕过准入。原生主动源绑定须精确独立授权，不授予额外listener权。旧TLS名字、统计/API、TransportKind与现行测试/脚本改为TCP，不留兼容别名或暗中TLS路径；现有传输标签的数值编码保留。

历史ADR/验收/失败证据保留并标注被本决策取代，不能改写成TCP实测。应用层TLS/SSH只作为业务字节流透传，仍保留其集成测试和安全断言；它们不让Mesh终止业务TLS。未合并的TLS运行草稿不接入。

## Alternatives considered

- 继续叠TLS能额外隐藏控制面/头部，但不是用户选定的M6目标，带来不需要的证书与双层承载复杂度，删除。
- 再造一套加密或额外Noise流协议会扩张密码/nonce/格式验收面；复用现有Noise，不新增算法或加密格式。

## Testing

当前Rust Mesh承载无Rustls/TLS实现、证书或依赖；调用方与测试完整迁移，不能只删依赖。真实loopback TCP边界、UDP受策略禁用时原Noise认证/E2E数据、错误身份/撤销拒绝、替换与晚到控制/资源测试保留。默认普通测试继续排除已闭Gate A六例，不运行Gate B。编译/fmt/Clippy、工作区回归及独立差异审查通过。

## Risks

纯TCP本身不提供机密性；只有原协议中本来由Noise加密的内容获得保密，签名控制面与部分元数据仍可见，不能声称整个流加密。TCP回退仍有队头阻塞/TCP-over-TCP限制；不把软件tcp_only选项冒称真实内核UDP阻断。原生物理/联合解绑仍待专项授权，public_deployment_allowed=false。

## 实际验证

工作区731 passed / 0 failed / 8 ignored / 6 filtered；六个已闭Gate A显式排除，Gate B未调用。fmt/check/Clippy、两份受影响Python脚本的Ruff与纯自检通过；业务TLS透传自检仍通过。独立差异审查SCOPED_SOURCE_ACCEPT。

真实loopback测试证明线上为2B长度前缀加合成Mesh帧；A→R→B测试在开启TCP-only后才配置peer/route，零UDP发送，Relay解码前DATA不含业务marker、R无E2E Session、终点正确解密。marker检查只是有意义的回归，不是独立密码学证明。原Noise、撤销、Counter连续性、晚到控制及重连测试保留。

依赖树无Rustls；三个专用包与两个Mesh TLS证书fixture删除，未新增依赖。ring继续由既有Noise需要，不能因名字或密码实现而误删。历史TLS证据SHA256SUMS保持通过。详见docs/evidence/m6-raw-tcp/。真正原生三机与内核UDP阻断未在本轮执行。

## 后续受检 I/O 修正

TCP 的 WouldBlock/partial 采用[发送前原子预留与实发退款](m6-native-tcp-write-budget.md)，Control/UDP 预算未改。普通 peer ENOTCONN 按[分阶段断连处置](m6-native-tcp-peer-close.md)只结束本 carrier；设备、flags、tuple、许可错误仍共享闭锁。两项不扩大实验授权，也不以软件回归代替物理 Gate。
