# ADR-0016：双向初始 E2E Noise 的确定性消解

## 问题与事实

两端应用同时 `connect_mesh` 时，原 SIGNAL1 EndToEnd 路径允许两个相互交叉的 initiator。两套 Noise 都可真实完成，但 SESSION_READY 到达次序不同，双方分别保留另一套 preferred；随后原维护 GC 删除未被 Path/Label/handshake/preferred 引用的旧 Session，留下不可互用的 Epoch，业务 Path 停在 NO_SESSION_EPOCH。直接延长 timeout 或重复新 Noise 都不能保证消解。

在本地 netem 抖动与多进程条件下，两端图与当前直邻 Hop 一致、各只有 1 个业务 Session，却持有不同的 preferred E2E Epoch，可观察到上述失效。

## 决定

只在启用 enrollment opt-in 的 EndToEnd SIGNAL1 做确定性冲突消解；NodeID 较小者保留自己的出向初始握手，较大者只撤销自身尚未 split 的 initiator/S1 pending，转为正常响应对方初始 Noise。

- 只可撤销 `initiator && expected_epoch.is_none()`；不得取消 responder、已 split、已 READY 或有业务 Counter 的上下文。
- 若仍存在同 Peer 同 Mode 的 responder/split 上下文，返回 E2E_HANDSHAKE_BUSY，不创建第二套会话。
- 单边应用 demand 不受 NodeID 发起方限制：没有交叉握手就正常发起/响应，不能永久互等。
- 原外层签名、membership/replay/实际 ingress、认证返回路由预检、32B 非零 Noise 检查均在新分支之前；E2E 允许原合法多跳 origin，绝不加“origin 必须等于直接 ingress”的邻接限制。
- 复用原 discard_initial_handshakes，仅清选中初始握手及其 S1 pending；不复制 Session/Counter、不回退 nonce、不改 Noise/KDF/Epoch 推导或 12B DATA。
- 未启用 enrollment opt-in 时 NeighborAuth 逻辑完全不变。

## 备选与后果

无条件只许低 NodeID 发起最省分支，但在只有另一端提出应用 demand 时会永久等待，拒绝。任意取消已有 split/responder 会破坏 READY/Counter 与半开保护，拒绝。仅加长恢复等待或在 NO_SESSION_EPOCH 后盲目重建可暂时掩盖竞态，却可能持续双发并制造更多失配，拒绝。

新增 BUSY 是经过现有认证的有界状态拒绝，不对未认证网络输入增设响应或授予状态。代价是在现有合法 responder 尚未完成时，新初始请求需等正常完成/超时重试；不承诺时延或长期 SLA。
