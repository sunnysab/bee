# ADR-0016：M5 双向初始 E2E Noise 的确定性消解

状态：真实失败与本地红绿回归已核验，限定代码补审PASS_COMPONENT、P0/P1=0；物理重启验收仍失败，不能代记 PASS。M4 正式结项不重开。

## 问题与事实

三物理机的 TUN/Relay/十轮直连黑洞恢复已经 source-bound PASS，但新同身份进程重启验收在第 3 轮等待业务 Path 时失败（此前 2 轮 PASS 保留）。父未补跑凑数；先在 owned user/net namespace 加本地 lo netem 60ms/20ms 抖动，用 3 个真实进程最小 3 重启复现：两端图/当前直邻 Hop 一致，各只有 1 个业务 Session，却 preferred E2E Epoch 不同，Path0、NO_SESSION_EPOCH。

两端应用同时 connect_mesh 时，原 SIGNAL1 EndToEnd 路径允许两个相互交叉的 initiator。两套 Noise 都可真实完成，但 SESSION_READY 到达次序不同，双方分别保留另一套 preferred；随后原维护 GC 删除未被 Path/Label/handshake/preferred 引用的旧 Session，留下不可互用的 Epoch。直接延长 timeout 或重复新 Noise 都不能保证消解。

## 决定

只在 Linux M5 enrollment opt-in 的 EndToEnd SIGNAL1 做确定性冲突消解；NodeID 较小者保留自己的出向初始握手，较大者只撤销自身尚未 split 的 initiator/S1 pending，转为正常响应对方初始 Noise。

- 只可撤销 `initiator && expected_epoch.is_none()`；不得取消 responder、已 split、已 READY 或有业务 Counter 的上下文。
- 若仍存在同 Peer 同 Mode 的 responder/split 上下文，返回 E2E_HANDSHAKE_BUSY，不创建第二套会话。
- 单边应用 demand 不受 NodeID 发起方限制：没有交叉握手就正常发起/响应，不能永久互等。
- 原外层签名、membership/replay/实际 ingress、认证返回路由预检、32B 非零 Noise 检查均在新分支之前；E2E 允许原合法多跳 origin，绝不加“origin 必须等于直接 ingress”的邻接限制。
- 复用原 discard_initial_handshakes，仅清选中初始握手及其 S1 pending；不复制 Session/Counter、不回退 nonce、不改 Noise/KDF/Epoch 推导或 12B DATA。
- 默认 M4 enrollment=None 和 NeighborAuth 逻辑完全不变。

## 备选与后果

无条件只许低 NodeID 发起最省分支，但在只有另一端提出应用 demand 时会永久等待，拒绝。任意取消已有 split/responder 会破坏 READY/Counter 与半开保护，拒绝。仅加长恢复等待或在 NO_SESSION_EPOCH 后盲目重建可暂时掩盖竞态，却可能持续双发并制造更多失配，拒绝。

新增 BUSY 是经过现有认证的有界状态拒绝，不对未认证网络输入增设响应或授予状态。代价是在现有合法 responder 尚未完成时，新初始请求需等正常完成/超时重试；不承诺时延或长期 SLA。

## 验证

父先加确定性交叉 begin_session 单测：修复前两个 Epoch 不等红灯，修复后单 Epoch 且各 1 Session 绿灯；另验证已有 responder/split 标记不被删除。本地三进程/双 TUN/带抖动最小重启诊断由红转绿，全部 mesh-lab lib 193 普通测试通过（6 ignored 本轮未执行，不混同历史 Gate 实跑），workspace clippy all-targets -D warnings 通过。

原物理第 3 轮失败、无抖动成功诊断和带抖动失败/修复后成功均保存；受影响物理重启十轮须补审通过后在修复源码重新执行，不能覆盖旧失败。已完成的物理黑洞十轮不会为本补审/文档重复运行；其输入/crypto ABI 未改，证据仍绑定原源码范围。

补审保留P2：新的不同HandshakeID在旧responder尚未完成/过期前会BUSY，这是不取消responder的原保护取舍，最多原HALF_OPEN_TTL/维护窗口，不是永久互等。same-id重传沿原response cache。所谓“step2已consume却expected_epoch仍None可被取消”的中间状态对网络不可观察：SIGNAL2/3在同一处理函数finish后立即设置expected_epoch再返回，没有跨事件loop暴露窗口。父不为该推测放宽split/responder保护。
