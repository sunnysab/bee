# 路径所有权与 UDP 重绑定

地址是运输状态，而不是成员身份。一个经认证的成员可以同时有不同地址族、socket 和下一跳，但每个真实 tuple 独立证明，PathManager 不能从可用源地址推导出新的授权。

**决定。** Packet Owner 是路径与代次的唯一发布者。针对陌生 tuple，收到正确 Hop MAC 后仅做只读 Replay 预检，消耗独立的有界候选额度，复用原 socket 发签名挑战。匹配的答复、当前租约、授权与真实 socket/generation 都仍有效时，才原子发布新 tuple；原 E2E Epoch、Counter 与标签不因换址重置。PathManager 负责已认证路径的安装与选择，不能自己认可候选或覆盖 socket。

**取舍。** 直接按合法 MAC 换地址省一次往返，但复制或乱序帧可触发错误切换，且不能证明新 tuple 的反向可达。把 tuple 加进 Noise KDF 则会把运输变化变成身份变化，需要重握手并破坏多路径共享。现有方式宁可多一次有界确认，也不消耗正常入站 replay 窗口；不能保证 NAT 换址不丢业务。

状态与认证顺序见[协议行为](../protocol.md#邻接候选与重绑定)。
