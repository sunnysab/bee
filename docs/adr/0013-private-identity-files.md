# ADR-0013：显式持久身份文件与真实进程恢复

状态：M5私有Lab采用；不代表生产密钥托管或公网许可。

## 问题与决定

只把同一Identity对象移给新Node不能证明跨进程恢复。宿主显式创建/加载私有身份；加载失败、文件丢失或损坏时不自动生成替代身份，不恢复业务Session/Counter/Hop/Label。原Identity.generate、Noise握手、KDF与DATA ABI不变。

身份文件MKI1固定132字节：魔数4B、Ed25519 seed32B、Noise static private32B、对应public32B、SHA256 32B。checksum域为`mesh-private-identity-v1\0`，覆盖前100B；加载再通过现有Snow DH resolver验证public确实由private生成。checksum用于检测损坏，不是加密或抵抗有文件重写权的攻击者。Core仅向调用方保护的流写入/读取，密钥暂存使用Zeroizing，不输出私钥字段或其诊断。不能把文件、其hash或内容写入日志。

Linux宿主create只用create_new，0600/O_NOFOLLOW/O_CLOEXEC、regular-file/当前UID/非共享权限检查、锁保护初始化，再sync文件与父目录。load只打开已有文件，同样检查权限/锁/长度，不覆盖或自动补文件。父目录必须由可信宿主拥有。M5 Node随后仍须取得同一NetworkID/NodeID绑定的独占sequence journal和.authorization配对状态锁，才能发布任何带持久身份的控制消息。

## 拒绝方案与边界

不采用每次生成新身份：会掩盖重启后的授权/序号问题；不把私钥经环境变量、stdout或JSON交换；不持久化会重置nonce上下文的业务密钥与Counter。身份只以受限文件交给进程，公开证据仅记录NodeID、PID、sequence、Epoch是否变化及测试结果。

权限保护并非加密静态文件，也不防同UID恶意进程、管理员篡改/回滚或同时删除全部状态。生产加密托管、备份恢复和外部PKI另行验收，不能从本Lab通过外推。

## 验证口径

真实进程测试使用两个独立子进程、实际Instant/SystemTime及loopback UDP，固定10轮SIGKILL发送进程后重新exec同一身份/journal；每轮自动Cookie/Noise/Gossip/Path后真实交付，PID不同、出站record sequence增加、E2E Epoch不同。接收进程另做持久撤销后的SIGKILL/reexec，旧Subject票据的本地及网络准入均拒绝；所有owned子进程有deadline并kill/wait回收。

该测试不是NAT/Relay进程故障、物理主机故障、生产吞吐或公网验收；不能替代缺授权inventory的三物理机Gate。
