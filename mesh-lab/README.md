# mesh-lab（R1）

对应 `../mesh_network_technical_design_v0.1.md` §14 的 **R1：IPv4/IPv6 打洞与双栈基准**。

**当前状态（2026-10-17）：**

- ✅ **真实网络打洞成功**（两台真实 ISP NAT 后机器，双向 round 0/1）—— 见 `e1-real/data/findings.md` §2。
- ✅ 两机 NAT 均为 **EIM/cone + 端口保留**（同一 socket 对 4 个 STUN 服务器映射一致）。
- ✅ 复现了设计文档 §15.1「IPv6 有 GUA 但完全不可达」用例（真实主机）。
- ⛔ **EasyTier 真实网络组网失败**：缺公网 bootstrap，且两机均无入站端口映射（§7.2 连通性下限）。
- ⚠️ 模拟 netns 拓扑：已验证可打洞（`harness/reference-punch.py` round 0），但 EasyTier 在其中仍失败，原因未定位。
- ✅ **E1 三节点真实组网成功**：dockers 经 UPnP 成为公网 bootstrap，A↔B 达成**直连**（EasyTier `p2p`/path_len=1，但收敛到 **TCP** 隧道）。
- ✅ **Tailscale 臂（干净同源）**：4 个在线 peer 全部 direct；`re` 是**双层 NAT**（win10 QEMU VM + 企业防火墙）仍直连 60ms。
- ✅ **首次拿到 §15.2 恢复性数据**：NAT 外网端口随 socket 重绑变化，peer 恢复能力差异极大（详见 `e1-real/data/nat-port-volatility-*.md`）。
- ⚠️ **两臂必须分时运行**：Tailscale 会把 EasyTier 的 overlay 地址当成对端端点（已实测）。
- ⛔ **E1 三臂对照尚未完成**，`../research/decision-template.md` §3 打洞行仍空白。

---

## 目录

**先读这两份：**
- **`EXPERIMENT-SUMMARY-2026-10-17.md`** —— R1 实验概要（E1/E2/E3 结论、证据分级、
  各候选该吸收什么、自研路线输入、R2 优先级）
- **`data/LESSONS-2026-10-17.md`** —— 跨网络经验与 8 类已修错误


```
mesh-lab/
  README.md                         本文件
  baseline/capture-tailscale.sh     厂商中立的连通性采集器（Tailscale 臂，真实网络）
  harness/nat-topology.sh           两端 NAT 拓扑（netns + iptables；NAT_MODE=static|masq）
  harness/stun-server.py            最小 RFC5389 STUN（无第三方依赖）
  harness/natpmp-server.py          最小 RFC 6886 NAT-PMP responder
  harness/reference-punch.py        ★ 参考打洞实现 + 拓扑自检（真实网络 round 0 成功）
  e1-real/data/findings.md          ★ 真实网络 E1 主记录（三节点 + 直连证据）
  e1-real/data/tailscale-arm-*.md   ★ Tailscale 干净同源臂
  e1-real/data/nat-port-volatility-*.md  ★ NAT 端口漂移与恢复时间（§15.2）
  e1-real/data/bootstrap-dockers.json    dockers UPnP bootstrap 方法与验证
  e1-real/data/coldstart-*.json          冷启动路径升级数据
  bin/easytier-linux-x86_64/        EasyTier v2.6.4 官方预编译
  data/tailscale-e1-first-sample.jsonl   Tailscale 臂首次采样
  data/E1-methodology-findings.md       首轮实验台建模缺陷与修法（重要）
```

## 实验台操作要点（已踩坑）

- 长驻进程必须用 `sudo systemd-run --unit=<name> --collect ip netns exec <ns> <cmd>` 启动；用普通 `&` 会被工具调用结束时的进程组清理杀掉。
- EasyTier `--stun-servers` 只接受裸 `host:port`，**不接受 `udp://` 前缀**。
- 判定 NAT 类型需要 ≥2 个 STUN 服务器；单服务器时显示 `Unknown`。
- 拓扑 `up`/`down`：`sudo NAT_BEHAVIOR=eim ./harness/nat-topology.sh up`。
- **不要缩短 `nf_conntrack_udp_timeout`**（改成 1s 会让 NAT 映射秒级失效、打洞必失败）；`nat-topology.sh` 已锁为默认 30s/120s。
- 打洞测试脚本**必须让双方使用不同本地端口**；双方同端口会造成 conntrack 元组歧义。
- 已知缺陷（阻塞 E1）：高频双向对打下 MASQUERADE 会改写源端口，使 PortRestricted 语义被"加强"，真实环境本应成功。修法见 `data/E1-methodology-findings.md` §6.7。

## 采集器

`baseline/capture-tailscale.sh [peer ...]` —— 不传 peer 则采集所有在线 peer。

输出每行一个 JSON，字段按设计文档 §15.2「所有实验统一记录」的连通性口径：

| 字段 | 含义 |
|---|---|
| `path_sequence[]` | 每次 pong 的 `{addr, path, rtt_ms, direct}`，保留 DERP→直连升级的全过程 |
| `first_any_path_ms` | 首次任何路径可用（含 DERP） |
| `first_direct_ms` / `first_direct_addr` | 首次直连——**这是 E1 的核心指标** |
| `direct_rate` | 本次采样中直连 pong 占比 |
| `host{}` | 本机 NAT 事实：`udp / ipv4 / ipv6 / os_has_ipv6 / mapping_varies_by_dest_ip / {upnp,pmp,pcp} / preferred_derp / global_v4` |

`host` 块来自 `tailscale netcheck --format=json`，与 §4.1「候选收集」的观测维度对齐。

## 首次采样发现（2026-10-17，见 `data/tailscale-e1-first-sample.jsonl`）

| peer | 直连 | RTT | 备注 |
|---|---|---|---|
| archlinux30 | ✅ | 58ms | |
| work | ✅ | 9ms | 同省，低延迟 |
| re | ✅ | 61ms | 首次交互曾 `via DERP(hkg) in 2.592s`，随后升级直连 |

本机 netcheck：`UDP=true, IPv4=yes, IPv6=no(但 OS 支持), MappingVariesByDestIP=false, UPnP/PMP/PCP=false, GlobalV4=115.195.111.147`。

**四个对设计文档有价值的事实**：

1. **DERP→直连升级被完整观测到**（`re`）：首包 2592ms 走香港 DERP，次包 61ms 直连。这正是 §15.2 要求分别记录的「首次任何路径可用时间」与「首次直连时间」——两者相差 42×。
2. **`IPv6: no, but OS has support`**：本机有 `240e:` GUA（`eno1`），但 netcheck 测不到 IPv6。**这是 §15.1「IPv6 有地址但防火墙拦截」场景的真实样本**，直接支撑草案「不能把有地址等同于能通」。
3. **本机已启用 Tailscale peer relay**（`RelayServerPort: 40000`），可作 §15.1「无公网 Relay R」的现成测试节点。
4. **`upnp/pmp/pcp` 全为 false**：§4.1 候选来源中「端口映射」这一路在本环境不可用，E1 的对照必须在此约束下解读。

## E1 尚未完成的部分（为什么不能就此下结论）

| 缺口 | 影响 |
|---|---|
| **本机 `MappingVariesByDestIP=false`**（Easy NAT） | 难以直观体现 EasyTier 端口预测 + 生日伪装的收益。E1 的关键变量（CTA 困难 NAT）**当前环境不具备** |
| 仅有 Tailscale 一个臂 | 无对照，无法计算「相对直连率」 |
| EasyTier / VNT / iroh 未安装 | 三个臂均缺 |
| 未固定 commit / 未记录拓扑 | 违反 §15.2「同一两台机器、同一时间、同一网络环境」的可复现要求 |
| `docker` 在非交互 shell 下权限不足 | 用 Docker 造 CTA 命名空间受限，需 sudo 或加入 docker 组 |

## 真实网络场地（比模拟拓扑更可信）

| 角色 | 主机 | 公网 IPv4 | 访问方式 |
|---|---|---|---|
| A | 本机 `workstation` | 115.195.111.147 | 本机 |
| B | `archlinux30` | 219.218.158.30 | `ssh sab@100.111.170.110`（fish；`sudo -n` 可用） |

打洞参考实现：`python3 harness/reference-punch.py --stun stun.l.google.com:19302 --peer <对端公网IP> --mine /tmp/mine.json --peer-file /tmp/peer.json`

注意：`ssh host 'python3 -' < script.py` 会失败（stdin 被占用），须先 `scp` 脚本。

## 下一步（按依赖顺序）

1. **取得一个公网可达的 bootstrap**（阻塞 E1 的关键）：一台公网 VPS，或使本机获得入站端口映射。没有它，真实网络的 EasyTier 三节点组网无法成立（`e1-real/data/findings.md` §4）。
2. **定位 EasyTier 在模拟拓扑失败的原因**：已排除 portmapping（NAT-PMP responder 收到 0 包），需换方向；参考 `data/E1-methodology-findings.md` §2。
3. **E1-EasyTier 真实网络复测**：拿到 bootstrap 后与 `harness/reference-punch.py` 同源对比。
4. **VNT 臂**：二进制待获取。
5. 三臂同源就绪后，才填 `../research/decision-template.md` §3 矩阵的打洞成功率行。
