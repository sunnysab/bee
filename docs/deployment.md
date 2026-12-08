# 部署两台 Linux 主机

本指南安装 `bee.service` 与 socket 激活的宿主助手，在两台实际主机上建立认证路径并确认业务。需要 Linux、systemd 为 PID 1、`/dev/net/tun`、`CAP_NET_ADMIN`、实际可运行的 `/usr/bin/ip` 和两台同步到约 1 秒的时钟。成员外层 UDP 地址必须可出向；接受直接连接还需对应入向规则或有效网关映射。只开放配置所需 tuple，别把 Bee 业务地址用作未规划的外层 endpoint。[成员连通性](member-connectivity.md)说明 NAT、中继和诊断；[本机隔离教程](two-member-quickstart.md)不代替部署验证。

启用端口映射时，Bee 会验证所选本地 IPv4 地址和接口到网关的实际路由；策略路由使该路径无法验证时，映射会被拒绝或撤销，额外的策略路由本身不一定导致失败。

## 构建与安装

用 Rust 1.99 或更新版本构建，不启用 `test-harness`、`fuzzing` 或 `isolated-kernel-fixture`。在目标发行版构建，或核实目标机 glibc 满足产物依赖的符号版本。将匹配源码的 `scripts/` 与 `packaging/` 随二进制放入已核验的 root 私有发布目录，两者保持相对位置：

```bash
cargo build -p bee-cli --release --locked
sudo install -d -o root -g root -m 0700 /root/bee-release
sudo cp -a scripts packaging /root/bee-release/
sudo chown -R root:root /root/bee-release/scripts /root/bee-release/packaging
sudo install -o root -g root -m 0755 target/release/bee /root/bee-release/bee
sudo bash /root/bee-release/scripts/install-bee.sh /root/bee-release/bee
```

安装脚本检查材料与父链的属主和权限，验证二进制 `--version`，不跟随符号链接；不要直接以 root 执行普通用户工作树的脚本。安装创建 `bee` 非特权服务账户（无额外组、不可登录）、`/usr/local/libexec/bee/bee`、`/usr/local/bin/bee`、三个 systemd 单元和 tmpfiles 规则，并创建 `/run/bee`。`/var/lib/bee` 和 `/etc/bee/member` 为 `bee` 及其主组的 0700 目录；`/etc/bee` 属 root 并允许 `bee` 遍历到成员配置。安装不启动、启用或入网；同名内容不一致时拒绝普通安装。

## 准备并接入两台设备

1. 各自在目标主机以 `bee` 生成身份（`sudo -u bee bee identity create /var/lib/bee/identity`）；通过可信渠道把公钥给管理员。管理员为同一网络签发两份有 `data` 权限的票据，并为两边各生成一份对端 profile，见[身份与入网材料](node-provisioning.md)。例如 A 的 `--bind` 指 A 自己的可绑定地址，`--endpoint` 指 B 的可接入地址，`--bootstrap-public` 和对端票据均指 B；B 对称。两端各放本机 `device.ticket`、对端票据副本和 `network.toml`，都用 `bee` 可读的 0600 普通文件。私钥不离开设备。
2. 仅在 profile 配置 `dht_bootstrap` 时准备发现材料。第一台执行 `sudo -u bee bee member discovery /var/lib/bee/network.toml /var/lib/bee`，产生 `discovery.secret` 和 `discovery.seeds`；其余节点从受保护渠道取得同一 secret，使用同一命令的 `--secret FILE` 导入。种子文件按每台 profile 的受信 bootstrap 生成。默认不公告；profile `announce = true` 或 `join --announce` 表达公告意愿，仍需[可用的公告证据与策略](member-connectivity.md#连通性配置)。
3. 以服务账户生成随包服务要读的成员配置；再以 root 单独生成宿主策略：

   ```bash
   sudo -u bee bee member join --ticket /var/lib/bee/device.ticket \
     --network /var/lib/bee/network.toml \
     --config-output /etc/bee/member/member.toml /var/lib/bee
   sudo bee member host-config --member-config /etc/bee/member/member.toml /etc/bee/host.toml
   ```

   `join` 不启动服务，也不提交治理；若使用受管网络，先确保有健康的治理状态、签名成员、ACL 和地址分配。`host.toml` 仅供宿主助手；监听、bootstrap 与控制配置属于成员 TOML。

   `join` 生成的成员配置**不含 `[management]` 段**：它的 `state_file`、`root`、`epoch`、`realm`（以及承担治理写入时的 `signer_file`）必须由管理员按治理方给出的值手工追加，缺了它 `bee.service` 以 `MANAGEMENT_REQUIRED` 拒绝启动。逐字段说明见[安装流程](apiary-install.md#手工补-management)。`bind` 写接口名（如 `--bind eno1:47822`）而非字面地址，换址后不需要改配置。

   受管网络可在治理节点的管理 socket 上先声明池，再为要自动分配地址的成员授权，最后查看本机地址视图。`PRINCIPAL` 是成员的 principal ID：BLAKE3(`mesh-principal-v1\0` || 成员 Ed25519 公钥)，不是 NodeID；`POOL` 是非零 16 字节池 ID。预先将这两个变量替换为对应的小写十六进制值，`ADMIN` 指配置的管理公钥对应的治理根身份文件：

   ```bash
   ADMIN=/secure/root.identity
   PRINCIPAL=member-principal-id-hex
   POOL=pool-id-hex
   bee admin ipam set-pool --admin-key "$ADMIN" --signer "$ADMIN" --pool "$POOL" --cidr 10.88.0.0/24 --kind member --lease-secs 3600 --wait
   bee admin governance grant-capability --admin-key "$ADMIN" --signer "$ADMIN" --subject "$PRINCIPAL" --mask 4 --scope-network --wait
   bee admin ipam addresses --admin-key "$ADMIN" --json
   ```

   `4` 为 `ALLOCATE_ADDRESSES`，其他位和委派 proof 见 `bee admin governance grant-capability --help`。成员还需有效的 data 成员资格；提交完成不保证地址已物化。管理 socket 不在默认路径时加 `--socket PATH`，授权及撤销细节见[本地管理 API](management-api.md#能力授权与地址池)。

## 启动、检查与停止

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now bee.service
sudo -u bee bee member show
sudo -u bee bee member stats --json
```

`bee.service` 固定读 `/etc/bee/member/member.toml`。`StateDirectory`、`RuntimeDirectory` 和 `LogsDirectory` 分别管理 `/var/lib/bee`、`/run/bee/home` 和 `/var/log/bee`；`/run/bee` 父目录由 tmpfiles 创建为 `bee:bee 0755`。进程日志走 journald；成员以 `bee`、无能力集运行，独立助手按需打开 TUN、地址和路由。宿主助手使用 `/run/bee-host/helper.sock` 的同 UID `SOCK_SEQPACKET` 连接，拒绝不符合隔离与凭据要求的请求。首次启动由 `.first-start` 判定，见[恢复条件](operations.md#只用于未投入使用的首启失败)，不要用初始化绕过缺失状态。

先看 `systemctl status bee.service bee-host.socket` 与 `journalctl -u bee.service -u 'bee-host@*'`；随后用 `ip -d link show bee` 和 `ip route show dev bee` 核对实际接口与路由；再看 `member show` 的 `direct` / `relay via` 及两端计数。最后用已获授权的应用在两端业务地址之间做实际 TCP 或 UDP 往返。单端发送计数、TUN ready 或网关租约都不等同交付。无 `ready` 时按日志排障；`start-limit-hit` 可在消除原因后 `systemctl reset-failed bee.service` 再启动。

维护前执行 `sudo systemctl stop bee.service bee-host.socket` 并确认进程退出。停止超时、强杀或网关失败要核对残留，不删除归属不明的路由、socket 或租约。

## 本机多网络

本机桥从 `/etc/bee/networks.d/` 枚举网络。该目录须为 `root:root 0755`，每个注册文件须为 `root:root 0644`，不能是符号链接。文件只含公开标识和路径，不含密钥：

```toml
instance = "home"
name = "家庭网络"
network = "替换为 64 位小写十六进制网络标识"
member_config = "/etc/bee/member/home/member.toml"
signer_file = "/etc/bee/member/home/admin.key"
```

文件名必须是 `home.toml`；实例名只接受 1–32 个小写字母、数字或连字符，且首字符必须为小写字母或数字。`network` 必须与成员配置中 `ticket_file` 所引用票据的网络标识一致。可选 `enabled = false` 禁止路由该实例；缺省为启用。成员配置和票据必须为桥用户可读的受保护文件。`signer_file` 可省略，但省略时该网络的管理写操作不可用，`apiary.upstreams` 报告 `signer: unavailable`；密钥须由桥用户拥有、不得为符号链接，且不能向组或其他用户开放权限。桥核对密钥公钥与成员配置的 `admin_public_key`，不匹配时报告 signer 不可用。多个网络应分别准备独立的 admin 签名密钥，不要共用同一把，也不要将治理根密钥当作日常 admin 密钥。

`apiary.upstreams` 返回注册条目（包括禁用项）、探测状态及逐项错误。注册表不存在或没有有效条目时 `upstreams` 为空；没有启用实例时其他请求返回 `NO_UPSTREAM`。桥请求可带 `upstreamId`；不带时，只有恰好一个启用实例才能路由，未知或禁用实例不会回退。注册项损坏或重复时先修复错误，桥不会忽略错误后猜测路由。`apiary.health` 也接受 `upstreamId`。注册表可公开读取；只有 root 能修改是其信任边界。升级后的注册步骤见[安装指南](apiary-install.md#升级后注册已有网络)。

多个网络可按[双成员建网教程](two-member-quickstart.md)的 namespace 方式分别运行 `bee member run --mode daemon`，为每个实例配置独立的状态、监听端口和 `/run/bee/<instance>/member.sock`。父目录由 tmpfiles 创建为 `bee:bee 0755`；daemon 创建或核验自己 `bee:bee 0700` 的实例目录，在成功绑定后退出时只删除自己创建的 socket 并尝试移除空目录，不覆盖已有 socket。业务 namespace keeper 和 daemon 必须同父、位于相同的非初始 user namespace 并拥有相同 UID 映射；业务 network namespace 必须与 daemon 自己所在的 network namespace 不同。目前没有多网络 systemd 模板或 keeper 编排层，注册网络的桥不管理 systemd 生命周期；现有 `bee.service` 使用 `RuntimeDirectory=bee/home`。

宿主助手目前只服务一个网络：`bee-host@.service` 的实例是每个连接，不是每个网络；其策略固定一份成员配置和一个 TUN 名，`bee-host.socket` 的 `MaxConnections=1`。因此不能用宿主助手同时运行多个网络。多网络的 systemd 部署需要 keeper 编排层或支持多实例的宿主助手。

注册表不检查网络发布网段是否重叠。不同网络发布相同网段时，路由选择与网络优先级尚未提供，不能把注册成功当作重叠路由可用的保证；GUI 的多网络切换和聚合拓扑也尚未提供。

## 残留 socket 的恢复

daemon 正常退出时只清理自己成功绑定的 socket；被 `SIGKILL` 等方式强制终止后，socket 可能残留，下一次启动会以 `CONTROL_SOCKET_EXISTS` 拒绝覆盖。不要让新进程自动删除它，也不要删除其他实例的目录。

先确认该实例的原 daemon 已退出；用 `pgrep -a -u bee -f 'bee.*(member run|__host-service)'` 查看相关进程，并对仍存疑的 PID 用 `sudo ls -l /proc/<PID>/fd` 检查是否仍打开实例目录或 socket。应结合实例的启动记录及进程身份核对：仅凭一次命令无输出不能证明 socket 无人使用，`/proc` 可见性与权限也可能隐藏进程。无法确认时不要删除；先停止相关服务或请管理员排查。

确认原进程已退出且该路径确为本实例遗留的 Unix socket、不是符号链接后，管理员才可手工删除对应的 `/run/bee/<instance>/member.sock`；若对应的 `admin.sock` 也确认为同一已退出实例的残留，分别删除它。只删除确认过的 socket，不递归删除目录，也不碰其他实例。然后重新启动实例并检查控制 socket。

```bash
# 替换为已确认的实例和残留 socket；确认工作必须先完成。
socket=/run/bee/home/member.sock
sudo test -S "$socket" && ! sudo test -L "$socket" && sudo rm -- "$socket"
```


## 地址变更

变更仅影响本机监听或固定 bootstrap 时，从可信渠道更新 profile 并重写服务使用的配置（或停机后只编辑相应字段，保留 0600 和属主）。`--replace-config` 会重写整份生成配置；有手工添加的设置时先备份并核对差异：

```bash
sudo -u bee bee member join --ticket /var/lib/bee/device.ticket \
  --network /var/lib/bee/network.toml --replace-config \
  --config-output /etc/bee/member/member.toml /var/lib/bee
sudo systemctl restart bee.service
```

旧文件保存在同目录 `member.toml.previous`，已存在则拒绝覆盖备份。域名只在写配置时解析，单独修改 DNS 或 profile 不会更新运行中的 pin。替换不重建身份、发现材料或状态；不要把 `--replace-config` 当成恢复手段。重启后分别确认监听、邻接、路径和应用往返。

## 与 Tailscale 共存

Bee 的真实监听与 bootstrap 选择物理 LAN/WAN 地址时，不让另一个覆盖网络意外将 Bee TUN 当作外层路径。先核对 `ip -4 rule show` 与 `ip -6 rule show`；仅当本机 Tailscale 使用 `0x80000/0xff0000` 标记外层时，生成 `host.toml` 可加 `--coexist-tailscale`。已有配置则停服务后显式编辑 `[[coexist]]`，见[宿主配置](member-daemon.md#宿主-tun-入口)。保护规则的优先级须不冲突且早于相关路由查找。重启检查两族规则与 `tailscale ping`；回滚时移除对应条目并重启，只清理证明确为本实例留下的规则，不刷新规则表。

## 升级与卸载

停 `bee.service` 和 `bee-host.socket`，按[运维指南](operations.md#备份与恢复)备份整套状态。使用相同的可信发布目录执行：

```bash
sudo bash /root/bee-release/scripts/install-bee.sh /root/bee-release/bee --upgrade
```

脚本替换二进制、单元与 `/usr/lib/tmpfiles.d/bee-cli.conf`，并执行 `systemd-tmpfiles --create --prefix=/run/bee`，核对 `/run/bee` 为 `bee:bee 0755`；该步骤只处理运行目录，不改 `/etc/bee` 或持久状态。已有 `.previous` 时拒绝覆盖回滚点，不启动服务。按[迁移步骤](apiary-install.md#升级后注册已有网络)更新旧 socket 路径与注册表。需要回滚时停服务，核实 `.previous` 的版本与现有磁盘格式，恢复二进制、单元和 tmpfiles 后运行 `systemctl daemon-reload`，再启动并逐层验证；切换二进制不会回退序号、授权或撤销，不保证旧二进制能读新格式。不可用旧快照盲目回滚上网。

卸载用 `sudo bash /root/bee-release/scripts/uninstall-bee.sh`。它停止并移除单元、tmpfiles 与二进制、对应 `.previous` 和包装脚本；保留 `/etc/bee`、`/var/lib/bee` 与账户。只有显式 `--remove-account` 且持久配置、状态和运行目录符合脚本的空置检查才删除账户。无运行中 systemd 时必须自行核对残留进程；意外文件类型或不安全权限应先查明，不强制删除。
