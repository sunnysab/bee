# 变更记录

本文件记录面向用户的变更，格式参考 [Keep a Changelog](https://keepachangelog.com/zh-CN/1.1.0/)。更早的打包记录见 [packaging/debian/changelog](packaging/debian/changelog)。

## [0.5.0](https://github.com/sunnysab/bee/releases/tag/v0.5.0) - 2026-12-22

### 变更

- 本地管理 RPC 与成员控制切换为 v2 Protobuf 有界帧协议，CLI 的 JSON 输出保持不变；Apiary 控制 IPC 改用二进制 Protobuf，前端与桌面外壳须同步升级。直接读写本地 socket 或命名管道的工具须与守护进程同步升级，见[管理 API](docs/management-api.md#连接与消息)。构建主机需要安装 `protoc`。
- 新增跨网加密流量中继。经双方网络批准并持有有效凭据后，可通过已认证的对等网络转发成员加密流量；支持到期、撤销和逐链路流量计数，见[跨网互联](docs/peering.md)。
- Windows 成员支持服务模式，提供 `bee service install/uninstall/start/stop/status/run` 和实例选择，并持久保存适配器编号。安装程序升级前停止指向当前安装目录的服务，替换后恢复；卸载时移除这些服务，见[成员守护进程](docs/member-daemon.md#windows-前台成员)。
- Linux UDP 数据面使用 UDP_SEGMENT/GSO 批量发送并接收 GRO 段，复用已选出口并在 GSO 预检失败时回退逐包发送；加密与分片帧按预留帧头原地构造，TUN 批次固定发送 CPU 以保持队列顺序。
- 配置、成员状态、事件和管理记录改为类型化结构，保持现有 RPC 与 CLI 输出。

### 修复

- 修正 Windows 成员在管理快照暂时不确定时退出的问题。私有目录 ACL 不再拒绝保留 `WRITE_DAC` 或 `WRITE_OWNER` 的管理员与 SYSTEM 条目，普通用户仍受限制。
- 修正管理写入进行中丢失 latch 证据的问题。
- Android 拒绝的 TUN 描述符不再泄漏；含 NUL 的路径保留无效路径错误分类。

## [0.4.1](https://github.com/sunnysab/bee/releases/tag/v0.4.1) - 2026-12-20

### 变更

- Linux 同时运行多个网络时，可在 `[peering_routing]` 中为各实例分配独立路由表。已有主表非默认路由优先，配置示例见[多网络与共存](docs/two-member-quickstart.md#多网络与共存)。升级前检查表号、优先级和已有 VPN 的规则是否冲突。
- 本机普通用户可连接成员控制入口读取公开状态。连接管理入口不代表已获管理权限，管理读写仍需签名与授权。升级前请确认主机上的账户信任边界。
- 默认构建包含本地遥测。自定义构建关闭默认 feature 时，如需计数和采样请显式启用 `telemetry`。`otel` 会启用它。
- 可选 Linux 内核模块支持通过 Generic Netlink 别名按需加载。能否加载取决于内核配置、模块安装及签名策略，见[内核模块说明](kernel-dco/README.md)。
- Bee 与 Apiary 独立发版。此版本号仅用于 Bee 库与 CLI，不表示存在同版本的桌面安装包。

### 修复

- 修正 Linux 跨网回退路由的优先级和内核端点在管理视图短暂不可用时的处理。
- CLI 遇到非 UTF-8 参数时不再在参数解析前崩溃。安装包分别报告文件更新和成员服务重启结果。

## [0.4.0]

### 变更

- 更新成员与桌面管理端版本。
- 安装分域 DNS 服务模板，并在升级时自动重启运行中的成员实例。

## 版本号

Bee 的版本以根 `Cargo.toml` 的 `[workspace.package].version` 为准。各平台安装包见 [GitHub Releases](https://github.com/sunnysab/bee/releases)。
