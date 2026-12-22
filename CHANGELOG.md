# 变更记录

本文件记录面向用户的变更，格式参考 [Keep a Changelog](https://keepachangelog.com/zh-CN/1.1.0/)。更早的打包记录见 [packaging/debian/changelog](packaging/debian/changelog)。

## 未发布

### 变更

- 本地管理 RPC 与成员控制切换为 v2 Protobuf 有界帧协议，CLI 的 JSON 输出保持不变；Apiary 控制 IPC 改用二进制 Protobuf，前端与桌面外壳须同步升级。直接读写本地 socket 或命名管道的工具须与守护进程同步升级，见[管理 API](docs/management-api.md#连接与消息)。构建主机需要安装 `protoc`。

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
