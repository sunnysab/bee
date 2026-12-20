# 变更记录

本文件记录面向用户的变更，格式参考 [Keep a Changelog](https://keepachangelog.com/zh-CN/1.1.0/)。更早的打包记录见 [packaging/debian/changelog](packaging/debian/changelog)。

## [0.4.0] - 2026-12-19

### 变更

- 更新成员与桌面管理端版本。
- 安装分域 DNS 服务模板，并在升级时自动重启运行中的成员实例。

## 版本号

版本号以根 `Cargo.toml` 的 `[workspace.package].version` 为准，发布检查由 `scripts/check.sh` 执行。
