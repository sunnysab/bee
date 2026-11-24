# Bee Mesh

Bee 是一个用 Rust 实现的实验性 Mesh 网络。Linux 成员通过本机 TUN 接入，使用自己的密钥和管理员签发的票据加入网络。节点优先使用已认证的 UDP 直连；直连不可用时，可以经获授权的私有中继转发。中继不能解密端到端业务数据。

Bee 面向受控网络，不适合用作生产 VPN 或公网中继。直连取决于两端的网络条件；即使完成打洞探测，也仍需完成身份认证和路径安装。

## 构建与试用

需要 Linux 和 Rust 1.99 或更新版本。从仓库根目录执行：

```bash
cargo build -p mesh-lab --locked
target/debug/mesh-lab --help
target/debug/mesh-lab direct
```

`direct` 在本机 loopback 上运行，不创建 TUN 接口或修改路由。要连接多台机器，先[创建设备身份并签发票据](docs/node-provisioning.md)，再按[成员配置和启动说明](docs/member-daemon.md)接入。宿主 TUN 会修改本机接口及相关路由，请先阅读该说明中的权限要求。

## 文档

- [使用与运维](docs/README.md)：身份、成员接入、连通性、备份和恢复。
- [协议](docs/protocol.md)：包格式、认证和路径，适合开发者阅读。
- [开发与测试](docs/development.md)：代码结构、检查命令和集成测试。

## 许可

自有代码采用 [GPL-3.0-only](LICENSE)。`vendor/` 中的第三方代码保留原许可证和版权声明。
