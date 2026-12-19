# Apiary 平台边界

Apiary 桌面端直接读取本机网络注册表并连接 Bee 成员/admin socket；socket 和注册表见[安装指南](apiary-install.md)。Android 界面及构建步骤见[开发与测试](development.md)。图形界面本身不证明远端成员或业务路径可用。

`crates/bee-platform/src/platform.rs` 定义设备接入、地址与路由物化、外层 socket 初始化和平台能力报告。`AddressPlan` 包含完整版本的地址与路由，`Applied` 同时携带版本和设备代次；两者均匹配才表示该设备已应用目标版本。`Attached` 接管调用方提供的非阻塞文件描述符，不创建或配置设备。

Linux 成员服务使用 Linux TUN 和主机网络设施；host 模式直接在当前 network namespace 运行，userspace 模式不创建 TUN。Android 平台接口可接管已有设备描述符，应用进程不具备原始 socket 和内核转发能力；接口定义本身不表示桌面成员服务已在 Android 上可用。
