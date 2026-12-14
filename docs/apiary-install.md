# 安装 Apiary 桌面管理端

Apiary 是 Bee 的图形管理端。桌面进程通过本机 `/run/apiary/apiary.sock` 连接管理桥；桥按注册项访问对应成员的控制 socket 和管理 socket，不在界面进程中运行成员。桥不生成管理密钥，也不管理成员进程的生命周期。

## 前提

准备运行中的本机成员、管理桥及桌面程序。成员的 `admin_socket` 与 `admin_public_key` 必须成对配置；管理密钥由桥运行用户读取，并须满足文件属主及权限要求。管理密钥对应的身份还需要治理授权，详见[管理 API](management-api.md)。成员本身按[部署指南](deployment.md)配置。

在使用 systemd 的 Linux 桌面上，随桥提供的 socket 单元监听 `/run/apiary/apiary.sock`。登录用户需要 `apiary` 组访问权限；管理员可执行：

```bash
sudo usermod -aG apiary "$USER"
sudo systemctl enable --now bee-apiary.socket
```

重新登录后组关系生效。桥服务用户需要能够访问成员 socket 和签名密钥；确认 GUI 用户被授予此访问权限后再加入组。

## 注册网络

桥从 `/etc/bee/networks.d/*.toml` 读取本机网络。目录为 `root:root 0755`，注册文件为 `root:root 0644` 且不能是符号链接。示例文件 `/etc/bee/networks.d/home.toml`：

```toml
instance = "home"
name = "家庭网络"
network = "替换为 12 位小写十六进制网络标识"
member_config = "/etc/bee/member/home/member.toml"
signer_file = "/etc/bee/member/home/admin.key"
```

`network` 须匹配成员票据的网络标识。`signer_file` 可省略；省略时需要签名的操作不可用。注册项的路径必须与实际部署一致，密钥由桥用户所有、不能向组或其他用户开放。桥核对密钥与成员配置的管理公钥。

## 验证

启动成员并确保桥 socket 已启用后，以有权限的桌面用户运行 `apiary`。可用 `apiary.upstreams` 查看注册项及错误；注册表为空时没有可用上游，多个上游启用时请求须指定 `upstreamId`。成员 socket 不可达时检查运行 UID、socket 路径和目录权限；签名不可用时核对密钥路径、权限、公钥和治理授权。桥的协议与方法白名单见[桥说明](../crates/bee-apiary-bridge/README.md)。

## 升级后注册已有网络

按上面的注册格式为实际运行的成员创建注册项，并核对其 NetworkID、socket 和签名密钥。注册本身不启动成员。
