# 安全策略

## 报告漏洞

不要在公开 issue、讨论或 PR 中披露未修复漏洞。请通过 GitHub 仓库的私密漏洞报告提交：进入 `sunnysab/bee` 仓库的 Security → Report a vulnerability。报告请包含受影响版本、复现条件、影响和已知缓解方式；不要附带真实用户私钥、身份文件或生产凭据。

## 支持范围

安全修复发布到当前 0.4.x 系列。更早版本不再接收修复；升级路径见 [CHANGELOG.md](CHANGELOG.md) 和[打包说明](packaging/README.md)。

## 部署边界

Bee 的身份、票据、治理密钥和状态文件由本机权限和部署配置保护。部署方须按[节点签发](docs/node-provisioning.md)和[两台 Linux 主机（host 模式）](docs/two-member-quickstart.md#两台-linux-主机host-模式)配置账户、文件权限、防火墙和隔离环境，并限制对管理 socket 和 apiary 组的访问。
