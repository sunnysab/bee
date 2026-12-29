# 安全策略

## 报告漏洞

请发邮件至 [i@sunnysab.cn](mailto:i@sunnysab.cn)。如果仓库的 Security 页面显示 `Report a vulnerability`，也可以使用该私密入口。不要在公开 issue、讨论或 PR 中披露未修复漏洞。

请说明 `bee version --verbose` 显示的版本、操作系统、复现条件、影响和已知缓解方式。提交前删去日志、配置中的真实身份材料、票据和凭据，使用最小示例说明问题。

## 支持范围

安全修复发布到当前 0.4.x 系列。更早版本不再接收修复；升级路径见 [CHANGELOG.md](CHANGELOG.md) 和[打包说明](packaging/README.md)。

## 部署边界

Bee 的身份、票据、治理密钥和状态文件由本机权限和部署配置保护。部署方须按[节点签发](docs/node-provisioning.md)和[两台 Linux 主机（host 模式）](docs/two-member-quickstart.md#两台-linux-主机host-模式)配置账户、文件权限、防火墙和隔离环境，并限制对管理 socket 和 `bee` 组的访问。Apiary 不另设账户或组。`bee` 组成员可读取专用管理密钥，只应加入受信任的管理员。
