# Bee 使用手册

新设备先在本地生成身份，由管理员签发成员票据。配置同一 Mesh 网络的可达入口后，用成员命令启动接口，再检查邻居和业务路径。

1. [身份与成员票据](node-provisioning.md)：创建网络、生成设备身份、签发和撤销票据。
2. [启动与控制成员](member-daemon.md)：选择普通宿主或隔离环境，配置业务接口并查询状态。
3. [发现、直连与中继](member-connectivity.md)：配置 bootstrap、可选 STUN、端口映射和 DHT，判断连接实际走哪条路径。
4. [运行与备份](operations.md)：管理持久状态、许可和停止流程。
5. [重新入网](member-rejoin.md)：原身份的持久状态无法恢复时，使用新身份重新加入。

需要访问指定服务但不授予正式成员资格时，阅读[访客运行说明](guest-runtime.md)。维护代码时，从[开发与测试](development.md)进入；包格式和认证规则见[协议](protocol.md)。
