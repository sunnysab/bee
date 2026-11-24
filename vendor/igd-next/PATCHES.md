# igd-next 本地修改

源码来自 [igd-next 0.18.0](https://github.com/dariusc93/rust-igd)，保留 MIT 许可和上游版权声明。

- `GatewayBinding` 可限定本机 IPv4、接口和网关，SSDP 和 HTTP 复用该绑定。Native 调用方可以注入受控 I/O、事务作用域和来源标签；缺少所需传输时不回退到默认网络路径。
- 有界 SOAP 解码接口供宿主复核映射；HTTP 读取按片释放已计入上限的缓冲。XML 预检限制累计实体替换、解码数据、节点、深度与命名空间复制。
- 固定的解析入口供模糊测试调用，实际解析器不复制。

升级时核对绑定、受控 I/O、HTTP 分片和 XML 预算。宿主规则见 [UPnP 事务](../../docs/adr/native-upnp-transactions.md)。
