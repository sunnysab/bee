# mainline 本地修改

源码来自 [mainline 8.0.1](https://github.com/pubky/mainline) 的 crates.io 发布包，保留 MIT 许可。原发布包的 SHA-256 为 `43e632c9dd114af78fdccb1169f01b89ccc10590df11e55f07cc56c857537de6`。

- `client_only` 不提供入站 DHT 服务；查询、缓存、传输和 actor 队列采用有界资源。
- 宿主可注入受控数据报 I/O、目的地址过滤和逐次请求许可。PUT 有独立的可撤销许可，不能用普通查询许可代替。已发的请求和远端记录不能由本地撤销追回。
- 查询可取消，停止后不受理新工作；关闭流程完成前处理已受理消息。KRPC 解码器提供测试入口，使用同一解析实现。

有关宿主如何使用该库，见 [DHT 发现](../../docs/adr/public-dht-discovery.md)。
