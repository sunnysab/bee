# IGD XML 预检的本地修订

本目录基于 xml-rs 0.8.29，来源为 https://static.crates.io/crates/xml-rs/xml-rs-0.8.29.crate 。原归档 SHA-256 为 `e450f9b2ed1dff33c94c12589a87338689467b9c4f5d8a5710bd09a847d2c8a7`，保留 MIT LICENSE。

仅 IGD 直接依赖此副本，用于构树前的资源预检；xmltree 仍依赖注册表版本。未增加依赖或公共配置字段。新增的累计限制收窄了本地副本现有 `max_entity_expansion_length` 的行为：每个 reader 初始化一次剩余额度，所有自定义实体替换（含 DTD 参数实体）在追加到属性或提交 lexer 重解析之前，按替换字符串 UTF-8 字节数扣费；不足立即返回原 EntityTooBig。嵌套替换重复计费，标准 XML 转义和数字引用保持原行为。

该副本还在属性值交付给普通属性或 namespace 回调之前，按解码后的 UTF-8 字节复验 `max_attribute_length`。原版只在部分普通字符写入前检查，引用追加后立即闭合引号可绕过上限；因此只靠 IGD 事后检查普通 attributes 不足以约束 xmlns。512KiB 实体 URI 被128属性复用的525639B输入，在补此检查前首事件可交付、峰值请求分配69287722B；补后在交付前拒绝、峰值1639575B。单纯的最终 Err 不能代替这项事件前验证。

修订逻辑文件为 `src/reader/parser.rs`、`src/reader/parser/inside_reference.rs`、`src/reader/config.rs` 和 `src/reader/parser/inside_doctype.rs`；Cargo.toml 仅增加独立 workspace 声明。所有 `.rs` 使用项目的 `cargo fmt --all` 格式化，因为该命令也遍历 path 依赖；将同一工具应用到原归档控制副本后，除上述四文件外逐字节一致，LICENSE/README仍与归档一致。这一格式规范化没有增加 lint allow 或更改上游风格 API。升级时应重新核验累计属性展开、命名空间首事件前的分配、文本/标记展开、小实体和 UTF-16 正控。

该限制不是精确 RSS 上限。IGD 还执行响应长度、单事件长度、累计解码数据、节点权重、命名空间复制与深度检查。继承第2轮独立静态审查已限定接受，[运行证据](../../docs/evidence/post-audit/025-upnp-xml-entity-budget/README.md)记录红绿回归、分配测量、完整回归和有限ASan；不能据此宣称 Connectivity 验收通过。
