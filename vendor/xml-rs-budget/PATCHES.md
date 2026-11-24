# xml-rs 本地修改

源码来自 [xml-rs 0.8.29](https://static.crates.io/crates/xml-rs/xml-rs-0.8.29.crate)，保留 MIT 许可。原发布包的 SHA-256 为 `e450f9b2ed1dff33c94c12589a87338689467b9c4f5d8a5710bd09a847d2c8a7`。

[igd-next](../igd-next/PATCHES.md) 用该副本在构建 XML 树前检查资源上限。每个 reader 对自定义实体替换按解码后的 UTF-8 字节累计计费，包含 DTD 参数实体和嵌套替换。普通属性和命名空间声明在交付前均检查解码后的长度。预算不是进程 RSS 上限。

升级时检查实体累计开销、属性和命名空间长度，以及正常转义和 UTF-16 输入。
