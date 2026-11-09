# igd-next 补丁说明

## 增量：受控数据报的可选来源标签

`Datagram::mapping_scope` 和 `Factory::datagram_scoped` 提供 factory 私域内稳定的本地 provenance 标签；标签不是秘密、权限或 wire 内容。默认 getter 返回 `None`，默认 scoped 构造忽略标签并委托旧方法，不提供来源校验，也不是安全 fallback。需要保留标签的包装器必须同时转发 scoped 构造和 getter。Native 必须自行覆写并核验，不可仅凭标签授权。

本增量仅为 SDK plumbing。父代理已执行 IGD all-feature 55 单元与 3 文档、SDK 98 单元通过，另 2 SDK ignored 未执行；SDK/IGD Clippy、最小 feature、Windows GNU SDK 编译及 workspace 构建/Clippy 通过，独立源码审查限定本 SDK plumbing 为 ACCEPT，不关闭 Native FD 草案的 BLOCK。未开放 Native，未证明真实网关清理，也不把 SDK 编译当 Windows App/runtime 通过。UPnP 来源处理后续审查，取消时 provisional lease 残留未解决。

本目录是 crates.io 上 `igd-next 0.18.0` 的 vendored 副本，包含下述绑定补丁及后续增量。

## 增量：UPnP mapping scope 接线（第一切片）

`RequestGuard` 新增 `http_scope: Option<u64>` 与 `with_http_scope` / `http_scope()`（均 `cfg(aio_tokio)`），
默认 `None`，`Clone` 保留；`io`、`purpose`、`check` 行为不变。`Factory` 新增
`http_mapping_scope(&self, binding, expected_external: Option<u16>) -> io::Result<Option<u64>>`，默认
`Err(Unsupported)`；`Factory::http` 末尾新增 `scope: Option<u64>` 参数，默认实现仍返回 `Unsupported`，
不静默回退。`controlled_request` 把 `guard.http_scope()` 透传给 factory；描述与 SCPD 两个发现 GET
显式传 `None`，不把未来映射 scope 带到发现请求上。`send_async_guarded` 在 guard 设了 scope 却没有
factory 时直接返回 `RequestError::IoError(Unsupported)`，不回落到默认 HTTP 传输；无 scope 且无
factory 的旧路径不变。Cleanup action 白名单与 HTTP target/请求形状校验
不变。

边界：scope 只是“哪一个映射尝试”的回传标签，不是授权，也不代表 host 已接受该请求。三态不可混用——
`Ok(Some)` 才允许受控 POST，`Ok(None)` 仅表示“实现支持 scope 但指定历史锚点不存在”（`expected_external
= None` 时不得返回），`Err`（含默认 `Unsupported`）不得被读成“没有锚点”。`Factory::http` 自身仍须核验
permit、binding、设备、namespace、字节与 deadline，本 SDK 不代做。

本切片只做接口与透传：新增纯内存单测覆盖 guard 的 `Clone`/purpose/io/scope、POST 透传 scope、发现 GET
传 `None`、默认 scope 与默认 HTTP 均为 `Unsupported`，以及有 scope 无 factory 时用非法 URL 证明默认
fallback 之前即失败（`http_scope_without_factory_is_rejected_before_fallback`）。
未接入 Native HostPermit，未实现逐 action 校验、计费、设备/namespace 固定、含 connect 的 deadline 与
归属证明，因此 NativeUPnP 仍不可标为可用；也未证明真实网关的创建、续租或清理。

## 来源与许可

- 上游：`igd-next 0.18.0`（作者 Darius C、Simon Bernier St-Pierre），
  <https://github.com/dariusc93/rust-igd>，许可证 MIT。
- 补丁未提交上游、未开 PR，仅本仓库内部使用；升级到上游新版本时必须重新评估（见文末）。
- 除下列文件外，其余源码、示例和清单保持 0.18.0 原样。

## 补丁内容：可选的可信 IPv4 绑定

动机：某些场景下必须证明 UPnP 控制报文确实经由某个本机地址、某块网卡发往某台网关，
而不是被同链路上的另一台设备应答（或伪造 SSDP 应答后把客户端引到别的 host）。

新增的唯一公开类型：

```rust
pub struct GatewayBinding {
    pub local_addr: Ipv4Addr,   // 请求必须从该地址发出（显式允许 loopback，便于 fixture）
    pub gateway_addr: Ipv4Addr, // 唯一可信的网关地址
    pub interface: String,      // 绑定到的网络设备名，如 eth0
}
```

行为约定：

- `SearchOptions::gateway_binding: Option<GatewayBinding>`，默认 `None`。默认路径与上游完全一致，
  没有任何额外校验、绑定或行为变化。
- 设置后：
  - `M-SEARCH` 发往原配置的 `broadcast_address`（默认 SSDP 组播地址），不改写为网关单播；
  - UDP socket 绑定到 `local_addr`，并用 `SO_BINDTODEVICE` 固定在 `interface` 上；
  - SSDP 应答必须来自 `gateway_addr`，`LOCATION` / 设备 URL / SCPD URL 也只允许指向
    `gateway_addr`（此时 `allowed_gateway_ips` 不生效，不能扩大信任范围）；
  - 设备描述 GET、SCPD GET、SOAP POST 都通过同一个本地地址 + 设备发出；
  - `Gateway::gateway_binding` 保存同一上下文，每次 SOAP 请求都会重新解析 target 并要求其 IP
    仍等于 `gateway_addr`（`Gateway::addr` / `control_url` 是公开字段，被改写也不会越界）。
- 只支持 Linux + IPv4。其它平台、`SearchOptions::ipv6()` 搜索、IPv6 防火墙搜索、同步
  （`io_sync`）搜索都无法传播该绑定，会在任何 I/O 之前返回错误，绝不静默忽略。
- 绑定后的网关不再提供 IPv6 防火墙句柄（`Gateway::ipv6_firewall()` 返回 `None`），
  `add_pinhole` / `update_pinhole` / `remove_pinhole` / `get_firewall_status` 统一在 I/O 之前返回
  `PinholeError::FirewallControlUnavailable`，不会丢下绑定走默认路由。

### 实现要点

- `src/common/options.rs`：新增 `GatewayBinding` 及其校验（`local`/`gateway` 不得为 unspecified、
  组播、广播；设备名须为 1–15 字节 ASCII 且不含 NUL 与 `/`；Linux 之外直接拒绝）。
- `src/aio/tokio.rs`：保留原 SSDP 目标地址并使用绑定 socket（`socket2::SockRef::bind_device`）；
  新增 `connector()` helper，用 `hyper_util::client::legacy::connect::HttpConnector` 的
  `set_local_address` / `set_interface` 复用同一上下文，供设备描述、SCPD、SOAP 三条路径共用。
  现有的 IPv6 link-local 原生连接分支保持原样，绑定请求不会落入该分支。
  `bind_addr` 为 IPv6（含 `SearchOptions::ipv6()`）时明确拒绝，不会把 unspecified IPv6 悄悄换成 IPv4。
- `src/aio/mod.rs`：`Provider` 新增带绑定的发送入口 `send_async_bound`。默认实现：无绑定时委托
  `send_async`，有绑定时返回 Unsupported，避免自定义 provider 悄悄丢掉约束；`Tokio` override 为真实实现。
- `src/aio/gateway.rs`：`Gateway` 增加 `gateway_binding` 字段；SOAP 前校验 target 仍在网关内；
  绑定时 `ipv6_firewall()` 返回 `None`。
- `src/search.rs`：同步搜索遇到绑定返回 Unsupported（不发起任何报文）。
- `src/lib.rs`：导出 `GatewayBinding`。
- `Cargo.toml`：`socket2 0.6` 作为可选依赖，显式 `features = ["all"]`（`bind_device` / `device` 由该特性门控），
  仅由 `aio_tokio` feature 启用（项目已有该库）。顶层空 `[workspace]` 只是为了在仓库内独立编译，
  不影响发布内容。
- `Cargo.lock`：将 Tokio 1.53.2 最小更新到 1.53.3，消除 `RUSTSEC-2026-0386` 的 I/O 安全告警；原始审计输出保留，更新后 40/10 测试、Clippy 与零漏洞/零告警审计重新通过。
- 所有新增注释为英文。

### 错误表现

绑定校验失败或平台/传输不支持时，使用已有 I/O 变体和 `ErrorKind::Unsupported`；内核 bind、设备不存在等实际 I/O 失败保留底层错误，不能全归为 Unsupported：

- `SearchError::IoError` 且 `kind() == Unsupported`
- `RequestError::IoError` 且 `kind() == Unsupported`
- `Gateway` 的越界 target 返回 `RequestError::InvalidResponse`

调用方据此判断“绑定不被支持/配置非法”。

### 测试

`src/aio/tokio/binding_tests.rs`，`--all-features` 下共 13 个测试函数：

- 非法绑定（unspecified/组播/广播地址、设备名空/含 `/`/超长/非 ASCII、与显式 `bind_addr` 冲突）
  在发出任何 `M-SEARCH` 之前报错；
- SSDP 接收端断言：`M-SEARCH` 的真实 UDP 源 IP 等于 `binding.local_addr`；
- 可信网关收到 `M-SEARCH` 后由另一地址伪造应答：伪造方的 HTTP 服务不会收到任何请求；
- 成功路径下所有 HTTP（描述、SCPD、SOAP）的 peer 源地址等于 `local_addr`；
- 设备 URL 指向绑外地址、设备描述里没有 WANIPConnection 服务（未知设备）、改写 `control_url`
  三种情况都失败且不回退；
- 搜索实际使用的 UDP socket 用 `SockRef::device()` 读回 `lo`（内核态的绑定结果），未知设备名的
  socket 创建会真实失败；
- SOAP 正控成功后，将绑定设备改为不存在的名称，真实 HTTP 连接失败且服务端没有新命中，证明 HTTP 也不回退默认设备；
- 默认 `None` 走旧路径的正向对照；
- `SearchOptions::ipv6()` + 绑定、IPv6 防火墙搜索、同步搜索均在 I/O 前被拒绝；
- 绑定网关的 IPv6 防火墙 helper（`add_pinhole` / `update_pinhole` / `remove_pinhole` /
  `get_firewall_status`）全部返回 `FirewallControlUnavailable`，且 stub 收不到任何新请求。

## 运行测试的环境要求

`SO_BINDTODEVICE` 需要 `CAP_NET_RAW`。测试**必须在带该能力的独立网络命名空间中运行**，父代理已验证：

```sh
unshare --user --map-root-user --net sh -c \
  'set -eu; ip link set lo up; exec cargo test --manifest-path vendor/igd-next/Cargo.toml --all-features --locked --offline --lib'
```

该命名空间内只有 `lo`，测试的 loopback fixture 即可覆盖全部断言。缺权限时测试会**显式失败**
（`IoError` 而非 Unsupported），**不会**跳过或静默通过：这是环境问题，不是代码问题，不要为此加
skip 逻辑。

## 验证状态与范围

- 父代理已在上述隔离环境执行：原 27 个加新增 13 个库测试，**40 passed / 0 failed / 0 ignored**；`cargo clippy --all-targets --all-features --locked --offline -- -D warnings` 和格式检查通过。初次两个测试编译错误及 Clippy 错误均保留在证据目录，不覆盖失败。
- 命令、源码 hash、原始日志和独立复核归档在 `docs/evidence/connectivity/igd-binding/`。
- HTTP/XML fixture 只验证客户端绑定/过滤，**不是**真实受控网关映射样例，也不证明 NAT 可达、续租或释放。
- 未接入生产依赖：`portmapper` 仍依赖其自身的 `igd-next`；Mesh 运行时尚未使用本补丁。
- 后续升级 `igd-next` 时需重评；上游无此字段，增加公开结构体字段属于 API 增补，完整字面量调用者需要更新。

## 增量：`GatewayBinding::validate` 开放为 `pub`

`vendor/portmapper` 的 bound 客户端必须在创建任何 socket 之前拒绝非法绑定，因此需要留在这个
类型上做校验，而不是在调用方复刻一份规则：

- `src/common/options.rs`：`GatewayBinding::validate` 由 `pub(crate)` 改为 `pub`，文档注明“供调用方
  在任何 I/O 之前拒绝绑定”。校验规则、错误信息和行为完全不变。
- 这是相对 e76e63a 快照的唯一增量（e76e63a 的 40 个库测试、Clippy 与 audit 结论仍然对应那个快照）；
  不涉及 `Cargo.toml.orig`、协议编解码或现有 SSDP/HTTP 绑定逻辑，也没有新增公开类型或字段。
- `vendor/portmapper` 改为 `path = "../igd-next"` 并复用该绑定类型；`portmapper` 侧的改动与其
  验证状态以该目录自己的 `PATCHES.md` 为准，本轮未在此重新跑测试。


## 增量：SSDP/SOAP 解码器的 fuzz 可见性入口

动机：网关响应解析（SSDP 搜索响应、设备描述、IGD SOAP 响应）在私有 `common::parsing` 中，
仓库外的 `fuzz/` 无法调用，既有 fuzz 覆盖不含这条线上解析路径。

- `src/lib.rs`：新增 `#[doc(hidden)] pub mod fuzzing`，转出 `parse_search_result`、
  `parse_device_urls`、`parse_response`、`parse_get_external_ip_response`、
  `parse_add_any_port_mapping_response`、`parse_get_generic_port_mapping_entry`；
  仅 `io_sync`/`aio_tokio` 任一开启时存在。
- `src/common/parsing.rs`：仅加模块级 `#![allow(missing_docs)]`（上游未给这些函数写文档，
  现在它们被导出为公开 API 会触发 crate 级 `deny(missing_docs)`）。没有改写任何解析逻辑。

`common` 仍是私有模块；解析、长度上限、XML 深度上限和错误类型均未改。该入口只服务
`fuzz/fuzz_targets/mapping_wire.rs`，不是稳定 API。

## 增量：非 Linux 平台编译修复

`HttpConnector::set_interface` 仅在 Linux 编译调用，修复 Windows 目标缺少该方法导致的编译错误。
绑定功能仍仅支持 Linux IPv4：控制请求在 `send_async_bound` 校验，设备描述与 SCPD 请求均由
已在发包前校验的 `discover` 发起；非 Linux 的绑定不会退化为仅绑定源地址。无绑定请求继续使用
原有普通连接路径，Linux 的地址、设备及 SSDP 行为不变。

新增非 Linux 条件测试，检查绑定搜索和控制请求均在 UDP 或 TCP 发包前返回 Unsupported。
该非 Linux 增量交付当时尚未执行 Windows 交叉编译或测试；后续受控 SSDP/HTTP 增量的 Windows 编译结果见下节，不将历史 40 项绑定测试冒充平台运行测试。

## 增量：受控 SSDP 与 HTTP SDK 接口

`aio::controlled` 提供 `Datagram::send_to` / `recv_from`、`Factory::http`、owned `HttpRequest` 与 `Method`，以及不连接、不解析 DNS、不后台脱管的 `http_with_io` stream codec。默认方法返回 Unsupported，缺实现不会回退。`RequestGuard` 默认 Live，可携带 Cleanup 上下文；purpose 和请求体均不是授权凭据。

Tokio 受控发现将 SSDP 目标与实际回复源分开，校验 binding、实际 local 地址/端口和网关来源；描述、schema 与 SOAP 使用同一 factory。HTTP 结构约束 origin-form、限额和 framing，SOAP fault body 保留给原 parser。Cleanup 只允许 generic 索引枚举与删除，不允许创建或续租；宿主仍须核验真实 owner、FD、设备、目标、实际字节及 deadline。索引枚举可读到其他 owner，扫描与删除非原子。

本增量已完成 owned namespace 的 IGD 55/0、文档 3/0 和受控 loopback 全链测试；默认路径、错误、取消和无 fallback 断言一并通过。源码独立审查已限定接受 SDK plumbing；IGD 与 portmapper 的 x86_64-pc-windows-gnu all-target/all-feature check 也通过，但未运行 Windows 测试；历史记录保留原源码归属。没有接入 Native HostPermit 或证明真实 NAT 转发。
## 历史增量：受控数据报接口与 Tokio 入口拒绝默认回退（已被上节取代）

`aio::controlled` 提供独占 `Datagram`、`Factory`、协议及 Live/Cleanup purpose，供 portmapper 复用；`RequestGuard::with_io` 保存可选 factory，`io()` 只读访问。接口不授予宿主权限，也不保证网关实际删除租约；实际 socket、截断、目标、字节、期限及 cleanup 所有权仍由宿主实现核验。

当时尚未实现受控 SSDP/HTTP。带 factory 的 Tokio gateway search、发现、SSDP send、设备描述/SCPD GET 及 SOAP 在创建 socket 或发送请求前返回 `ErrorKind::Unsupported`，不能悄悄回退默认传输。没有 factory 的原 guard 和普通调用不因本增量改变。IPv6 firewall 的原 guarded 拒绝规则保留。

新增直接入口拒绝及正常绑定发现对照的测试源码。首次放行仅做编译和 Clippy，按用户要求豁免追加运行验证；之后用户允许 sudo 自建 Docker 环境，相同产品源码的 all-feature 库测试实际执行 46/0。portmapper 默认多协议恢复也在私有 Docker 网络内验证，新的运行契约验收为 SDK UDP 的 SCOPED_PASS；历史三轮 BLOCK 与首次豁免记录保留，不冒称第四轮实现审查。完整证据见 `docs/evidence/connectivity/controlled-mapping-io/002-docker/`。未新增依赖，未实现 Native HostPermit mapping adapter 或受控 UPnP HTTP，也未开放公网部署。

## 增量：受限 SOAP 解码供 host 复用

动机：host 必须自己从实际请求/响应文本重建 UPnP 事实（action 名、外部端口、Fault `errorCode`），
不能用子串或正则从 wire 上取端口，也不应再造一份 XML 解析器。

- `src/common/parsing.rs`：`parse_limited_xml` 由私有改为 `pub(crate)`，供同 crate 的 `aio::controlled`
  复用。长度上限（`MAX_RESPONSE_BYTES`）、深度上限（`MAX_XML_DEPTH`）与错误类型完全不变，
  没有放宽任何限制。
- `src/aio/controlled.rs`：新增 `SoapError`（`Invalid` / `Fault(u16)`）、`SoapMessage`
  （`action()` / `field()`）与 `inspect_soap_request` / `inspect_soap_response`。只接受单一
  Envelope → 单个 Body → 单个 action 的消息；参数文本取解码后的值，同一参数出现两次由
  `field()` 返回 `Invalid`；`Fault` 取 `detail/UPnPError/errorCode`。
- `RequestGuard`、`Factory`、`http_with_io`、Cleanup action 白名单与既有解析函数的行为均未改。

边界：这些类型和函数只是解码结果，不授权、不证明归属。host 仍须自行比较外部端口、内网客户端、
内网端口、`description`、`NewRemoteHost` 与 `NewEnabled`。嵌套参数、非 Envelope 根、两个 Body、
两个 action、超长或超深消息一律 `Invalid`；参数不使用 CDATA，遇到即拒绝。XML 实体在解码后比较
（`&amp;` 已还原），比较对象是解析结果，不是转义后的 wire 形式。

测试：`src/aio/controlled.rs` 的 `soap_tests` 覆盖实体解码、重复参数、Fault code、非单一 action、
未命名 action、超长与超深消息。本次未执行任何命令，运行验证由父代理负责；不能据本段声称已跑通。

## 增量：XML 累计实体替换和解码工作预算

构树前 streaming 预检增加1MiB累计自定义实体替换额度、解码字节与128字节节点权重，并显式约束普通属性数量128和属性值64KiB。注释、空CDATA、PI及拆分文本计入工作量；既有原文上限、64层深度和命名空间累计复制预算不变。设备描述、SCPD、SOAP与受控SOAP检查共用这些限制，不改变认证、Native授权或公开错误类型。

直接 xml-rs 依赖改用同版本0.8.29的 `../xml-rs-budget`；xmltree仍使用注册表原版。副本在四个自定义实体替换入口先扣费，再追加或重解析，并在属性值闭合引号处复验解码长度，覆盖普通属性与xmlns。来源、许可证、最小语义补丁与统一格式化说明见[副本说明](../xml-rs-budget/PATCHES.md)。原有版本与校验和不变；同步 workspace、fuzz、IGD、portmapper和gateway harness的五个锁文件，避免独立消费者因 `--locked` 拒绝。

定向库测试为默认30、全功能75项通过，低层副本42项通过；小实体、混合节点内容和UTF-16正控保留。项目workspace与IGD的Clippy `-D warnings`和formatter通过；副本独立Clippy仍有与原归档一致的12个上游诊断，未加allow或顺手重构。首事件前峰值分配不是1MiB RSS承诺；累计预算也不等于Connectivity总资源验收。继承第2轮完整候选静态复审已接受，公开[证据与限制](../../docs/evidence/post-audit/025-upnp-xml-entity-budget/README.md)已归档。

## 增量：HTTP 响应逐片复制并及时释放

`src/aio/tokio.rs` 的SOAP POST、设备描述GET、SCPD GET和受控HTTP codec共用私有read_body。保留原1MiB Limited和错误映射，逐frame复制data到单个Vec，并在下一次读取前释放当前Bytes，不再collect全部分片。trailers仍不进入body，恰好读满上限后仍读至EOF或错误；期限、Factory/scope和取消归属不变。未升级依赖、添加配置或改变公开API。

新增3项body回归检查底层对象生命周期、精确长度边界、trailers和原始错误，包括恰好读满后继续报错。修复前对象峰值32，修复后至多1；同一16KiB分片HTTP响应的workspace峰值请求分配从124302401B降至51505B，独立Hyper版本同样完成复测。指标不是RSS。完整默认1073／隔离全功能1389通过，原ignored不变；IGD默认30／全功能78、mapping39/0/1及项目Clippy／formatter通过，首轮独立静态复审接受。公开[026证据](../../docs/evidence/post-audit/026-upnp-http-body-budget/README.md)保留原失败、分配对照与范围，不由025原验证代签。
