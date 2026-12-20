# 多网络宿主的跨网策略路由

**状态：采纳。** 本决定扩展[跨网 peering](0013-network-peering.md)，解决一台主机同时加入两个 Bee 网络时，另一网络的 peering 导入前缀与本地成员地址、主表路由重叠而被拒绝的问题。

## 目标

同一 network namespace 中的多个 Bee 成员实例可以同时配置跨网 peering。每个实例的 peering 导入前缀安装在自己的策略路由表，不修改主表；主机未绑定源地址的流量优先使用本地成员的主表路由，只有主表没有匹配路由时才静态回退到 peering 表。A 源地址或 A 网转发的流量使用 A 实例的 peering 表。

本决定只解决确定性的静态优先级，不提供“先使用 B 成员直连或中继，路径失效后自动切换 A peering”的动态健康回退。

## 背景

`Bridge::materialize` 当前把 `node.peering_routes()` 的 `import_prefixes` 与成员主机路由一起写入 `Desired.routes`，宿主层随后把它们全部安装到内核 `main` 表。`host::resource::conflicts` 还会拒绝任何覆盖其他接口本地地址或其他接口路由的前缀。

在双网络宿主上，这会产生两个必然冲突：

- `10.99.0.2` 同时运行 sunnysab 成员（本地地址 `10.97.0.2`）和 infi-cj-hotels 成员（本地地址 `10.99.0.2`）。infi 成员的 peering 导入 `10.97.0.0/16` 覆盖 `bee` 接口的本地地址和 `10.97.0.1`、`10.97.0.3` 等主表路由，启动时返回 `HostError::LocalConflict` 或 `RouteConflict`。
- `main` 表按目的地址选路，不能表达“本地成员路由优先、跨网 peering 回退”。同时，内核在匹配到一条指向 TUN 的路由后不会感知该成员路径或中继是否可用；即使 Bee 内部没有可用路径，内核仍会选中这条路由。

方案也不能只依赖 `from` 规则。隔离 network namespace 中的 `ip route get` 检查显示：`ip rule from 10.1.0.1 lookup 100` 只匹配已经确定源地址的报文，未绑定源地址的新连接仍先查 `main`。另一方面，一个规则选中的表没有匹配路由时，内核会继续检查后续规则；如果表中存在指向 TUN 的路由，则会直接命中，即使该 TUN 背后的成员路径已经不可用。

宿主 `main` 通常还有 `default` 路由。如果把目的回退规则放在 `main`（`32766`）之后，未绑定流量的首次 `main` 查找总会命中默认路由，永远到不了回退规则。因此主表优先规则必须先于 `main` 执行：对导入前缀先查 `main` 并用 `suppress_prefixlength 0` 抑制默认路由，表中有非默认的具体路由时采用它，否则继续查私有表。

## 配置

宿主策略文件新增可选的 `[peering_routing]` 表。省略时保持现有行为：peering 导入前缀继续写入主表并接受原有冲突检查。

```toml
[peering_routing]
table = 100
source_priority = 10000
fallback_priority = 10256
```

- `table`：仅属于该实例的策略路由表，范围 `1..=252`；不得与 `main`、`local`、`default` 或其他外部表共用。启动和每次变更都会核对表内没有其他接口的路由，保留优先级范围内没有不匹配的规则。
- `source_priority`：源规则起始优先级，实例为其保留 `MAX_PEERING_RULES`（`256`）个优先级，因此必须满足 `1 <= source_priority` 且源规则带区间 `[source_priority, source_priority + 256)` 整体位于 `main` 规则 `32766` 之前。
- `fallback_priority`：目的规则起始优先级，必须不小于 `source_priority + 256`，且其保留区间 `[fallback_priority, fallback_priority + 256)` 也必须整体位于 `32766` 之前。默认值 `10256` 紧接默认源规则带之后。
- 每个实例最多生成 `256` 条策略规则，源前缀各占一条，每个导入前缀各占两条。实际需要的优先级区间为 `[source_priority, source_priority + 源前缀数)` 和 `[fallback_priority, fallback_priority + 2 * 导入前缀数)`；不得溢出、相交，也不得与 `coexist` 优先级相交。
- 宿主策略仍要求所有导入前缀落在 `allowed_prefixes` 内；配置授权职责不变。

`bee member host-config` 增加 `--peering-table TABLE`、`--peering-source-priority PRIO` 和 `--peering-fallback-priority PRIO`。指定 `--peering-table` 时才渲染 `[peering_routing]`，另外两个参数不能单独出现；省略时默认 `source_priority = 10000`、`fallback_priority = 10256`。

## 路由与规则

### 内核布局

主表继续保存成员主机路由、路由功能发布的前缀和本机地址路由。启用 `[peering_routing]` 后，`node.peering_routes()` 的全部 `import_prefixes` 安装到私有表 `table`，每条为：

```text
ip -4 route add 10.99.0.0/16 dev <tun> table <table> protocol 66
```

成员地址和路由功能的 `Desired.routes` 保持原样，不进入私有表。私有表中的 peering 路由带固定的 `protocol 66` 标记，不再与外部接口的地址或路由比较；同一实例自己的本地成员地址、`endpoints` 和主表路由仍不得被 peering 导入覆盖。表内出现其他接口的路由时拒绝整个视图；其他 Bee 实例校验主表路由时忽略带该标记的私有表路由，但外部路由表中的无标记路由仍算覆盖冲突，Guest 检查也仍把带标记路由视为覆盖。

### 策略规则

设本实例配置的跨网映射导出的本网前缀集合为 `sources`，导入的对端前缀集合为 `imports`。按排序后的前缀顺序生成规则，每条规则带固定的 `protocol 66` 标记；私有表路由使用同一标记区分其他实例的普通策略路由：

1. 源规则，优先级从 `source_priority` 开始递增：
   ```text
   ip -4 rule add pref <source_priority + i> from <source> lookup <table> protocol 66
   ```
   匹配本网导出前缀的源地址，包括应用显式绑定的本网地址和从宿主其他接口进入的转发流量。目标不在私有表时，内核继续查后续规则。
2. 目的规则，对每个导入前缀 `j` 使用一对相邻优先级，从 `fallback_priority` 开始每对递增 2：
   ```text
   ip -4 rule add pref <fallback_priority + 2 * j> to <import> lookup main suppress_prefixlength 0 protocol 66
   ip -4 rule add pref <fallback_priority + 2 * j + 1> to <import> lookup <table> protocol 66
   ```
   第一条查 `main` 但抑制前缀长度不大于 `0` 的默认路由；第二条在 `main` 没有非默认匹配路由时进入私有表。

内核规则顺序为：

```text
0        local
...      实例的 from 源规则
...      实例的 to 主表非默认偏好与私有表回退规则对
32766    main
32767    default
```

因此，普通未绑定源地址的新连接按以下顺序选路：

- 目的地址是本机成员或本地成员 `/32` 时，目的规则对中的第一条查 `main` 并命中该非默认成员路由，保留 Bee 成员路径选择，包括 B 网络内部的中继；默认路由被抑制，不会抢占回退；
- 目的地址属于导入前缀但 `main` 没有非默认匹配路由时，第一条主表查找落空，第二条命中私有表，使用 A 网络 peering；
- 已绑定本网源地址或来自本网接口的报文先命中 `from` 源规则，直接查本实例私有表；私有表没有匹配路由时仍可回落到后续规则；
- 不在任何导入前缀内的目的地址不命中目的规则对，继续使用原有的 `main`、`default` 行为；
- 私有表没有安装某前缀或规则不匹配时，内核按既有的规则链继续查找，不会改变单网络和无 `[peering_routing]` 配置的行为。

这里有意不把 peering 导入前缀写入 `main`，也不添加覆盖整个导入前缀、无条件的私有表目的规则，否则双网宿主访问 B 成员时会绕过 B 成员自己的直连/中继路径选择。主表偏好规则使用 `suppress_prefixlength 0`，既保留 B 成员的具体路由，又避免主表默认路由吞掉 peering 回退。

### 明确的语义边界

- 同一目的同时有本地 B 成员 `/32` 主表路由和 A 网络 peering 导入前缀时，未绑定源地址的流量优先本地 B 成员；主表默认路由不算具体成员路由。
- 没有本地 B 成员路由、主表也没有非默认匹配路由时，未绑定流量静态回退到 A peering。
- B 成员路由存在于主表但 Bee 路径或中继不可用时，内核仍选择 B 成员 TUN，Bee 丢弃该流量；不会自动改走 A peering。切换会改变源地址，已有连接也无法无损续接。
- 应用显式绑定到另一个网络的源地址访问该网络主表没有的目标时，可能落入另一实例的 peering 回退表；该实例的源地址归属和导出前缀检查会拒绝它，不会跨网转发。需要明确选择路径时绑定对应网络的源地址。
- 目的规则对位于 `main` 和 `default` 之前，`default` 表中的外部匹配路由不会影响导入前缀的选路；不导入的前缀仍沿用既有 `main`/`default` 规则。

## 资源生命周期

`Desired` 增加 `peering_routes`、`peering_sources` 两个有界集合。`Routes::apply` 按以下顺序收敛：

1. 沿用既有逻辑撤回主表旧路由和地址、安装新地址和主表路由；
2. 撤回不再需要的私有表 peering 路由；
3. 安装新的私有表 peering 路由；
4. 核对两个地址族的当前规则，撤回不再需要的已归属规则，安装缺少的策略规则；
5. 收敛网关状态并提交 pinned 版本。

`Routes::fence` 会先撤回策略规则，再撤回私有表和主表的 peering/成员路由；`Resource::close` 清理本实例成功添加过的策略规则。规则和私有表路由都带 `protocol 66` 标记，删除前仍先核对当前快照，避免误删外部规则。安装途中失败时保留已完成的内核操作记录，下一次同版本重试只增量收敛。

`Resource::validate` 检查私有表没有被其他接口占用、保留优先级区间没有外部规则、私有表路由没有覆盖 `endpoints` 或本实例地址；策略规则同步前核对两个地址族的完整快照，发现不匹配的外部规则时不写入任何规则。`MaterializedCheck` 和后台宿主检查同时核对私有表中带 `protocol 66` 标记的 peering 路由；规则由安装入口、同步核对和关闭清理负责，沿用现有 `coexist` 规则的检查粒度。

## 验证

- `policy` 单元测试：严格解析 `[peering_routing]`、表号和优先级范围、与 `coexist` 的区间冲突、`host-config` 渲染和 CLI 参数组合。
- `resource` 单元测试：规则参数形状、JSON 规则匹配、私有表占用检测、主表/私有表冲突分离、`suppress_prefixlength 0` 主表偏好规则与私有表回退规则。
- 规则表顺序测试：在临时 network namespace 中构造 `main` 默认路由、`main` 成员 `/32`、私有表前缀和上述规则，验证目的前缀先查 `main` 非默认路由、默认路由不抢占私有表回退、显式源地址命中源规则。
- 回归：`cargo test -p bee-platform --locked`、`cargo test -p bee-provision --locked`、`cargo test -p bee-node --locked` 的 host/peering 相关测试，以及组合现有的单网络 host 测试。
- 端到端验收在隔离 network namespace 中运行两个 host 模式成员和 peering 网关，核对双网络宿主的 `Desired`、内核路由表/规则、主表优先、回退和清理；不依赖宿主生产路由。
