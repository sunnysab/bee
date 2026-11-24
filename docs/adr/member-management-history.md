# ADR M8：成员 Journal 保留不可降级的历史管理模式

Status: implemented

成员 Journal 自身持久标记管理模式，使合法未受管重启与受管身份丢失绑定可以区分，且已受管身份不能退回未受管。

## Problem

若 enrollment 仅从 `<sequence>.m8-mode` 判断管理模式，绑定缺失时，现有 MSQ1 Journal 和授权 floor 不包含历史模式，无法区分合法未受管重启与原受管身份丢绑定。显式 management 恢复已拒绝缺绑定，省略配置的自动入口仍可能降级。判据必须独立于可丢失的绑定，不能以文件存在、序号或 generation 猜测。

本决定只处理绑定丢失且成员 Journal 仍在的场景，不证明整个状态集合被替换或回滚时的新鲜性，也不提供损坏修复、安全重新入网或从旧快照自动恢复权限。

## Decision

### 新成员的持久判据

成员 Journal 新建使用 MSQ2；NetworkID/owner 仍在 68B prefix，两个 slot 各为 `generation:u64 || next:u64 || managed:u8 || SHA256`，总长度 166B。managed 只接受 0/1；校验使用独立 `mesh-sequence-journal-v2\0` domain、完整 prefix 及 slot 前 17B。两个 slot 均须有效、generation 相邻、next 单调。相同 next 仅允许原初始对，或一次 0→1 管理模式提升；不接受 1→0。

普通 reserve 原样携带模式；成功持久化之前不释放序号。管理启用先通过现有资格、配置及内存准入，然后在打开或创建管理 Plane 和保存 `.m8-mode` 之前，把成员 Journal 模式单调持久化为 managed。写失败沿用 poisoned/失败关闭，不能继续启用。提升后任何后续失败均不撤销 managed，可能留下 managed + 缺绑定，后续自动启动应精确拒绝而不是退回 unmanaged。原恢复 `initialize=false` 不因本决定取得创建绑定或治理状态的权限。

### 当前实例的启用失败

首次启用管理之前拒绝已启用 service_plane 的 Node（M8_ENABLE_REQUIRES_SERVICE_STOPPED），检查先于模式提升。CLI 保持先 management、后 service 的顺序；SDK 调用方须在创建 Service/Guest/Exposure 工作对象前启用管理，避免留下按未受管权限签发、仍被独立业务线程持有的旧服务计划。

通过上述及原有准入后，在尝试持久模式提升前把当前 Node 标为 management-required/enabling；此内存要求不可回退。只有完整 Plane 与绑定保存成功才进入 ready/正常受管检查。提升写失败、Plane 打开失败或绑定保存失败均使该实例永久 failed，原 enable_management 返回错误保留，忽略错误也不能继续按未受管模式操作。失败后不得在同一实例重试启用；恢复方式是销毁 Node、保留状态并按实际持久状态恢复。只有 managed 已成功持久化或 Journal 已损坏时，后续启动必须闭锁；若提升在任何写入前失败，磁盘仍是完整 MSQ2 unmanaged，重启仍可按 unmanaged 恢复。managed 已持久化而缺绑定时，不得以 initialize=true 补建。

失败状态必须在 Node 操作公共检查、check_member_lease、check_management_access 及没有统一包装的 service 入口拒绝 M8_VIEW_UNAVAILABLE；Node poll 不得刷新旧 UDP/TCP 待发业务或维护出新业务，receive_ip 不得交付既有 inbox。仍可读取只读诊断、销毁对象并回收其 owned 资源；原 Native 许可关闭时的权限错误优先级保留。逐入口覆盖是必需条件，只给 check_management_access 加判定不够。

成员打开先读 Journal 格式/模式和绑定，完成模式判定后才能打开或更新授权 floor、预留序号、创建成员 socket。MSQ2 managed 缺绑定返回 M8_BINDING_REQUIRED；MSQ2 unmanaged 却有有效绑定返回 MEMBER_MODE_CONFLICT，不猜测修复。正确绑定仍沿用既有上下文和路径核验。MSQ2 unmanaged + 无绑定正常恢复。

通用 M6/Guest Journal 新建格式保持 MSQ1，避免把成员模式扩散到其它 store；Journal 读取与预留必须保留原格式及已有模式，不提供降级或清位入口。12B ABI、认证、撤权、floor、容量和原序号 reservation 不变。

### 旧状态与 API

不自动重写 MSQ1，不新增离线文件替换工具。已有 MSQ1 + 有效绑定可明确判为 managed，保持 existing-only 的成员 Journal/auth 策略；该判断仍依赖绑定，因此每次绑定缺失都必须按下述未知分支处理，不能从过去一次进程内结果补推。

MSQ1 + 无绑定属于 unknown，自动入口默认返回 MEMBER_MODE_REQUIRED，先于授权更新、预留和 socket。为兼容合法旧未受管节点，enrollment::Config 新增 `legacy_mode: Option<LegacyMemberMode>`，枚举 Managed/Unmanaged；CLI 的 member 配置新增可选 `legacy_management_mode`（managed/unmanaged），缺省 None。显式 management 配置等价于预期 Managed；与 Unmanaged 声明冲突应拒绝。Managed 声明仍要求原绑定，不补建；Unmanaged 只对操作方已核验确为未受管的旧身份放行，不能用于受管丢绑定修复。

该声明是可信本地操作方对旧模式的明确选择，不是自动发现历史的证据；MSQ1 不落新字节，也不假装升级成功。旧未受管节点必须每次保留声明。MSQ1 节点不能在缺少持久 managed 判据时首次启用管理，须先进入另行批准的迁移流程；已有有效绑定的恢复不受此限制。

## Alternatives considered

- 单独 sidecar 标记改动小，但与 `.m8-mode` 一并丢失后仍无法区别旧未受管，不能作为可靠判据。
- 从 seq/auth 存在、非零 generation 或 floor 猜历史，无区分信息，不采用。
- 自动把无绑定的 MSQ1 标为 unmanaged，可保兼容但会固化错误降级，不采用。
- 就地自动重写旧 Journal 可减少显式配置，却涉及 inode 锁、旧二进制并发和崩溃迁移，不采用。
- 所有旧成员一律不能启动最保守，但有效绑定已有明确历史，操作方也可明确声明合法旧未受管身份；因此选择默认拒绝 unknown 的窄兼容入口。

## Verification

MSQ2 managed 删除绑定后省略 management 应精确拒绝，保留 Journal/auth 原字节、不创建 socket；MSQ2 unmanaged 正常重启；正常首次提升/恢复；提升前 service 已启用拒绝；所有提升/Plane/save 失败使当前实例业务入口闭锁；重启按实际持久 managed/unmanaged/损坏状态分别核验。Journal 单测覆盖校验/长度/两槽/模式倒退、同 next 提升、reserve 后模式保留与写失败。旧 MSQ1 绑定存在/缺失、显式两种模式/冲突、CLI 与 SDK 顺序均需覆盖，原 M6/Guest 格式与回归保留。

## Consequences

Config 增字段会影响 Rust struct literal 调用方，首次启用管理要求先于 service，以及启用失败实例不可重试，都会改变 SDK 行为，须明确这些 API 兼容变化。操作方错误声明 Unmanaged 无法由旧 MSQ1 字节自行识别，必须说明它是明确的兼容选择。丢失全部状态、合法旧整套回滚、恶意本地管理员及旧二进制重新使用旧状态不由本模式判据解决。新格式不被旧二进制识别，应直接拒绝而不是回退。

本决定补充现有 [M8 持久化决定](m8-sync-storage.md)与 [运维约束](../operations.md)，不改变其保留 floor 和禁止初始化修复的决定。
