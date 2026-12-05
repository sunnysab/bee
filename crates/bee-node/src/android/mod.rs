//! Android 上的嵌入式成员运行时：没有 TUN，也没有治理面。
//!
//! 这个模块是 [`crate::jni`] 背后真实的那一半。它加载一份最小的本机配置，建出一个普通的
//! [`Node`]，在独立线程里推进它，并让 `nativeStop` 真正收尾。它与 Linux 的 `service`
//! 控制面不是同一套东西，因为后者每一项能力都建立在 Android 没有的东西上：
//!
//! | Linux 控制面依赖 | Android 的替代 |
//! |---|---|
//! | systemd fd 3 激活、`setns` 进入业务命名空间、`setuid` 降权 | 无。本模块只跑在应用自己的进程与 UID 里。 |
//! | 治理状态（`management`）、票据授权落盘（`authorization`）、自治与控制器 | 无。成员集合来自配置里静态列出的票据。 |
//! | IPAM 地址视图与 `ip` 命令物化的路由 | 无。没有成员地址，就没有 IP 业务；TUN 因此接不上数据面。 |
//! | `/dev/net/tun` | VpnService 交付的描述符，见 [`set_tun`]。 |
//!
//! 能做什么：与配置里的成员完成 NeighborAuth、收发签名的 CONTROL、为已知成员转发加密的
//! DATA/CONTROL、在 NAT 重绑定后重新验证路径。不能做什么：为**未知**成员准入（那需要治理
//! 面）、把 IP 包交给某个成员（那需要地址视图）、以及读写 TUN。
//!
//! 这里没有 `#[allow(dead_code)]`，也没有「跳过检查」的开关：缺的能力是编译期或运行期明确
//! 拒绝，返回可读原因，而不是静默当成功。

mod config;

// 运行时本体只在 Android 目标上存在；配置解析与判定在宿主测试轮次也编译。
#[cfg(target_os = "android")]
mod runtime;
#[cfg(target_os = "android")]
pub(crate) use runtime::{last_error, set_tun, start, stop};
