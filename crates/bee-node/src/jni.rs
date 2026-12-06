//! Android 的 JNI 入口：`io.github.sunnysab.apiary.NativeBridge` 的 native 方法。
//!
//! Kotlin 侧把节点当成一个库来用：启动、交出 TUN 描述符、通知默认网络变化、请求为出站
//! socket 打 `PROTECT`。这里承担的只有三件事——参数校验与描述符所有权交接、失败原因的可读
//! 落点、以及把 panic 挡在 FFI 边界之内。运行时的行为一概由 bee-node 自己决定，本模块不
//! 复制它的判断。
//!
//! # Android 上的嵌入式运行时
//!
//! [`nativeStart`] 交给 [`crate::android`]：那里是不依赖 Linux 网络命名空间与 Linux 治理面
//! 状态的成员运行时。它建出普通的 [`crate::Node`]，在独立线程里推进，能完成 NeighborAuth、
//! 收发签名的 CONTROL，并为已配置的成员转发加密的 DATA。它**没有** TUN，也没有成员地址
//! 视图，因此不交付 IP 包；[`nativeSetTunFd`] 会明确失败并关闭描述符，而不是假装隧道可用。
//!
//! `service` 控制面仍然是 Linux-only：systemd fd 3 激活、`setns` 进入业务命名空间、降权
//! `setuid` 在 Android 上都没有等价物。这里是另一条路径，不是那个开关。

use jni::{
    JNIEnv,
    objects::{GlobalRef, JClass, JObject, JString, JValue},
    sys::{JNI_FALSE, JNI_TRUE, jboolean, jint, jlong, jstring},
};
use std::{
    os::fd::{FromRawFd, OwnedFd},
    panic::AssertUnwindSafe,
    sync::{LazyLock, Mutex, MutexGuard},
};

/// 调用成功。
const OK: jint = 0;
/// 参数非法：空路径、负的描述符编号或负的代次。
const E_INVALID_ARGUMENT: jint = 1;
/// 这个目标上没有嵌入式运行时；原因见 [`nativeLastError`]。
const E_EMBEDDED_RUNTIME_UNAVAILABLE: jint = 2;
/// 迟到回调：携带的代次早于已见代次。
const E_STALE_GENERATION: jint = 3;
/// 入口内部错误：捕获到 panic，或无法持有 Java 侧回调。
const E_INTERNAL: jint = 4;

/// TUN 描述符还接不上数据面时给调用方的说明。
const TUN_UNWIRED_REASON: &str = "Android 数据面尚未接入：没有成员地址视图，IP 包无处投递。\
隧道描述符已由 native 关闭，界面应继续使用桥接的数据通路。";

/// JNI 侧需要跨调用保存的全部状态。
#[derive(Default)]
struct State {
    /// 最近一次失败的可读原因；成功不覆盖它。
    last_error: Option<String>,
    /// 已见代次的水位。早于它的交接与通知都是迟到的。
    generation: u64,
    /// `VpnService.protect(int)` 的 Java 回调；`None` 表示还没注册。
    protect: Option<GlobalRef>,
}

/// 全局状态。
///
/// 锁被毒化时取回内部值继续用：一个 panic 过的临界区不会让后续调用永远失败，而
/// `catch_unwind` 已经把那次 panic 挡在 FFI 之外。
static STATE: LazyLock<Mutex<State>> = LazyLock::new(|| Mutex::new(State::default()));

fn state() -> MutexGuard<'static, State> {
    STATE
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// 记录失败原因并返回错误码。
fn fail(code: jint, message: impl Into<String>) -> jint {
    state().last_error = Some(message.into());
    code
}

/// 把 Java 字符串读成 Rust 字符串；`null`、非字符串或非法编码一律视为缺失。
///
/// 失败时清掉挂起的 Java 异常：调用方拿到的是错误码，不该再收到一个自己没预期的异常。
fn read_string(env: &mut JNIEnv, value: &JString) -> Option<String> {
    if value.is_null() {
        return None;
    }
    match env.get_string(value) {
        Ok(text) => Some(String::from(text)),
        Err(_) => {
            let _ = env.exception_clear();
            None
        }
    }
}

/// 在 FFI 边界之内执行入口逻辑：panic 不越过边界，返回调用方给的兜底值。
fn guard<T: Copy>(fallback: T, body: impl FnOnce() -> T) -> T {
    match std::panic::catch_unwind(AssertUnwindSafe(body)) {
        Ok(value) => value,
        Err(_) => {
            state().last_error = Some("native 入口捕获到 panic，本次调用被拒绝".into());
            fallback
        }
    }
}

/// `NativeBridge.nativeStart(configPath: String): Int`
///
/// 启动一个无 TUN 的成员：已启动时幂等返回成功；配置或票据被拒绝时返回
/// [`E_INVALID_ARGUMENT`] 并留下可读原因，运行期失败由 [`nativeLastError`] 报出。
#[unsafe(no_mangle)]
pub extern "system" fn Java_io_github_sunnysab_apiary_NativeBridge_nativeStart(
    mut env: JNIEnv,
    _class: JClass,
    config_path: JString,
) -> jint {
    guard(E_INTERNAL, || {
        let Some(path) = read_string(&mut env, &config_path) else {
            return fail(
                E_INVALID_ARGUMENT,
                "nativeStart：configPath 为空或不是合法字符串",
            );
        };
        if path.is_empty() {
            return fail(
                E_INVALID_ARGUMENT,
                "nativeStart：configPath 为空或不是合法字符串",
            );
        }
        match crate::android::start(std::path::Path::new(&path)) {
            Ok(()) => OK,
            Err(error) => fail(E_INVALID_ARGUMENT, format!("nativeStart：{error}")),
        }
    })
}

/// `NativeBridge.nativeStop(): Int`
///
/// 幂等：没有运行中的节点时同样返回成功。停机置位取消标志并等待运行时线程退出，
/// 因此返回之后不会再有 native 侧的状态在推进。
#[unsafe(no_mangle)]
pub extern "system" fn Java_io_github_sunnysab_apiary_NativeBridge_nativeStop(
    _env: JNIEnv,
    _class: JClass,
) -> jint {
    guard(E_INTERNAL, || match crate::android::stop() {
        Ok(()) => OK,
        Err(error) => fail(E_INTERNAL, format!("nativeStop：{error}")),
    })
}

/// `NativeBridge.nativeSetTunFd(fd: Int, generation: Long): Int`
///
/// 描述符的所有权在进入本函数时就转到 Rust：**无论结果如何**都由这次调用关闭它，
/// 调用方返回之后不得再读写或关闭同一个编号。代次早于已见水位的交接是迟到的，
/// 只关闭描述符并报 [`E_STALE_GENERATION`]。
#[unsafe(no_mangle)]
pub extern "system" fn Java_io_github_sunnysab_apiary_NativeBridge_nativeSetTunFd(
    _env: JNIEnv,
    _class: JClass,
    fd: jint,
    generation: jlong,
) -> jint {
    guard(E_INTERNAL, || {
        if fd < 0 {
            return fail(
                E_INVALID_ARGUMENT,
                "nativeSetTunFd：描述符编号为负，没有可接管的描述符",
            );
        }
        let Ok(generation) = u64::try_from(generation) else {
            // 负代次不可能出现在任何一次真实交接里；不碰描述符之外的状态。
            // SAFETY: 调用方按约定交出了所有权，fd 非负。
            drop(unsafe { OwnedFd::from_raw_fd(fd) });
            return fail(E_INVALID_ARGUMENT, "nativeSetTunFd：代次为负");
        };
        // SAFETY: 调用方按 Kotlin 侧的约定把描述符所有权交出来；fd 非负，且返回之后
        // 调用方不再持有它，因此这次是它唯一的所有者。
        let owned = unsafe { OwnedFd::from_raw_fd(fd) };
        let stale = {
            let mut state = state();
            if generation < state.generation {
                true
            } else {
                state.generation = generation;
                false
            }
        };
        if stale {
            drop(owned);
            return fail(
                E_STALE_GENERATION,
                "nativeSetTunFd：代次已过期，描述符已关闭",
            );
        }
        // 运行时存在，但还没有可投递的地址视图；描述符由 `android::set_tun` 关闭。
        match crate::android::set_tun(owned) {
            Ok(()) => OK,
            Err(_) => fail(E_EMBEDDED_RUNTIME_UNAVAILABLE, TUN_UNWIRED_REASON),
        }
    })
}

/// `NativeBridge.nativeProtect(fd: Int): Boolean`
///
/// 走 Kotlin 通过 [`nativeRegisterProtectCallback`] 注册的回调，也就是
/// `VpnService.protect(int)`。Rust 侧不能自己调 Java，所以这里保存一个 `GlobalRef`
/// 并用 `CallBooleanMethod` 调用；未注册时返回 `false`，调用方必须据此放弃该 socket。
#[unsafe(no_mangle)]
pub extern "system" fn Java_io_github_sunnysab_apiary_NativeBridge_nativeProtect(
    mut env: JNIEnv,
    _class: JClass,
    fd: jint,
) -> jboolean {
    guard(JNI_FALSE, || {
        if fd < 0 {
            return JNI_FALSE;
        }
        // 全局引用是线程安全的；先克隆出来，避免持锁跨越 JNI 调用。
        let Some(callback) = state().protect.clone() else {
            return JNI_FALSE;
        };
        match env.call_method(&callback, "protect", "(I)Z", &[JValue::Int(fd)]) {
            Ok(value) => match value.z() {
                Ok(protected) => {
                    if protected {
                        JNI_TRUE
                    } else {
                        JNI_FALSE
                    }
                }
                Err(_) => JNI_FALSE,
            },
            Err(_) => {
                // Java 侧抛出的异常必须在这里清掉，否则调用方会收到一个自己没预期的异常。
                let _ = env.exception_clear();
                JNI_FALSE
            }
        }
    })
}

/// `NativeBridge.nativeOnNetworkChanged(generation: Long): Int`
///
/// 记录代次水位。外层 socket 已经由 `VpnService.protect` 保护，网络切换后内核会重选
/// 源地址；这里不重建任何状态，只推进水位以拒绝迟到的回调。
#[unsafe(no_mangle)]
pub extern "system" fn Java_io_github_sunnysab_apiary_NativeBridge_nativeOnNetworkChanged(
    _env: JNIEnv,
    _class: JClass,
    generation: jlong,
) -> jint {
    guard(E_INTERNAL, || {
        let Ok(generation) = u64::try_from(generation) else {
            return fail(E_INVALID_ARGUMENT, "nativeOnNetworkChanged：代次为负");
        };
        let mut state = state();
        if generation >= state.generation {
            state.generation = generation;
        }
        OK
    })
}

/// `NativeBridge.nativeRegisterProtectCallback(callback: Any?): Int`
///
/// 注册 `VpnService` 一侧的 `protect(int): Boolean`；传 `null` 撤销。
#[unsafe(no_mangle)]
pub extern "system" fn Java_io_github_sunnysab_apiary_NativeBridge_nativeRegisterProtectCallback(
    env: JNIEnv,
    _class: JClass,
    callback: JObject,
) -> jint {
    guard(E_INTERNAL, || {
        if callback.is_null() {
            state().protect = None;
            return OK;
        }
        match env.new_global_ref(&callback) {
            Ok(global) => {
                state().protect = Some(global);
                OK
            }
            Err(_) => {
                let _ = env.exception_clear();
                fail(
                    E_INTERNAL,
                    "nativeRegisterProtectCallback：无法持有回调的全局引用",
                )
            }
        }
    })
}

/// `NativeBridge.nativeLastError(): String?`
///
/// 最近一次失败的可读原因；没有失败时返回 `null`。成功不清除它——调用方通常正是在
/// 某次失败之后才来读。
#[unsafe(no_mangle)]
pub extern "system" fn Java_io_github_sunnysab_apiary_NativeBridge_nativeLastError(
    env: JNIEnv,
    _class: JClass,
) -> jstring {
    guard(std::ptr::null_mut(), || {
        // 运行期的失败比最后一次调用失败更重要：线程已经退出时，Kotlin 需要看到原因，
        // 而不是一个成功返回留下的空值。
        let message = crate::android::last_error().or_else(|| state().last_error.clone());
        let Some(message) = message else {
            return std::ptr::null_mut();
        };
        match env.new_string(message) {
            Ok(value) => value.into_raw(),
            Err(_) => {
                let _ = env.exception_clear();
                std::ptr::null_mut()
            }
        }
    })
}
