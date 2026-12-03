//! Android 的 JNI 入口：`io.github.sunnysab.apiary.NativeBridge` 的 native 方法。
//!
//! Kotlin 侧把节点当成一个库来用：启动、交出 TUN 描述符、通知默认网络变化、请求为出站
//! socket 打 `PROTECT`。这里承担的只有三件事——参数校验与描述符所有权交接、失败原因的可读
//! 落点、以及把 panic 挡在 FFI 边界之内。运行时的行为一概由 bee-node 自己决定，本模块不
//! 复制它的判断。
//!
//! # Android 目标上还没有嵌入式运行时
//!
//! `serve_embedded` 位于 `service` 控制面，而[平台清单](../../../docs/apiary-platform.md)
//! 把 `service/` 整体列为 Android 不可用：systemd fd 3 激活、`setns` 进入业务命名空间、
//! 降权 `setuid` 都是它的前提，其中没有一项在 Android 上有等价物。更根本的是 `Node` 的
//! 治理面——成员资格、地址视图、服务面——整套字段与方法同样只存在于 Linux；控制面缺了
//! 它们，连一次地址物化都走不完。把 `service` 直接放宽到 Android 实测会新增三百余条编译
//! 错误，且几乎全部落在这些治理面引用上。
//!
//! 所以本目标上的[`nativeStart`]不启动线程、不建状态机，直接以
//! [`E_EMBEDDED_RUNTIME_UNAVAILABLE`] 失败，并由 [`nativeLastError`] 给出可操作的原因。
//! 这刻意不是「Android 不支持」：缺的是一套不依赖 Linux 网络命名空间与 Linux 治理面状态的
//! 运行时，那是独立的一步，不是这里的开关。其余入口仍然真实工作——[`nativeProtect`] 走
//! VpnService 回调，[`nativeStop`] 幂等，[`nativeSetTunFd`] 立刻接管并关闭描述符，
//! [`nativeOnNetworkChanged`] 维护代次水位。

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

/// 嵌入式运行时缺失时给调用方的说明；面向人，且指出下一步该看哪里。
const UNAVAILABLE_REASON: &str = "节点运行时尚未编入 Android 目标：控制面依赖 Linux 治理状态。\
界面功能可用，数据通路来自桥接。";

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
/// 当前 Android 目标不启动运行时，见模块文档；参数仍然校验，好让调用方区分「路径错了」
/// 与「运行时缺失」。
#[unsafe(no_mangle)]
pub extern "system" fn Java_io_github_sunnysab_apiary_NativeBridge_nativeStart(
    mut env: JNIEnv,
    _class: JClass,
    config_path: JString,
) -> jint {
    guard(E_INTERNAL, || {
        match read_string(&mut env, &config_path) {
            Some(path) if !path.is_empty() => {}
            _ => return fail(E_INVALID_ARGUMENT, "nativeStart：configPath 为空或不是合法字符串"),
        }
        // 接上真实运行时的那一步要同时放宽 `service` 的门控；在那之前这里不建线程、
        // 不建状态机，免得留下一个「启动了但什么都不做」的半成品。
        fail(E_EMBEDDED_RUNTIME_UNAVAILABLE, UNAVAILABLE_REASON)
    })
}

/// `NativeBridge.nativeStop(): Int`
///
/// 幂等：没有运行中的节点时同样返回成功。停机只走控制通道的 `node.stop`，这里不另造
/// 取消通道；运行时存在之前也没有描述符或线程需要在这里释放。
#[unsafe(no_mangle)]
pub extern "system" fn Java_io_github_sunnysab_apiary_NativeBridge_nativeStop(
    _env: JNIEnv,
    _class: JClass,
) -> jint {
    guard(E_INTERNAL, || OK)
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
            return fail(E_INVALID_ARGUMENT, "nativeSetTunFd：描述符编号为负，没有可接管的描述符");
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
        // 这个目标上没有运行时接管它；描述符在这里关掉，而不是留着等人来读。
        drop(owned);
        if stale {
            return fail(E_STALE_GENERATION, "nativeSetTunFd：代次已过期，描述符已关闭");
        }
        fail(E_EMBEDDED_RUNTIME_UNAVAILABLE, UNAVAILABLE_REASON)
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
                    if protected { JNI_TRUE } else { JNI_FALSE }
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
/// 只记录代次水位：这个目标上没有运行时需要被通知，但代次语义现在就成立，后续接上运行时
/// 时不必另建一套时序保护。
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
                fail(E_INTERNAL, "nativeRegisterProtectCallback：无法持有回调的全局引用")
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
        let Some(message) = state().last_error.clone() else {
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
