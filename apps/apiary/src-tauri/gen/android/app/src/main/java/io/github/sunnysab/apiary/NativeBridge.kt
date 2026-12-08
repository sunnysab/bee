package io.github.sunnysab.apiary

import android.util.Log

/**
 * bee-node 的 JNI 入口。
 *
 * 这里只声明协议：实现由 bee-node 的 Android 目标提供，打包为 `libbee_node.so`。
 * 节点库尚未构建时 `System.loadLibrary` 失败是预期状态——应用停在「未构建节点库」，
 * 不崩溃、不伪造数据。
 *
 * JNI 符号以静态方法名生成：
 * `Java_io_github_sunnysab_apiary_NativeBridge_nativeStart` 等。
 * 返回值约定：`0` 表示成功，非 `0` 为 bee-node 的错误码。
 */
class NativeBridge private constructor() {

    /** 一次 native 调用的结果；库缺失与错误码分开，调用方不必解析异常。 */
    sealed interface Outcome {
        /** native 返回了错误码，`value == 0` 表示成功。 */
        data class Code(val value: Int) : Outcome

        /** 节点库没有随 APK 打包，或运行时链接失败。 */
        data object Unavailable : Outcome
    }

    companion object {
        private const val TAG = "NativeBridge"

        /** APK 内 `lib/<abi>/libbee_node.so`。 */
        const val LIBRARY = "bee_node"

        /** 加载失败原因；`null` 表示库可用。 */
        private val loadError: String? = try {
            System.loadLibrary(LIBRARY)
            null
        } catch (error: UnsatisfiedLinkError) {
            Log.i(TAG, "bee_node 节点库不可用：${error.message}")
            error.message ?: "UnsatisfiedLinkError"
        }

        /** 库是否已加载。缺库时不调用 native 方法，避免每次抛出 UnsatisfiedLinkError。 */
        val isAvailable: Boolean get() = loadError == null

        /** 界面上展示的缺库说明；库可用时为 `null`。 */
        val unavailableReason: String? get() = if (loadError == null) null else "未构建节点库"

        /**
         * 启动节点。`configPath` 是共享 `filesDir` 下的 `node.toml` 绝对路径。
         * 节点在独立线程内运行，本调用快速返回。
         */
        @JvmStatic
        external fun nativeStart(configPath: String): Int

        /** 停止节点并释放它持有的全部资源（含已交接的 TUN fd）。 */
        @JvmStatic
        external fun nativeStop(): Int

        /**
         * 交接 TUN 描述符。进入 native 后所有权归 Rust，失败时也由 Rust 关闭；
         * `generation` 用于丢弃迟到的旧连接。
         */
        @JvmStatic
        external fun nativeSetTunFd(fd: Int, generation: Long): Int

        /** 让节点为某个出站 fd 打 `PROTECT`，避免它绕回自己的 TUN。 */
        @JvmStatic
        external fun nativeProtect(fd: Int): Boolean

        /** 默认网络变化通知；`generation` 用于丢弃迟到的旧回调。 */
        @JvmStatic
        external fun nativeOnNetworkChanged(generation: Long): Int

        /**
         * 注册 `protect(int): Boolean` 的实现；传 `null` 撤销。
         *
         * Rust 侧不能自己调 Java，所以由这里把 VpnService 的方法交给它调用。未注册时
         * [nativeProtect] 一律返回 `false`。
         */
        @JvmStatic
        external fun nativeRegisterProtectCallback(callback: Any?): Int

        /** 最近一次失败的可读原因；没有失败时为 `null`。 */
        @JvmStatic
        external fun nativeLastError(): String?

        fun start(configPath: String): Outcome = call { nativeStart(configPath) }

        fun stop(): Outcome = call { nativeStop() }

        fun setTunFd(fd: Int, generation: Long): Outcome = call { nativeSetTunFd(fd, generation) }

        fun onNetworkChanged(generation: Long): Outcome = call { nativeOnNetworkChanged(generation) }

        /** 注册或撤销 protect 回调；库缺失时什么也不做。 */
        fun registerProtect(callback: Any?): Outcome = call { nativeRegisterProtectCallback(callback) }

        /** 节点侧给出的失败原因；库缺失或没有失败时为 `null`。 */
        fun lastError(): String? = try {
            if (isAvailable) nativeLastError() else null
        } catch (error: UnsatisfiedLinkError) {
            Log.w(TAG, "读取错误原因失败：${error.message}")
            null
        }

        /** 供 Kotlin 侧保护自建 socket；库缺失时返回 `false`，调用方必须放弃该 socket。 */
        fun protect(fd: Int): Boolean = try {
            if (isAvailable) nativeProtect(fd) else false
        } catch (error: UnsatisfiedLinkError) {
            Log.w(TAG, "protect 不可用：${error.message}")
            false
        }

        private inline fun call(block: () -> Int): Outcome = try {
            if (!isAvailable) {
                Outcome.Unavailable
            } else {
                Outcome.Code(block())
            }
        } catch (error: UnsatisfiedLinkError) {
            Log.w(TAG, "节点库在调用期不可用：${error.message}")
            Outcome.Unavailable
        }
    }
}
