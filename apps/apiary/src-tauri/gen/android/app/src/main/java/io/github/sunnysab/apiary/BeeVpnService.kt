package io.github.sunnysab.apiary

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.VpnService
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.util.Log
import androidx.core.app.NotificationCompat
import androidx.core.app.ServiceCompat
import androidx.core.content.ContextCompat
import java.io.File
import org.json.JSONObject

/**
 * `:bee` 进程里的 VPN 服务，同进程承载 bee-node 的 JNI 调用。
 *
 * 时序保护只有一条：`generation`。每次建立或拆除隧道都让它自增；网络回调、TUN 交接、
 * 迟到的 native 返回都携带当时的代次，与当前值不符就丢弃。重复启动与网络抖动因此天然幂等，
 * 不需要额外的互斥标志。
 *
 * 状态既写进常驻通知，也落盘到 `files/vpn-state.json`，供界面进程读取——两进程同 UID，
 * 广播只用于「变化时」推送。
 */
class BeeVpnService : VpnService() {

    private val mainHandler = Handler(Looper.getMainLooper())
    private val generation = java.util.concurrent.atomic.AtomicLong(0)

    private var forwarder: LanForwarder? = null
    private var monitor: NetworkMonitor? = null

    /** 资源是否已建立；[release] 用它做幂等。 */
    private var active = false

    /** 当前状态；只由本服务写。 */
    private var state: State = State.Idle

    override fun onCreate() {
        super.onCreate()
        createChannel()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_STOP) {
            // 显式停止：停转发、撤销就绪、释放 native 资源，然后退出。
            transition(State.Idle)
            stopSelf()
            return START_NOT_STICKY
        }
        // startForegroundService 之后必须立刻进入前台，否则系统会杀掉进程。
        promote(state)
        begin()
        return START_STICKY
    }

    /**
     * `VpnService.onRevoke`：系统或其它应用撤销了授权，TUN 已由系统拆掉。
     *
     * 顺序固定为「失效代次 → 停转发与网络监听 → 显式通知 Rust 停机」，由 [release]
     * 完成；Rust 侧据此撤下「已就绪」状态，不会继续往失效的 fd 里写。
     */
    override fun onRevoke() {
        Log.i(TAG, "VPN 授权被撤销")
        // 系统可能从 Binder 线程撤销授权，与启动、停止和网络更新串行处理。
        val current = generation.get()
        mainHandler.post {
            if (current != generation.get()) return@post
            transition(State.Revoked("系统或其它应用撤销了 VPN 授权"))
            stopSelf()
        }
    }

    override fun onDestroy() {
        // 销毁时只释放资源；终态（失败、撤销、未授权）保留给界面，不被「已停止」覆盖。
        release()
        val settled = if (state.isTerminal) state else State.Idle
        state = settled
        persist(settled)
        super.onDestroy()
    }

    /** 建立隧道；已就绪或正在启动时直接返回，重复调用不产生第二条隧道。 */
    private fun begin() {
        if (state is State.Ready || state is State.Starting) {
            transition(state)
            return
        }

        val current = generation.incrementAndGet()
        transition(State.Starting("读取节点配置"))

        val profile = TunnelProfile.load(filesDir).getOrElse { error ->
            val reason = if (error is TunnelProfile.MissingConfig) {
                "缺少 ${error.name}，等待节点同步隧道参数"
            } else {
                "隧道配置无效：${error.message}"
            }
            fail(current, reason)
            return
        }

        if (!NativeBridge.isAvailable) {
            // 没有节点库就没有数据通路；此时占住默认路由会让整机失去网络。
            fail(current, NativeBridge.unavailableReason ?: "未构建节点库")
            return
        }

        if (prepare(this) != null) {
            transition(State.Unauthorized("尚未获得 VPN 授权"))
            stopSelf()
            return
        }

        val descriptor = try {
            buildTunnel(profile)
        } catch (error: Exception) {
            fail(current, "无法建立 TUN：${error.message ?: error.javaClass.simpleName}")
            return
        }

        if (current != generation.get()) {
            // 建立期间已被停机：丢弃这条隧道，不再往 native 里塞。
            descriptor.close()
            return
        }

        // `VpnService.protect(int)` 由 native 通过 JNI 调用：它接管的出站 socket 必须绕开
        // 自己的 TUN，否则外层流量会回灌。传服务实例本身，native 直接调它的 `protect`。
        // 在启动之前注册：无论这次启动成败，回调都已经可用，`release` 负责撤销。
        NativeBridge.registerProtect(this)

        val startCode = NativeBridge.start(File(filesDir, NODE_CONFIG).absolutePath)
        if (!startCode.succeeded()) {
            descriptor.close()
            val reason = NativeBridge.lastError()
            fail(
                current,
                if (startCode is NativeBridge.Outcome.Unavailable) {
                    "未构建节点库"
                } else {
                    reason?.let { "节点启动失败：$it" } ?: "节点启动失败"
                },
            )
            return
        }

        // fd 的所有权从这里交给 Rust；Kotlin 侧不再持有 ParcelFileDescriptor。
        val handoff = NativeBridge.setTunFd(descriptor.detachFd(), current)
        if (!handoff.succeeded() || current != generation.get()) {
            // 交接失败时 fd 已进 native，由 nativeStop 一并释放。
            NativeBridge.stop()
            fail(current, "TUN 交接失败：$handoff")
            return
        }

        startForwarding(profile)
        watchNetwork(current)
        active = true
        transition(State.Ready(current, profile.lanPrefixes.size))
    }

    /** 按配置构造 TUN：地址、路由、DNS、MTU 与自排除。 */
    private fun buildTunnel(profile: TunnelProfile): android.os.ParcelFileDescriptor {
        val builder = Builder()
            .setSession("Apiary")
            .setBlocking(false)
            .setMtu(TunnelProfile.MTU)
            // 本应用（含 :bee 进程）的流量必须绕过隧道，否则管理通道会绕回 TUN。
            .addDisallowedApplication(packageName)

        profile.addresses.forEach { builder.addAddress(it.addressText(), it.prefix) }
        val routes = Cidr.complement(profile.routes, profile.lanPrefixes)
        routes.forEach { builder.addRoute(it.addressText(), it.prefix) }
        profile.dnsServers.forEach { builder.addDnsServer(it) }

        return builder.establish() ?: throw IllegalStateException("establish() 返回空")
    }

    private fun startForwarding(profile: TunnelProfile) {
        val dialer = LanForwarder.UdpSocketDialer { socket -> protect(socket) }
        val lan = LanForwarder(profile.lanPrefixes, dialer)
        dialer.attach(lan)
        lan.start()
        forwarder = lan
        LanBridge.attach(lan)
    }

    private fun watchNetwork(current: Long) {
        val watcher = NetworkMonitor(this) { network ->
            // 网络变化不是 TUN 失效：只通知 native 重新选择外层路径，绝不重启隧道。
            mainHandler.post {
                val ready = state as? State.Ready ?: return@post
                if (current != generation.get()) return@post
                // 空数组表示没有底层网络，null 表示交由系统选择默认网络。
                try {
                    if (!setUnderlyingNetworks(if (network == null) emptyArray() else arrayOf(network))) {
                        Log.w(TAG, "系统未接受 VPN 底层网络更新")
                    }
                } catch (error: RuntimeException) {
                    Log.w(TAG, "更新 VPN 底层网络失败", error)
                }
                val outcome = NativeBridge.onNetworkChanged(current)
                if (!outcome.succeeded()) Log.w(TAG, "通知节点网络变化失败：$outcome")
                val waiting = network == null
                if (waiting != ready.waitingForNetwork) {
                    transition(ready.copy(waitingForNetwork = waiting))
                }
            }
        }
        watcher.start()
        monitor = watcher
    }

    /** 启动失败的统一出口：释放已建立的资源并发布原因。 */
    private fun fail(current: Long, reason: String) {
        if (current != generation.get()) return
        transition(State.Failed(reason))
        stopSelf()
    }

    /** 更新状态、通知、广播与落盘；状态机之外不产生副作用。 */
    private fun transition(next: State) {
        if (next !is State.Starting && next !is State.Ready) release()
        state = next
        persist(next)
        promote(next)
        sendBroadcast(
            Intent(ACTION_STATE)
                .setPackage(packageName)
                .putExtra(EXTRA_STATE, next.json().toString()),
        )
    }

    /** 释放隧道资源；幂等，未建立过隧道时不做任何事。 */
    private fun release() {
        // 回调持有服务实例，撤销它不能等 `active`：启动失败时同样注册过，
        // 而 native 侧的全局引用不会随服务销毁自动释放。撤销是幂等的。
        runCatching { NativeBridge.registerProtect(null) }
        if (!active) return
        active = false
        generation.incrementAndGet()
        monitor?.stop()
        monitor = null
        forwarder?.stop()
        forwarder = null
        LanBridge.attach(null)
        runCatching { NativeBridge.stop() }
            .onFailure { Log.w(TAG, "停止节点失败：${it.message}") }
    }

    /** 写状态文件；界面进程读取同一份，避免依赖广播时序。 */
    private fun persist(next: State) {
        val target = File(filesDir, STATE_FILE)
        runCatching {
            val temporary = File(filesDir, "$STATE_FILE.tmp")
            temporary.writeText(next.json().toString())
            if (!temporary.renameTo(target)) {
                target.writeText(temporary.readText())
                temporary.delete()
            }
        }.onFailure { Log.w(TAG, "写入状态失败：${it.message}") }
    }

    /** 把状态写进常驻通知；失败只影响可见性，不影响状态机。 */
    private fun promote(next: State) {
        try {
            ServiceCompat.startForeground(
                this,
                NOTIFICATION_ID,
                buildNotification(next),
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
                    ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE
                } else {
                    0
                },
            )
        } catch (error: RuntimeException) {
            // 前台服务权限缺失或被系统限制时状态仍会落盘与广播。
            Log.w(TAG, "进入前台失败：${error.message}")
        }
    }

    private fun buildNotification(next: State): Notification {
        val open = PendingIntent.getActivity(
            this,
            0,
            Intent(this, MainActivity::class.java)
                .addFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP),
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )
        return NotificationCompat.Builder(this, CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_notification)
            .setContentTitle(getString(R.string.app_name))
            .setContentText(next.summary)
            .setContentIntent(open)
            // 常驻且不可清除；优先级低，只在状态变化时提醒一次。
            .setOngoing(true)
            .setAutoCancel(false)
            .setOnlyAlertOnce(true)
            .setShowWhen(false)
            .setPriority(NotificationCompat.PRIORITY_LOW)
            .setCategory(NotificationCompat.CATEGORY_SERVICE)
            .setVisibility(NotificationCompat.VISIBILITY_PUBLIC)
            .build()
    }

    private fun createChannel() {
        val manager = getSystemService(NotificationManager::class.java) ?: return
        manager.createNotificationChannel(
            NotificationChannel(
                CHANNEL_ID,
                getString(R.string.channel_vpn),
                NotificationManager.IMPORTANCE_LOW,
            ).apply {
                description = getString(R.string.channel_vpn_description)
                setShowBadge(false)
                lockscreenVisibility = Notification.VISIBILITY_PUBLIC
            },
        )
    }

    /** 服务的状态模型；[summary] 直接用于通知文案。 */
    sealed interface State {
        val summary: String

        /** 已停稳且原因对界面有意义的状态；销毁时不再改写成「已停止」。 */
        val isTerminal: Boolean get() = this !is Starting && this !is Ready && this !is Idle

        data object Idle : State {
            override val summary: String get() = "已停止"
        }

        data class Starting(val step: String) : State {
            override val summary: String get() = "正在启动：$step"
        }

        data class Ready(
            val generation: Long,
            val lanPrefixes: Int,
            val waitingForNetwork: Boolean = false,
        ) : State {
            override val summary: String
                get() = if (waitingForNetwork) "本机 VPN 已启动，等待网络恢复" else "本机 VPN 已启动"
        }

        data class Unauthorized(override val summary: String) : State

        data class Revoked(override val summary: String) : State

        data class Failed(override val summary: String) : State

        fun json(): JSONObject = JSONObject().apply {
            put(
                "state",
                when (this@State) {
                    is Idle -> "idle"
                    is Starting -> "starting"
                    is Ready -> "ready"
                    is Unauthorized -> "unauthorized"
                    is Revoked -> "revoked"
                    is Failed -> "failed"
                },
            )
            put("message", summary)
            if (this@State is Ready) {
                put("generation", generation)
                put("lanPrefixes", lanPrefixes)
                put("lan", LanBridge.statsJson())
            }
        }
    }

    companion object {
        private const val TAG = "BeeVpnService"

        /** 状态广播；只发给本应用，接收方用 RECEIVER_NOT_EXPORTED 注册。 */
        const val ACTION_STATE = "io.github.sunnysab.apiary.action.VPN_STATE"
        const val EXTRA_STATE = "state"

        /** 显式停止；见 [stop] 的说明。 */
        const val ACTION_STOP = "io.github.sunnysab.apiary.action.STOP"

        /** 节点自身配置；`tunnel.conf` 只描述 TUN，两者分工不同。 */
        const val NODE_CONFIG = "node.toml"

        /** 状态文件；界面进程直接读，避免依赖广播时序。 */
        const val STATE_FILE = "vpn-state.json"

        private const val CHANNEL_ID = "bee-vpn"
        private const val NOTIFICATION_ID = 1001

        /** 由界面进程启动；服务已在运行时是幂等的。 */
        fun start(context: android.content.Context) {
            ContextCompat.startForegroundService(
                context,
                Intent(context, BeeVpnService::class.java),
            )
        }

        /**
         * 停止隧道。
         *
         * 必须走显式 [ACTION_STOP] 而不是 `stopService`：VPN 服务被 system_server 绑定着
         * （VPN 会话本身就是一个 binder 连接），`stopService` 只会清掉 started 标志，
         * 不触发 `onDestroy`，隧道会一直活着。
         */
        fun stop(context: android.content.Context) {
            val intent = Intent(context, BeeVpnService::class.java).setAction(ACTION_STOP)
            checkNotNull(context.startService(intent)) { "无法停止 VPN 服务" }
        }
    }
}

private fun NativeBridge.Outcome.succeeded(): Boolean =
    this is NativeBridge.Outcome.Code && value == 0

/**
 * 内网转发的 JNI 接缝。
 *
 * bee-node 拿到 TUN 之后可以直接把需要转发的 IP 报文交给 [feed]，把 LAN 侧回包交给
 * [deliverInbound]；两条路径都只依赖本对象，不引用服务实例。转发器未运行时返回 0。
 */
object LanBridge {
    @Volatile
    private var forwarder: LanForwarder? = null

    /** 服务在建立隧道后注册；传 `null` 表示停止。 */
    fun attach(forwarder: LanForwarder?) {
        this.forwarder = forwarder
    }

    /**
     * 节点注册 LAN 回包的 sink。
     *
     * 回包最终要重新封装成 IP 包写回 TUN，而 TUN fd 在 native 手里；节点接管 TUN 后
     * 通过本方法把 sink 装进来。未安装时回包丢弃并计入 `droppedInbound`。
     */
    fun attachInbound(sink: LanForwarder.Inbound?) {
        forwarder?.attachInbound(sink)
    }

    /** JNI 入口：投递一个来自 TUN 的报文，返回 [LanForwarder.Verdict] 的序号。 */
    @JvmStatic
    fun feed(packet: ByteArray, length: Int): Int =
        forwarder?.feed(packet, length)?.ordinal ?: LanForwarder.Verdict.Stopped.ordinal

    /**
     * JNI 入口：LAN 侧回包，交给节点重新封装。
     *
     * 参数用原始字段而不是 [LanForwarder.FlowKey]，因为 JNI 侧只能安全地传基本类型与
     * 字节数组；四元组一致时才会匹配到已建立的连接。
     */
    @JvmStatic
    fun deliverInbound(
        protocol: Int,
        source: ByteArray,
        sourcePort: Int,
        destination: ByteArray,
        destinationPort: Int,
        payload: ByteArray,
        length: Int,
    ) {
        val forwarder = forwarder ?: return
        forwarder.deliverInbound(
            LanForwarder.flowKey(protocol, source, sourcePort, destination, destinationPort),
            payload,
            length,
        )
    }

    /** 供状态快照使用；未运行时返回 `null`。 */
    fun statsJson(): JSONObject? = forwarder?.stats()?.let { stats ->
        JSONObject().apply {
            put("active", stats.activeConnections)
            put("forwardedBytes", stats.forwardedBytes)
            put("receivedBytes", stats.receivedBytes)
            put("refused", stats.refused)
            put("droppedUnsupported", stats.droppedUnsupported)
            put("droppedMalformed", stats.droppedMalformed)
            put("droppedInbound", stats.droppedInbound)
            put("established", stats.establishedTotal)
        }
    }
}
