package io.github.sunnysab.apiary

import android.content.Context
import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.Network
import android.os.Handler
import android.os.HandlerThread
import android.util.Log

/** 监听默认网络及其地址、路由和 DNS 变化，隧道生命周期由服务管理。 */
class NetworkMonitor(
    context: Context,
    private val listener: (Network?) -> Unit,
) {
    private val connectivity =
        context.applicationContext.getSystemService(ConnectivityManager::class.java)
    private val thread = HandlerThread("bee-network").apply { start() }
    private val handler = Handler(thread.looper)

    @Volatile
    private var started = false
    private var registered = false

    // 仅由监听线程访问，区分尚未查询和已确认离线。
    private var reported = false
    private var current: Network? = null
    private var properties: LinkProperties? = null

    private val callback = object : ConnectivityManager.NetworkCallback() {
        override fun onAvailable(network: Network) {
            if (network != current) publish(network, null)
        }

        override fun onLost(network: Network) {
            if (network == current) publish(null, null)
        }

        override fun onLinkPropertiesChanged(network: Network, linkProperties: LinkProperties) {
            if (network == current) publish(network, linkProperties)
        }
    }

    fun start() {
        if (started) return
        started = true
        try {
            connectivity.registerDefaultNetworkCallback(callback, handler)
            registered = true
        } catch (error: RuntimeException) {
            Log.w(TAG, "默认网络回调注册失败，改用定期查询", error)
        }
        // 离线启动时系统不会发出 onAvailable。
        handler.post { refresh() }
    }

    fun stop() {
        if (!started) return
        started = false
        if (registered) runCatching { connectivity.unregisterNetworkCallback(callback) }
        thread.quitSafely()
    }

    private fun refresh() {
        if (!started) return
        try {
            val network = connectivity.activeNetwork
            publish(network, network?.let { connectivity.getLinkProperties(it) })
        } catch (error: RuntimeException) {
            Log.w(TAG, "无法查询默认网络：${error.message}")
        }
        if (!registered && started) handler.postDelayed({ refresh() }, POLL_INTERVAL_MS)
    }

    private fun publish(network: Network?, next: LinkProperties?) {
        if (!started) return
        val previous = properties
        // onAvailable 后的首次链路回调只补齐属性，避免重复通知节点。
        val changed = !reported || network != current ||
            (previous != null && next != null &&
                (previous.interfaceName != next.interfaceName ||
                    previous.linkAddresses != next.linkAddresses ||
                    previous.routes != next.routes ||
                    previous.dnsServers != next.dnsServers))
        reported = true
        if (network != current || next != null) properties = next
        current = network
        if (changed) listener(network)
    }

    private companion object {
        const val TAG = "NetworkMonitor"
        const val POLL_INTERVAL_MS = 5_000L
    }
}
