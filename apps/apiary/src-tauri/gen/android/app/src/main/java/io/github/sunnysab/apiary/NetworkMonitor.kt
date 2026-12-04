package io.github.sunnysab.apiary

import android.content.Context
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.os.Handler
import android.os.HandlerThread
import android.util.Log

/**
 * 默认网络监听。
 *
 * 只回答「默认网络是谁」；VPN 是否可用由 [BeeVpnService] 决定。网络切换不等于
 * TUN 失效，因此这里从不停止服务，只把新网络交给调用方。
 */
class NetworkMonitor(
    context: Context,
    private val listener: Listener,
) {
    fun interface Listener {
        /**
         * 默认网络变化。`network == null` 表示当前没有可用默认网络。
         * 回调可能重复，调用方自行去重。
         */
        fun onDefaultNetworkChanged(network: Network?)
    }

    private val connectivity =
        context.applicationContext.getSystemService(ConnectivityManager::class.java)
    private val thread = HandlerThread("bee-network").apply { start() }
    private val handler = Handler(thread.looper)

    /** 最近一次上报的网络，用于吞掉能力查询带来的重复回调。 */
    @Volatile
    private var reportedNetwork: Network? = null

    @Volatile
    private var started = false

    private val callback = object : ConnectivityManager.NetworkCallback() {
        override fun onAvailable(network: Network) = publish(network)

        override fun onLost(network: Network) = publish(connectivity.activeNetwork)

        override fun onCapabilitiesChanged(network: Network, capabilities: NetworkCapabilities) =
            publish(network)
    }

    fun start() {
        if (started) return
        started = true
        try {
            connectivity.registerDefaultNetworkCallback(callback, handler)
        } catch (error: RuntimeException) {
            // 注册失败（权限被收回）时退回周期查询，不让节点永远停在上一次网络。
            Log.w(TAG, "默认网络回调注册失败：${error.message}")
        }
    }

    fun stop() {
        if (!started) return
        started = false
        runCatching { connectivity.unregisterNetworkCallback(callback) }
        thread.quitSafely()
    }

    private fun publish(network: Network?) {
        if (!started) return
        val previous = reportedNetwork
        if (network != null && network == previous) return
        if (network == null && previous == null) return
        reportedNetwork = network
        listener.onDefaultNetworkChanged(network)
    }

    private companion object {
        const val TAG = "NetworkMonitor"
    }
}
