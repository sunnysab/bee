package io.github.sunnysab.apiary

import android.content.Context
import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.os.Build
import android.os.Handler
import android.os.HandlerThread
import android.util.Log

/** 监听 VPN 底层网络及其地址、路由和 DNS 变化，隧道生命周期由服务管理。 */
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
    private var registered: ConnectivityManager.NetworkCallback? = null

    // 仅由监听线程访问，区分尚未查询和已确认离线。
    private var reported = false
    private var current: Network? = null
    private var properties: LinkProperties? = null

    private val bestNetwork = object : ConnectivityManager.NetworkCallback() {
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

    // Android 12 之前只能监听所有匹配项，等回调返回后再选择底层网络。
    private val availableNetworks = object : ConnectivityManager.NetworkCallback() {
        override fun onAvailable(network: Network) = scheduleRefresh()
        override fun onLost(network: Network) = scheduleRefresh()
        override fun onCapabilitiesChanged(network: Network, capabilities: NetworkCapabilities) =
            scheduleRefresh()
        override fun onLinkPropertiesChanged(network: Network, linkProperties: LinkProperties) =
            scheduleRefresh()
    }

    private val refreshTask = Runnable { refresh() }

    private fun scheduleRefresh() {
        handler.removeCallbacks(refreshTask)
        handler.post(refreshTask)
    }

    fun start() {
        if (started) return
        started = true
        // 默认网络回调可能返回本应用建立的 VPN，不能将它设为自己的底层网络。
        val request = NetworkRequest.Builder()
            .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
            .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
            .build()
        try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                connectivity.registerBestMatchingNetworkCallback(request, bestNetwork, handler)
                registered = bestNetwork
            } else {
                connectivity.registerNetworkCallback(request, availableNetworks, handler)
                registered = availableNetworks
            }
        } catch (error: RuntimeException) {
            Log.w(TAG, "默认网络回调注册失败，改用定期查询", error)
        }
        // 离线启动时系统不会发出 onAvailable。
        handler.post { if (!reported) refresh() }
    }

    fun stop() {
        if (!started) return
        started = false
        registered?.let { runCatching { connectivity.unregisterNetworkCallback(it) } }
        thread.quitSafely()
    }

    // 旧版系统及回调注册失败时，应用看到的默认网络可能是自己的 VPN。
    @Suppress("DEPRECATION")
    private fun selectUnderlay(): Network? {
        fun eligible(network: Network): Boolean {
            val capabilities = connectivity.getNetworkCapabilities(network) ?: return false
            return capabilities.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET) &&
                capabilities.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
        }

        connectivity.activeNetwork?.takeIf(::eligible)?.let { return it }
        val networks = connectivity.allNetworks
        return current?.takeIf { it in networks && eligible(it) }
            ?: networks.firstOrNull(::eligible)
    }

    private fun refresh() {
        if (!started) return
        try {
            val network = if (registered === bestNetwork) {
                connectivity.activeNetwork?.takeIf {
                    connectivity.getNetworkCapabilities(it)
                        ?.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN) == true
                }
            } else {
                selectUnderlay()
            }
            publish(network, network?.let { connectivity.getLinkProperties(it) })
        } catch (error: RuntimeException) {
            Log.w(TAG, "无法查询默认网络：${error.message}")
        }
        if (registered == null && started) handler.postDelayed(refreshTask, POLL_INTERVAL_MS)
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
