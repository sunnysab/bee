package io.github.sunnysab.apiary

import java.io.File

/**
 * 建立 TUN 所需的参数，来自节点写入的 `files/tunnel.conf`。
 *
 * 这里不猜任何默认值：地址、DNS 与已发布的 LAN 前缀都由节点在配置同步后落盘，
 * 缺失或非法时服务停在「缺少节点配置」，界面据此提示，而不是拿一套假参数占住 VPN。
 *
 * 文件格式（`#` 起注释，空行忽略，键可重复）：
 * ```
 * address=172.29.12.3/16     # 本机 overlay 地址，必需，可多条
 * address=fd42:6::a/64
 * route=172.29.0.0/16        # 交给 TUN 的前缀；缺省取各 address 的网络前缀
 * dns=172.29.12.1            # 缺省不设置 DNS
 * lan=192.168.1.0/24         # 本机发布到 overlay 的 LAN 前缀，可多条
 * ```
 * MTU 固定 1280（IPv6 最小链路 MTU），不接受配置覆盖。
 */
internal data class TunnelProfile(
    val addresses: List<Cidr>,
    val routes: List<Cidr>,
    val dnsServers: List<String>,
    val lanPrefixes: List<Cidr>,
) {
    companion object {
        const val FILE_NAME = "tunnel.conf"

        /** IPv6 最小链路 MTU，与 bee-node 的 TUN 设备一致。 */
        const val MTU = 1280

        fun load(directory: File): Result<TunnelProfile> {
            val file = File(directory, FILE_NAME)
            if (!file.isFile) return Result.failure(MissingConfig(FILE_NAME))
            return runCatching { parse(file.readLines()) }
        }

        fun parse(lines: List<String>): TunnelProfile {
            val addresses = mutableListOf<Cidr>()
            val routes = mutableListOf<Cidr>()
            val dns = mutableListOf<String>()
            val lan = mutableListOf<Cidr>()

            lines.forEachIndexed { index, raw ->
                val line = raw.substringBefore('#').trim()
                if (line.isEmpty()) return@forEachIndexed
                val separator = line.indexOf('=')
                require(separator > 0) { "第 ${index + 1} 行缺少 '='：$raw" }
                val key = line.substring(0, separator).trim()
                val value = line.substring(separator + 1).trim()
                when (key) {
                    "address" -> addresses += prefix(value, index)
                    "route" -> routes += prefix(value, index)
                    "lan" -> lan += prefix(value, index)
                    "dns" -> dns += value
                    else -> throw IllegalArgumentException("第 ${index + 1} 行未知键：$key")
                }
            }

            require(addresses.isNotEmpty()) { "缺少 address" }
            require(dns.all { Cidr.host(it) != null }) { "dns 必须是 IP 字面量" }
            return TunnelProfile(
                addresses = addresses.distinct(),
                // 未写 route 时，接管本机地址所在的前缀。
                routes = (routes.ifEmpty { addresses.map { Cidr.of(it.addressBytes(), it.prefix) } })
                    .distinct(),
                dnsServers = dns.distinct(),
                lanPrefixes = lan.distinct(),
            )
        }

        private fun prefix(value: String, index: Int): Cidr =
            Cidr.parse(value) ?: throw IllegalArgumentException("第 ${index + 1} 行不是合法前缀：$value")
    }

    /** 配置文件缺失；与「格式错误」分开，界面提示不同。 */
    class MissingConfig(val name: String) : IllegalStateException("缺少 $name")
}
