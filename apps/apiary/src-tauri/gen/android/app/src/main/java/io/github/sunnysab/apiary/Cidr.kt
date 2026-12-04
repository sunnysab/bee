package io.github.sunnysab.apiary

import java.net.InetAddress

/**
 * 一个 CIDR 值，IPv4 与 IPv6 共用。
 *
 * 同时保留两个字节串：调用方写的**地址**（主机位原样，用于 `Builder.addAddress`）与
 * 由它导出的**网络前缀**（主机位清零，用于比较、包含与补集运算）。二者只差主机位，
 * 因此 `text()` 给地址、`networkText()` 给前缀，路由表与地址表各取所需。
 *
 * 只做字节运算，不做名称解析：`parse` 先走字符白名单，绝不触发 DNS。
 */
class Cidr private constructor(
    private val address: ByteArray,
    val prefix: Int,
) {
    init {
        require(address.size == 4 || address.size == 16) { "只支持 IPv4/IPv6" }
        require(prefix in 0..address.size * 8) { "前缀长度越界：$prefix" }
    }

    private val bitCount: Int = address.size * 8

    /** 主机位清零后的网络前缀；比较与运算只用它。 */
    private val network: ByteArray = address.copyOf().also { maskHostBits(it, prefix) }

    val isIpv6: Boolean get() = address.size == 16

    /** 调用方写的地址加前缀，例如 `172.29.3.7/16`；用于 TUN 地址。 */
    fun text(): String = "${addressText()}/$prefix"

    /** 网络地址加前缀，例如 `172.29.0.0/16`；用于路由与日志。 */
    fun networkText(): String = "${networkAddressText()}/$prefix"

    fun addressText(): String = render(address)

    /** 地址字节的副本；构造路由或拼接其他 Cidr 时使用。 */
    fun addressBytes(): ByteArray = address.copyOf()

    private fun networkAddressText(): String = render(network)

    /** 本前缀是否完整包含 [other]；不同地址族一律为假。 */
    fun contains(other: Cidr): Boolean =
        network.size == other.network.size &&
            prefix <= other.prefix &&
            sameBits(other, prefix)

    /** 两者是否有交集：互相包含即相交。 */
    fun overlaps(other: Cidr): Boolean = contains(other) || other.contains(this)

    /**
     * 从本前缀里减去 [other]，返回覆盖剩余地址的最小 CIDR 列表。
     *
     * 与自身不相交时原样返回；包含自身时返回空；部分重叠时二分递归，每层前缀加一，
     * 因此一定终止。
     */
    fun subtract(other: Cidr): List<Cidr> {
        if (!overlaps(other)) return listOf(this)
        if (other.prefix <= prefix || prefix == bitCount) return emptyList()
        return child(0).subtract(other) + child(1).subtract(other)
    }

    /** 把前缀中第 `prefix` 位置 0/1，得到长度为 `prefix + 1` 的子前缀。 */
    private fun child(bit: Int): Cidr {
        val half = network.copyOf()
        val index = prefix / 8
        val shift = 7 - prefix % 8
        half[index] = (half[index].toInt() and (1 shl shift).inv()).toByte()
        if (bit == 1) half[index] = (half[index].toInt() or (1 shl shift)).toByte()
        return Cidr(half, prefix + 1)
    }

    private fun sameBits(other: Cidr, length: Int): Boolean {
        val full = length / 8
        for (index in 0 until full) {
            if (network[index] != other.network[index]) return false
        }
        val remaining = length % 8
        if (remaining == 0) return true
        val mask = (0xff shl (8 - remaining)) and 0xff
        return (network[full].toInt() and mask) == (other.network[full].toInt() and mask)
    }

    override fun equals(other: Any?): Boolean =
        other is Cidr && prefix == other.prefix && network.contentEquals(other.network)

    override fun hashCode(): Int = 31 * network.contentHashCode() + prefix

    override fun toString(): String = networkText()

    companion object {
        /** 解析字面量；含主机名、空段或非法字符时返回 `null`。 */
        fun parse(value: String): Cidr? {
            val text = value.trim()
            if (text.isEmpty()) return null
            val slash = text.indexOf('/')
            val address = if (slash < 0) text else text.substring(0, slash)
            val length = if (slash < 0) null else text.substring(slash + 1).toIntOrNull()
            if (slash >= 0 && length == null) return null
            val raw = literal(address) ?: return null
            val prefix = length ?: raw.size * 8
            if (prefix !in 0..raw.size * 8) return null
            return Cidr(raw, prefix)
        }

        /** 由已解析的地址字节与长度构造。 */
        fun of(address: ByteArray, prefix: Int): Cidr = Cidr(address.copyOf(), prefix)

        /** 没写前缀时补成单主机前缀；`dns` 这类纯地址用它校验。 */
        fun host(value: String): Cidr? = parse(value)?.let { Cidr(it.address, it.bitCount) }

        /** 批量解析，非法项被忽略。 */
        fun parseAll(values: Iterable<String>): List<Cidr> = values.mapNotNull { parse(it) }

        /**
         * 路由表 = 需要穿越 overlay 的前缀 减去 已发布的 LAN 前缀。
         *
         * 用补集而不是 `Builder.excludeRoute`（API 33 才有），结果仍然只覆盖必须走隧道的
         * 地址；本机访问自己内网时直接走物理网络。
         */
        fun complement(routes: List<Cidr>, excluded: List<Cidr>): List<Cidr> = routes
            .flatMap { route ->
                excluded.fold(listOf(route)) { remaining, lan ->
                    remaining.flatMap { it.subtract(lan) }
                }
            }
            .distinct()

        /** 先做字符白名单，再交给 `InetAddress`，避免 `getByName` 走解析器。 */
        private fun literal(text: String): ByteArray? {
            val ipv6 = text.contains(':')
            val allowed = if (ipv6) "0123456789abcdefABCDEF:." else "0123456789."
            if (text.isEmpty() || text.any { it !in allowed }) return null
            if (!ipv6) {
                val octets = IPV4.matchEntire(text)?.groupValues?.drop(1) ?: return null
                // 拒绝 `010` 这类前导零：不同解析器对八进制的解释不一致。
                if (octets.any { it.length > 1 && it.startsWith("0") }) return null
                if (octets.any { it.toInt() > 255 }) return null
            } else if (text.contains(":::")) {
                return null
            }
            return try {
                InetAddress.getByName(text).address
            } catch (error: Exception) {
                null
            }
        }

        private fun maskHostBits(bytes: ByteArray, prefix: Int) {
            val full = prefix / 8
            if (full >= bytes.size) return
            val remaining = prefix % 8
            bytes[full] = if (remaining == 0) {
                0
            } else {
                ((bytes[full].toInt() and (0xff shl (8 - remaining))) and 0xff).toByte()
            }
            for (index in full + 1 until bytes.size) bytes[index] = 0
        }

        private fun render(bytes: ByteArray): String =
            InetAddress.getByAddress(bytes).hostAddress.orEmpty()

        private val IPV4 = Regex("""^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$""")
    }
}
