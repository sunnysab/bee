package io.github.sunnysab.apiary

/**
 * 最小 IP 报文解析：只提取转发需要的字段，不做校验和验证、不分片重组。
 *
 * 解析范围刻意收窄——LAN 转发只处理首片（或无分片）的 TCP/UDP。带分片的后续片没有
 * 传输层头部，按 [Result.Malformed] 丢弃并计数，避免把半截载荷送进 socket。
 */
internal object Packets {
    const val TCP = 6
    const val UDP = 17

    /**
     * LAN 侧回包的接收缓冲区上限，等于 UDP 负载的理论最大值。
     *
     * 每个 UDP 连接一条接收线程、一块缓冲区，所以分配按连接而不是按报文：隧道侧受 MTU
     * 1280 限制，这里留足空间是为了不悄悄截断 LAN 侧的大响应。
     */
    const val MAX_DATAGRAM = 65_507

    sealed interface Result {
        /** 可用于转发的报文。数组是原始报文的副本，不持有调用方的缓冲区。 */
        class Datagram(
            val protocol: Int,
            val source: ByteArray,
            val sourcePort: Int,
            val destination: ByteArray,
            val destinationPort: Int,
            val payload: ByteArray,
            val payloadLength: Int,
        ) : Result

        /** 不是 TCP/UDP（含 ICMP、ICMPv6、其它协议）。 */
        data object Unsupported : Result

        /** 长度、头部或分片字段无法安全解释。 */
        data object Malformed : Result
    }

    fun parse(packet: ByteArray, length: Int): Result {
        if (length <= 0 || length > packet.size) return Result.Malformed
        return when (packet[0].toInt() shr 4) {
            4 -> parseIpv4(packet, length)
            6 -> parseIpv6(packet, length)
            else -> Result.Malformed
        }
    }

    private fun parseIpv4(packet: ByteArray, length: Int): Result {
        if (length < 20) return Result.Malformed
        val headerLength = (packet[0].toInt() and 0x0f) * 4
        if (headerLength < 20 || headerLength > length) return Result.Malformed
        val totalLength = u16(packet, 2)
        if (totalLength < headerLength || totalLength > length) return Result.Malformed
        // 分片偏移非零或 MF 置位：不重组，直接丢弃。
        val fragment = u16(packet, 6)
        if (fragment and 0x3fff != 0) return Result.Malformed

        val protocol = packet[9].toInt() and 0xff
        if (protocol != TCP && protocol != UDP) return Result.Unsupported
        val source = packet.copyOfRange(12, 16)
        val destination = packet.copyOfRange(16, 20)
        return transport(packet, headerLength, totalLength, protocol, source, destination)
    }

    private fun parseIpv6(packet: ByteArray, length: Int): Result {
        if (length < 40) return Result.Malformed
        val payloadLength = u16(packet, 4)
        val end = 40 + payloadLength
        if (end > length) return Result.Malformed

        var nextHeader = packet[6].toInt() and 0xff
        var offset = 40
        // 逐个跳过固定长度扩展头；遇到分片头或未知头即放弃。
        while (nextHeader == 0 || nextHeader == 43 || nextHeader == 60) {
            if (offset + 8 > end) return Result.Malformed
            val size = (packet[offset + 1].toInt() and 0xff) * 8 + 8
            nextHeader = packet[offset].toInt() and 0xff
            offset += size
            if (offset > end) return Result.Malformed
        }
        if (nextHeader == 44) return Result.Malformed
        if (nextHeader != TCP && nextHeader != UDP) return Result.Unsupported

        val source = packet.copyOfRange(8, 24)
        val destination = packet.copyOfRange(24, 40)
        return transport(packet, offset, end, nextHeader, source, destination)
    }

    private fun transport(
        packet: ByteArray,
        offset: Int,
        end: Int,
        protocol: Int,
        source: ByteArray,
        destination: ByteArray,
    ): Result {
        if (offset + 8 > end) return Result.Malformed
        val sourcePort = u16(packet, offset)
        val destinationPort = u16(packet, offset + 2)
        val headerLength = when (protocol) {
            TCP -> {
                if (offset + 20 > end) return Result.Malformed
                ((packet[offset + 12].toInt() and 0xf0) shr 4) * 4
            }
            else -> 8
        }
        if (headerLength < 8 || offset + headerLength > end) return Result.Malformed
        val start = offset + headerLength
        val payload = packet.copyOfRange(start, end)
        return Result.Datagram(
            protocol = protocol,
            source = source,
            sourcePort = sourcePort,
            destination = destination,
            destinationPort = destinationPort,
            payload = payload,
            payloadLength = payload.size,
        )
    }

    private fun u16(packet: ByteArray, offset: Int): Int =
        ((packet[offset].toInt() and 0xff) shl 8) or (packet[offset + 1].toInt() and 0xff)
}
