package io.github.sunnysab.apiary

import android.util.Log
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.util.Collections
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.ScheduledExecutorService
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong

/**
 * 用户态内网转发：把目标落在已发布 LAN 前缀上的 TCP/UDP 流量交给普通 socket。
 *
 * 边界与取舍：
 * - 只处理 IPv4/IPv6 的无分片 TCP/UDP。ICMP（IPv4 proto 1、IPv6 next header 58）
 *   与带分片的报文直接丢弃并计数——overlay 的 ICMP 由 bee-node 自己应答，本转发器
 *   不重组、不猜测。
 * - 本类只负责策略与连接状态机：前缀匹配、并发上限、空闲回收、计数。报文的进出由
 *   bee-node 通过 [feed] 与 [deliverInbound] 接线，拨号由注入的 [Dialer] 完成。
 * - 全部连接共享 [maxConnections] 个槽位，超出的请求立刻拒绝并计数，绝不排队。
 */
class LanForwarder(
    private val lanPrefixes: List<Cidr>,
    private val dialer: Dialer,
    private val maxConnections: Int = DEFAULT_MAX_CONNECTIONS,
    private val idleTimeoutMs: Long = DEFAULT_IDLE_TIMEOUT_MS,
    private val now: () -> Long = System::currentTimeMillis,
) {
    /** 一条出站连接的标识：协议与四元组。可变数组不对外暴露。 */
    class FlowKey internal constructor(
        val protocol: Int,
        private val source: ByteArray,
        val sourcePort: Int,
        private val destination: ByteArray,
        val destinationPort: Int,
    ) {
        fun destinationText(): String =
            InetAddress.getByAddress(destination).hostAddress.orEmpty()

        /** 目标地址字节的副本，供拨号使用。 */
        fun destinationBytes(): ByteArray = destination.copyOf()

        override fun equals(other: Any?): Boolean =
            other is FlowKey &&
                protocol == other.protocol &&
                sourcePort == other.sourcePort &&
                destinationPort == other.destinationPort &&
                source.contentEquals(other.source) &&
                destination.contentEquals(other.destination)

        override fun hashCode(): Int {
            var result = protocol
            result = 31 * result + sourcePort
            result = 31 * result + destinationPort
            result = 31 * result + source.contentHashCode()
            result = 31 * result + destination.contentHashCode()
            return result
        }
    }

    /** 连接状态机；`Closing` 只作为瞬态，表里不会留下它。 */
    enum class State { Dialing, Established, Closing }

    /** 出站 socket 的抽象。实现方负责把 [send] 的字节写进真实 socket。 */
    interface Relay {
        /** 写入一段载荷，返回实际写出的字节数；返回负数表示连接已不可用。 */
        fun send(payload: ByteArray, length: Int): Int

        fun close()
    }

    /** 负责建立连接。返回 `null` 表示该协议当前没有可用实现（例如 TCP 会话栈）。 */
    fun interface Dialer {
        fun open(key: FlowKey): Relay?
    }

    /** 从 LAN 侧回来的载荷；由节点负责重新封装成 IP 包写回 TUN。 */
    fun interface Inbound {
        fun deliver(key: FlowKey, payload: ByteArray, length: Int)
    }

    /** [feed] 的判定结果，便于调用方做策略统计。 */
    enum class Verdict {
        /** 已交给 relay。 */
        Forwarded,

        /** 目标不在任何 LAN 前缀里，不属于本转发器。 */
        NotLan,

        /** ICMP 或其它非 TCP/UDP 协议，按设计丢弃。 */
        UnsupportedProtocol,

        /** 报文过短、头部字段非法或带分片。 */
        Malformed,

        /** 并发已满，或该协议没有实现。 */
        Refused,

        /** 转发器未运行。 */
        Stopped,
    }

    /** 对外快照；读取时一并给出，避免调用方拼装不一致的数值。 */
    data class Stats(
        val activeConnections: Int,
        val forwardedBytes: Long,
        val receivedBytes: Long,
        val refused: Int,
        val droppedUnsupported: Int,
        val droppedMalformed: Int,
        val droppedInbound: Int,
        val establishedTotal: Long,
    )

    private class Flow(val key: FlowKey, val relay: Relay) {
        var state = State.Dialing
        var lastActivity = 0L
    }

    private val flows = Collections.synchronizedMap(HashMap<FlowKey, Flow>())

    private val forwardedBytes = AtomicLong()
    private val receivedBytes = AtomicLong()
    private val refused = AtomicInteger()
    private val droppedUnsupported = AtomicInteger()
    private val droppedMalformed = AtomicInteger()
    private val droppedInbound = AtomicInteger()
    private val establishedTotal = AtomicLong()

    /** 空闲回收线程；[start] 创建、[stop] 关闭，便于同一个实例重复启停。 */
    private var reaper: ScheduledExecutorService? = null

    @Volatile
    private var running = false

    /** LAN 侧回包的接收者；节点接线后设置。未设置时回包丢弃并计数。 */
    @Volatile
    var inbound: Inbound? = null

    fun start() {
        if (running) return
        running = true
        val period = (idleTimeoutMs / 4).coerceIn(1_000L, 30_000L)
        reaper = Executors.newSingleThreadScheduledExecutor { task ->
            Thread(task, "bee-lan-reaper").apply { isDaemon = true }
        }.also { executor ->
            executor.scheduleWithFixedDelay({ reap() }, period, period, TimeUnit.MILLISECONDS)
        }
    }

    fun stop() {
        if (!running) return
        running = false
        reaper?.shutdownNow()
        reaper = null
        val snapshot = synchronized(flows) { flows.values.toList() }
        flows.clear()
        snapshot.forEach { close(it) }
    }

    /** 投递一个来自 TUN 的报文；`length` 是有效字节数，允许小于数组长度。 */
    fun feed(packet: ByteArray, length: Int): Verdict {
        if (!running) return Verdict.Stopped
        when (val parsed = Packets.parse(packet, length)) {
            is Packets.Result.Malformed -> {
                droppedMalformed.incrementAndGet()
                return Verdict.Malformed
            }
            is Packets.Result.Unsupported -> {
                droppedUnsupported.incrementAndGet()
                return Verdict.UnsupportedProtocol
            }
            is Packets.Result.Datagram -> {
                val destination = Cidr.of(parsed.destination, parsed.destination.size * 8)
                if (lanPrefixes.none { it.contains(destination) }) return Verdict.NotLan
                return dispatch(parsed)
            }
        }
    }

    fun stats(): Stats = Stats(
        activeConnections = flows.size,
        forwardedBytes = forwardedBytes.get(),
        receivedBytes = receivedBytes.get(),
        refused = refused.get(),
        droppedUnsupported = droppedUnsupported.get(),
        droppedMalformed = droppedMalformed.get(),
        droppedInbound = droppedInbound.get(),
        establishedTotal = establishedTotal.get(),
    )

    /** 设置回包接收者；节点接线后调用。 */
    fun attachInbound(target: Inbound?) {
        inbound = target
    }

    /** LAN 侧回包入口；由 [Dialer] 的实现调用。 */
    fun deliverInbound(key: FlowKey, payload: ByteArray, length: Int) {
        val flow = flows[key]
        if (flow == null || flow.state != State.Established) {
            droppedInbound.incrementAndGet()
            return
        }
        flow.lastActivity = now()
        receivedBytes.addAndGet(length.toLong())
        val target = inbound
        if (target == null) {
            droppedInbound.incrementAndGet()
            return
        }
        target.deliver(key, payload, length)
    }

    private fun dispatch(datagram: Packets.Result.Datagram): Verdict {
        val key = FlowKey(
            datagram.protocol,
            datagram.source,
            datagram.sourcePort,
            datagram.destination,
            datagram.destinationPort,
        )
        flows[key]?.let { existing ->
            existing.lastActivity = now()
            return write(existing, datagram)
        }

        if (flows.size >= maxConnections) {
            refused.incrementAndGet()
            return Verdict.Refused
        }

        val relay = dialer.open(key)
        if (relay == null) {
            // 协议没有实现或目标不可达：不占用槽位。
            refused.incrementAndGet()
            return Verdict.Refused
        }
        val flow = Flow(key, relay).apply {
            state = State.Established
            lastActivity = now()
        }
        flows[key] = flow
        establishedTotal.incrementAndGet()
        return write(flow, datagram)
    }

    private fun write(flow: Flow, datagram: Packets.Result.Datagram): Verdict {
        val written = flow.relay.send(datagram.payload, datagram.payloadLength)
        if (written < 0) {
            closeAndRemove(flow.key)
            refused.incrementAndGet()
            return Verdict.Refused
        }
        forwardedBytes.addAndGet(written.toLong())
        return Verdict.Forwarded
    }

    private fun reap() {
        val deadline = now() - idleTimeoutMs
        val expired = synchronized(flows) {
            flows.values.filter { it.lastActivity < deadline }.map { it.key }
        }
        expired.forEach { closeAndRemove(it) }
    }

    private fun closeAndRemove(key: FlowKey) {
        val flow = flows.remove(key) ?: return
        close(flow)
    }

    private fun close(flow: Flow) {
        flow.state = State.Closing
        runCatching { flow.relay.close() }
            .onFailure { Log.w(TAG, "关闭 ${flow.key.destinationText()} 失败：${it.message}") }
    }

    /**
     * UDP 拨号实现：每条连接一个已 `protect` 的 datagram socket，接收线程把回包交给
     * [deliverInbound]。TCP 需要节点侧会话栈，这里返回 `null`，计入拒绝。
     */
    class UdpSocketDialer(
        private val protect: (DatagramSocket) -> Boolean,
    ) : Dialer {
        private val workers: ExecutorService = Executors.newCachedThreadPool { task ->
            Thread(task, "bee-lan-udp").apply { isDaemon = true }
        }

        @Volatile
        private var forwarder: LanForwarder? = null

        /** 绑定回包出口；必须在 [LanForwarder.start] 之前调用。 */
        fun attach(forwarder: LanForwarder) {
            this.forwarder = forwarder
        }

        override fun open(key: FlowKey): Relay? {
            if (key.protocol != Packets.UDP) return null
            val socket = try {
                DatagramSocket()
            } catch (error: Exception) {
                Log.w(TAG, "创建 UDP socket 失败：${error.message}")
                return null
            }
            if (!protect(socket)) {
                socket.close()
                return null
            }
            return try {
                socket.connect(InetAddress.getByAddress(key.destinationBytes()), key.destinationPort)
                workers.execute { receiveLoop(key, socket) }
                UdpRelay(key, socket)
            } catch (error: Exception) {
                Log.w(TAG, "连接 ${key.destinationText()} 失败：${error.message}")
                socket.close()
                null
            }
        }

        private fun receiveLoop(key: FlowKey, socket: DatagramSocket) {
            val buffer = ByteArray(Packets.MAX_DATAGRAM)
            while (!socket.isClosed) {
                try {
                    val packet = DatagramPacket(buffer, buffer.size)
                    socket.receive(packet)
                    forwarder?.deliverInbound(key, buffer, packet.length)
                } catch (error: Exception) {
                    if (!socket.isClosed) Log.w(TAG, "UDP 接收中断：${error.message}")
                    return
                }
            }
        }

        private inner class UdpRelay(
            private val key: FlowKey,
            private val socket: DatagramSocket,
        ) : Relay {
            override fun send(payload: ByteArray, length: Int): Int = try {
                socket.send(DatagramPacket(payload, length))
                length
            } catch (error: Exception) {
                Log.d(TAG, "向 ${key.destinationText()} 发送失败：${error.message}")
                -1
            }

            override fun close() {
                socket.close()
            }
        }
    }

    companion object {
        private const val TAG = "LanForwarder"
        private const val DEFAULT_MAX_CONNECTIONS = 256
        private const val DEFAULT_IDLE_TIMEOUT_MS = 300_000L

        /** 由原始字段构造连接标识；JNI 侧没有 Kotlin 构造函数，用它适配。 */
        fun flowKey(
            protocol: Int,
            source: ByteArray,
            sourcePort: Int,
            destination: ByteArray,
            destinationPort: Int,
        ): FlowKey = FlowKey(protocol, source.copyOf(), sourcePort, destination.copyOf(), destinationPort)
    }
}
