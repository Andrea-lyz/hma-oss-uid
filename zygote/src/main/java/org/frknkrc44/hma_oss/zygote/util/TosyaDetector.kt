package org.frknkrc44.hma_oss.zygote.util

import android.annotation.SuppressLint
import android.os.SystemClock
import android.system.Os
import android.system.OsConstants
import android.system.StructTimeval
import java.io.FileDescriptor
import java.net.SocketAddress
import java.nio.ByteBuffer
import java.nio.ByteOrder

/**
 * Probes whether the Tosya GKI kernel module is currently loaded.
 *
 * Tosya removes itself from /sys/module and /proc/modules (kobject_del + list_del),
 * so presence is detected via a read-only Generic Netlink CTRL_CMD_GETFAMILY query
 * for the "tosya" family name.
 */
object TosyaDetector {
    private const val NETLINK_GENERIC = 16
    private const val GENL_ID_CTRL = 0x10
    private const val NLM_F_REQUEST = 0x01
    private const val NLMSG_ERROR = 0x02
    private const val CTRL_CMD_NEWFAMILY = 1
    private const val CTRL_CMD_GETFAMILY = 3
    private const val CTRL_ATTR_FAMILY_NAME = 2
    private const val FAMILY_NAME = "tosya"
    private const val CACHE_TTL_MS = 3_000L

    @Volatile
    private var cachedLoaded = false

    @Volatile
    private var lastCheckedAtMs = 0L

    @Volatile
    private var probeOverride: (() -> Boolean)? = null

    internal fun setProbeForTest(probe: (() -> Boolean)?) {
        probeOverride = probe
        lastCheckedAtMs = 0L
    }

    fun isLoaded(forceRefresh: Boolean = false): Boolean {
        probeOverride?.let { return it() }
        val now = runCatching { SystemClock.elapsedRealtime() }.getOrElse { System.currentTimeMillis() }
        val last = lastCheckedAtMs
        if (!forceRefresh && last != 0L && now - last < CACHE_TTL_MS) {
            return cachedLoaded
        }
        val detected = probeNetlinkFamily()
        cachedLoaded = detected
        lastCheckedAtMs = now
        return detected
    }

    @SuppressLint("PrivateApi")
    private fun probeNetlinkFamily(): Boolean {
        var fd: FileDescriptor? = null
        return try {
            val addrClass = Class.forName("android.system.NetlinkSocketAddress")
            val ctor = addrClass.getDeclaredConstructor(Int::class.javaPrimitiveType, Int::class.javaPrimitiveType)
            ctor.isAccessible = true
            val kernelAddr = ctor.newInstance(0, 0) as SocketAddress

            fd = Os.socket(OsConstants.AF_NETLINK, OsConstants.SOCK_DGRAM, NETLINK_GENERIC)
            runCatching {
                Os.setsockoptTimeval(fd, OsConstants.SOL_SOCKET, OsConstants.SO_RCVTIMEO, StructTimeval.fromMillis(150L))
                Os.setsockoptTimeval(fd, OsConstants.SOL_SOCKET, OsConstants.SO_SNDTIMEO, StructTimeval.fromMillis(150L))
            }

            // nlmsghdr (16) + genlmsghdr (4) + nlattr(4 + 6 bytes "tosya\0" padded to 8) = 32 bytes
            val nameBytes = (FAMILY_NAME + "\u0000").toByteArray(Charsets.US_ASCII)
            val attrLen = 4 + nameBytes.size
            val alignedAttrLen = (attrLen + 3) and 3.inv()
            val totalLen = 16 + 4 + alignedAttrLen
            val req = ByteBuffer.allocate(totalLen).order(ByteOrder.nativeOrder()).apply {
                putInt(totalLen)                  // nlmsg_len
                putShort(GENL_ID_CTRL.toShort())  // nlmsg_type
                putShort(NLM_F_REQUEST.toShort()) // nlmsg_flags
                putInt(1)                         // nlmsg_seq
                putInt(0)                         // nlmsg_pid
                put(CTRL_CMD_GETFAMILY.toByte())  // genl cmd
                put(1.toByte())                   // genl version
                putShort(0.toShort())             // genl reserved
                putShort(attrLen.toShort())       // nla_len
                putShort(CTRL_ATTR_FAMILY_NAME.toShort()) // nla_type
                put(nameBytes)
            }.array()

            val sent = Os.sendto(fd, req, 0, req.size, 0, kernelAddr)
            if (sent != req.size) return false

            val resp = ByteArray(1024)
            val n = Os.read(fd, resp, 0, resp.size)
            if (n < 20) return false
            val buf = ByteBuffer.wrap(resp, 0, n).order(ByteOrder.nativeOrder())
            val respLen = buf.int
            val respType = buf.short.toInt() and 0xffff
            buf.short // flags
            buf.int   // seq
            buf.int   // pid
            if (respLen < 20 || respType == NLMSG_ERROR) return false
            val genlCmd = buf.get().toInt() and 0xff
            respType == GENL_ID_CTRL && genlCmd == CTRL_CMD_NEWFAMILY
        } catch (_: Throwable) {
            false
        } finally {
            if (fd != null) {
                runCatching { Os.close(fd) }
            }
        }
    }
}
