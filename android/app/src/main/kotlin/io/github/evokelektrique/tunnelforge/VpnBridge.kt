package io.github.evokelektrique.tunnelforge

import androidx.annotation.Keep

@Keep
data class NativeTunnelConfig(
    @JvmField val server: String,
    @JvmField val user: String,
    @JvmField val password: String,
    @JvmField val psk: String,
    @JvmField val tunMtu: Int,
    @JvmField val protocol: Int,
    @JvmField val pppAuth: Int,
    @JvmField val mppeMode: Int,
    @JvmField val lcpExtensionsMode: Int,
    @JvmField val swCompressionMode: Int,
    @JvmField val multilinkMode: Int,
    @JvmField val disableIpv6: Boolean,
    @JvmField val socketProtectionEnabled: Boolean,
    @JvmField val pptpHelperPath: String = "",
    @JvmField val l2tpHelperPath: String = "",
    @JvmField val bindInterface: String = "",
    @JvmField val bindInterfaceV6: String = "",
    @JvmField val l2tpUseRoot: Boolean = false,
    @JvmField val l2tpV3IpEncap: Boolean = false,
    @JvmField val ipsecAuthMode: Int = VpnBridge.IPSEC_AUTH_NONE,
    @JvmField val clientCertPem: String = "",
    @JvmField val clientKeyPem: String = "",
    @JvmField val caCertPem: String = "",
    @JvmField val hasCustomCa: Boolean = false,
    @JvmField val verifyServerCert: Boolean = true,
)

@Keep
class NativeNegotiatedTunnel(
    @JvmField val exitCode: Int,
    @JvmField val haveIpv4: Boolean,
    @JvmField val haveIpv6: Boolean,
    @JvmField val clientIpv4: IntArray,
    @JvmField val primaryDnsIpv4: IntArray,
    @JvmField val secondaryDnsIpv4: IntArray,
    @JvmField val clientIpv6: ByteArray,
    @JvmField val clientIpv6PrefixLen: Int,
    @JvmField val primaryDnsIpv6: ByteArray,
    @JvmField val secondaryDnsIpv6: ByteArray,
    @JvmField val peerIpAf: Int,
    @JvmField val peerIp: ByteArray,
    @JvmField val negotiatedMtu: Int,
    @JvmField val failureKind: Int,
    @JvmField val failureCode: Int,
    @JvmField val failureGeneralError: Int,
) {
    fun failureMap(fallbackExitCode: Int? = exitCode): Map<String, Any>? =
        formatNativeFailure(failureKind, failureCode, failureGeneralError, fallbackExitCode)
}

internal fun formatNativeFailure(
    kind: Int,
    code: Int,
    generalError: Int,
    exitCode: Int? = null,
): Map<String, Any>? {
    val namespace = when (kind) {
        1 -> "mschap"
        2 -> "l2tp-stopccn"
        3 -> "l2tp-cdn"
        4 -> "chap"
        5 -> "pap"
        6 -> "pptp-ctrl"
        7 -> "pptp-call"
        8 -> "pptp-cdn"
        else -> if (exitCode != null) "engine" else return null
    }
    return mapOf(
        "namespace" to namespace,
        "code" to (if (namespace == "engine") exitCode!! else code),
        "generalError" to generalError,
    )
}

/** JNI `tunnel_engine`. TUN fd owned by [TunnelVpnService] (do not close from native). UDP: [TunnelVpnService.protectSocketFd] before I/O. */
@Keep
object VpnBridge {
    const val PROTOCOL_L2TP = 0
    const val PROTOCOL_PPTP = 1
    const val PROTOCOL_L2TPV3 = 2

    const val PPP_AUTH_AUTO = 0
    const val PPP_AUTH_MSCHAPV2 = 1
    const val PPP_AUTH_CHAP_MD5 = 2
    const val PPP_AUTH_PAP = 3

    const val MPPE_AUTO = 0
    const val MPPE_ON = 1
    const val MPPE_OFF = 2

    const val PPP_POLICY_AUTO = 0
    const val PPP_POLICY_ON = 1
    const val PPP_POLICY_OFF = 2

    const val IPSEC_AUTH_NONE = 0
    const val IPSEC_AUTH_PSK = 1
    const val IPSEC_AUTH_CERT = 2

    const val CERT_ERR_OK = 0
    const val CERT_ERR_INVALID = -1
    const val CERT_ERR_VERIFY = -2
    const val CERT_ERR_WRONG_PASSWORD = -3
    const val CERT_ERR_UNSUPPORTED_KEY = -4
    const val CERT_ERR_BUFFER = -5

    const val EXIT_OK = 0
    const val EXIT_IKE_FAILED = 1
    const val EXIT_L2TP_FAILED = 2
    const val EXIT_PPP_FAILED = 3
    const val EXIT_POLL_ERROR = 4
    const val EXIT_PPTP_FAILED = 5
    const val EXIT_ROOT_UNAVAILABLE = 6
    const val EXIT_ROOT_DENIED = 7
    const val EXIT_GRE_SOCKET_FAILED = 8
    const val EXIT_MPPE_FAILED = 9
    const val EXIT_BAD_ARGS = 10
    const val EXIT_PROXY_NOT_IMPLEMENTED = 11
    const val EXIT_STOPPED = 12
    const val EXIT_NETWORK_LOST = 13
    const val EXIT_PEER_UNREACHABLE = 14
    const val EXIT_PEER_CLOSED = 15
    const val EXIT_MPPE_REQUIRED_BY_PEER = 16
    const val EXIT_PPP_AUTH_MISMATCH = 17
    const val EXIT_COMPRESSION_FAILED = 18
    const val EXIT_MULTILINK_FAILED = 19
    const val EXIT_IPV6_NATT_REQUIRED = 20
    const val EXIT_PPTP_IPV6_UNSUPPORTED = 21
    const val EXIT_IPV6_MTU_TOO_SMALL = 22
    const val EXIT_CERT_VERIFY_FAILED = 23
    const val EXIT_CERT_INVALID = 24

    init {
        System.loadLibrary("tunnel_engine")
    }

    @JvmStatic
    external fun nativeNegotiate(config: NativeTunnelConfig): NativeNegotiatedTunnel

    @JvmStatic
    external fun nativeNormalizePrivateKeyPem(
        rawBytes: ByteArray,
        passphrase: String?,
        outStatus: IntArray,
    ): String?

    @JvmStatic
    external fun nativeFailure(): IntArray

    internal fun formatFailure(
        kind: Int,
        code: Int,
        generalError: Int,
        exitCode: Int? = null,
    ): Map<String, Any>? = formatNativeFailure(kind, code, generalError, exitCode)

    /** Read on the same worker that ran the native tunnel loop. */
    fun failure(exitCode: Int? = null): Map<String, Any>? {
        val values = nativeFailure()
        return formatFailure(values[0], values[1], values[2], exitCode)
    }

    @JvmStatic
    external fun nativeStartLoop(tunFd: Int): Int

    @JvmStatic
    external fun nativeStartProxyLoop(): Int

    /*
     * gVisor bridge calls are used only by proxy-only mode. Packet direction is relative to
     * gVisor: inbound packets are injected from PPP, outbound packets are read for PPP send.
     */
    @JvmStatic
    external fun nativeGvisorStart(
        clientIpv4: IntArray?,
        hasIpv4: Boolean,
        clientIpv6: ByteArray?,
        prefixLen: Int,
        hasIpv6: Boolean,
        mtu: Int,
    ): Int

    @JvmStatic
    external fun nativeGvisorStop()

    @JvmStatic
    external fun nativeGvisorInjectInbound(packet: ByteArray): Int

    @JvmStatic
    external fun nativeGvisorReadOutbound(maxBytes: Int, timeoutMs: Int): ByteArray?

    @JvmStatic
    external fun nativeGvisorTcpOpenCancelable(
        openId: Int,
        af: Int,
        remoteIp: ByteArray,
        port: Int,
        timeoutMs: Int,
    ): Int

    @JvmStatic
    external fun nativeGvisorTcpCancelOpen(openId: Int): Int

    @JvmStatic
    external fun nativeGvisorTcpRead(sessionId: Int, maxLen: Int, timeoutMs: Int): ByteArray?

    @JvmStatic
    external fun nativeGvisorTcpWrite(sessionId: Int, bytes: ByteArray, timeoutMs: Int): Int

    @JvmStatic
    external fun nativeGvisorTcpClose(sessionId: Int)

    @JvmStatic
    external fun nativeGvisorStats(): IntArray

    @JvmStatic
    external fun nativeGvisorOpenDiagnostics(openId: Int): String

    @JvmStatic
    external fun nativeIsProxyPacketBridgeActive(): Boolean

    @JvmStatic
    external fun nativeQueueProxyOutboundPacket(packet: ByteArray): Int

    @JvmStatic
    external fun nativeReadProxyInboundPacket(maxLen: Int): ByteArray?

    @JvmStatic
    external fun nativeSetVpnDnsInterceptIpv4(ipv4: String?): Int

    @JvmStatic
    external fun nativeSetVpnDnsInterceptIpv6(ipv6: String?): Int

    @JvmStatic
    external fun nativeReadVpnDnsQuery(maxLen: Int): ByteArray?

    @JvmStatic
    external fun nativeQueueVpnDnsResponse(packet: ByteArray): Int

    @JvmStatic
    external fun nativeStopTunnel()

    @JvmStatic
    external fun nativeCloseNegotiatedSession()

    @JvmStatic
    external fun nativeProbeRootAccess(timeoutMs: Int): Boolean
}
