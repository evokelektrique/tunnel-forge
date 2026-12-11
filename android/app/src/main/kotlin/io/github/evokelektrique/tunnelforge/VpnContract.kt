package io.github.evokelektrique.tunnelforge

/** Method channel and [connect] intent extras; keep aligned with `lib/vpn_contract.dart`. */
object VpnContract {
    const val METHOD_CHANNEL = "io.github.evokelektrique.tunnelforge/vpn"

    const val PREPARE_VPN = "prepareVpn"
    const val CONNECT = "connect"
    const val DISCONNECT = "disconnect"
    const val SET_LOG_LEVEL = "setLogLevel"
    const val GET_RUNTIME_STATE = "getRuntimeState"
    const val GET_BATTERY_OPTIMIZATION_STATUS = "getBatteryOptimizationStatus"
    const val REQUEST_IGNORE_BATTERY_OPTIMIZATIONS = "requestIgnoreBatteryOptimizations"
    const val OPEN_BATTERY_OPTIMIZATION_SETTINGS = "openBatteryOptimizationSettings"
    const val OPEN_MANUFACTURER_BACKGROUND_SETTINGS = "openManufacturerBackgroundSettings"
    const val CHECK_PROXY_PORT_AVAILABLE = "checkProxyPortAvailable"
    const val PARSE_PKCS12 = "parsePkcs12"
    const val PARSE_X509_CERT = "parseX509Cert"
    const val PARSE_PRIVATE_KEY = "parsePrivateKey"

    /** Correlation id for one connect attempt (Flutter -> Android). */
    const val ARG_ATTEMPT_ID = "attemptId"
    const val ARG_PORT = "port"
    const val ARG_LOG_LEVEL = "logLevel"
    const val ARG_BATTERY_OPTIMIZATION_STATE = "state"
    const val ARG_BATTERY_OPTIMIZATION_OUTCOME = "outcome"
    const val ARG_BATTERY_OPTIMIZATION_MESSAGE = "message"
    const val ARG_BATTERY_OPTIMIZATION_POWER_SAVE_MODE = "powerSaveMode"
    const val ARG_BATTERY_OPTIMIZATION_MANUFACTURER = "manufacturer"
    const val ARG_BATTERY_OPTIMIZATION_ANDROID_SDK_INT = "androidSdkInt"

    const val ARG_SERVER = "server"
    const val ARG_USER = "user"
    const val ARG_PASSWORD = "password"
    const val ARG_PSK = "psk"
    const val ARG_IPSEC_AUTH = "ipsecAuth"
    const val ARG_VERIFY_SERVER_CERT = "verifyServerCert"
    const val ARG_CLIENT_CERT_PEM = "clientCertPem"
    const val ARG_CLIENT_KEY_PEM = "clientKeyPem"
    const val ARG_CA_CERT_PEM = "caCertPem"
    const val ARG_CERT_BYTES = "bytes"
    const val ARG_CERT_PASSWORD = "password"
    const val ARG_CERT_PEM = "certPem"
    const val ARG_KEY_PEM = "keyPem"
    const val ARG_CLIENT_CERT_SUMMARY = "clientCertSummary"
    const val ARG_CA_CERT_SUMMARY = "caCertSummary"
    const val ARG_CERT_SUMMARY = "summary"
    const val ARG_PROTOCOL = "protocol"
    const val ARG_PPP_AUTH = "pppAuth"
    const val ARG_MPPE = "mppe"
    const val ARG_LCP_EXTENSIONS = "lcpExtensions"
    const val ARG_SW_COMPRESSION = "swCompression"
    const val ARG_MULTILINK = "multilink"
    const val ARG_FORCE_USERSPACE_VPN = "forceUserspaceVpn"
    const val ARG_L2TPV3_MODE = "l2tpv3Mode"
    const val ARG_DISABLE_IPV6 = "disableIpv6"
    const val ARG_DNS_AUTOMATIC = "dnsAutomatic"
    const val ARG_DNS_SERVERS = "dnsServers"
    const val ARG_DNS_SERVER_HOST = "host"
    const val ARG_DNS_SERVER_PROTOCOL = "protocol"
    const val ARG_MTU = "mtu"
    const val ARG_PROFILE_ID = "profileId"
    const val ARG_PROFILE_NAME = "profileName"
    const val ARG_SECRETS_MISSING = "secretsMissing"
    const val ARG_CONNECTION_MODE = "connectionMode"
    const val ARG_PROXY_HTTP_PORT = "proxyHttpPort"
    const val ARG_PROXY_SOCKS_PORT = "proxySocksPort"
    const val ARG_PROXY_ALLOW_LAN = "proxyAllowLan"
    const val ARG_ALLOW_DIRECT_LAN = "allowDirectLan"
    const val ARG_PROXY_AUTH_ENABLED = "proxyAuthEnabled"
    const val ARG_PROXY_AUTH_USERNAME = "proxyAuthUsername"
    const val ARG_PROXY_AUTH_PASSWORD = "proxyAuthPassword"
    const val ARG_SPLIT_TUNNEL_ENABLED = "splitTunnelEnabled"
    const val ARG_SPLIT_TUNNEL_MODE = "splitTunnelMode"
    const val ARG_SPLIT_TUNNEL_INCLUSIVE_PACKAGES = "splitTunnelInclusivePackages"
    const val ARG_SPLIT_TUNNEL_EXCLUSIVE_PACKAGES = "splitTunnelExclusivePackages"

    const val LIST_VPN_CANDIDATE_APPS = "listVpnCandidateApps"

    /** Flutter passes package name as the method argument (String). Returns PNG bytes or null. */
    const val GET_APP_ICON = "getAppIcon"

    const val MODE_VPN_TUNNEL = "vpnTunnel"
    const val MODE_PROXY_ONLY = "proxyOnly"
    const val PROTOCOL_L2TP = "l2tp"
    const val PROTOCOL_L2TPV3 = "l2tpv3"
    const val PROTOCOL_PPTP = "pptp"
    const val L2TPV3_MODE_UDP1701 = "udp1701"
    const val L2TPV3_MODE_IP115 = "ip115"
    const val IPSEC_AUTH_NONE = "none"
    const val IPSEC_AUTH_PSK = "psk"
    const val IPSEC_AUTH_CERT = "cert"

    fun normalizeIpsecAuth(raw: String?, fallbackPsk: String = ""): String =
        when (raw?.trim()?.lowercase()) {
            IPSEC_AUTH_NONE -> IPSEC_AUTH_NONE
            IPSEC_AUTH_PSK -> IPSEC_AUTH_PSK
            IPSEC_AUTH_CERT -> IPSEC_AUTH_CERT
            else -> if (fallbackPsk.isNotEmpty()) IPSEC_AUTH_PSK else IPSEC_AUTH_NONE
        }

    fun ipsecAuthCode(ipsecAuth: String): Int =
        when (ipsecAuth.trim().lowercase()) {
            IPSEC_AUTH_PSK -> VpnBridge.IPSEC_AUTH_PSK
            IPSEC_AUTH_CERT -> VpnBridge.IPSEC_AUTH_CERT
            else -> VpnBridge.IPSEC_AUTH_NONE
        }

    fun normalizeProtocol(raw: String?): String =
        when (raw?.trim()?.lowercase()) {
            PROTOCOL_PPTP -> PROTOCOL_PPTP
            PROTOCOL_L2TPV3 -> PROTOCOL_L2TPV3
            else -> PROTOCOL_L2TP
        }

    fun normalizeL2tpv3Mode(raw: String?): String =
        when (raw?.trim()?.lowercase()) {
            L2TPV3_MODE_IP115 -> L2TPV3_MODE_IP115
            else -> L2TPV3_MODE_UDP1701
        }

    fun protocolCode(protocol: String): Int =
        when (normalizeProtocol(protocol)) {
            PROTOCOL_PPTP -> VpnBridge.PROTOCOL_PPTP
            PROTOCOL_L2TPV3 -> VpnBridge.PROTOCOL_L2TPV3
            else -> VpnBridge.PROTOCOL_L2TP
        }

    fun pppAuthCode(pppAuth: String): Int =
        when (pppAuth) {
            PPP_AUTH_MSCHAPV2 -> VpnBridge.PPP_AUTH_MSCHAPV2
            PPP_AUTH_CHAP_MD5 -> VpnBridge.PPP_AUTH_CHAP_MD5
            PPP_AUTH_PAP -> VpnBridge.PPP_AUTH_PAP
            else -> VpnBridge.PPP_AUTH_AUTO
        }

    fun mppeModeCode(mppe: String): Int =
        when (mppe) {
            MPPE_ON -> VpnBridge.MPPE_ON
            MPPE_OFF -> VpnBridge.MPPE_OFF
            else -> VpnBridge.MPPE_AUTO
        }

    fun lcpExtensionsPolicyCode(value: String): Int =
        if (value == PPP_SETTING_OFF) VpnBridge.PPP_POLICY_OFF else VpnBridge.PPP_POLICY_AUTO

    fun pppPolicyCode(value: String): Int =
        when (value) {
            PPP_SETTING_ON -> VpnBridge.PPP_POLICY_ON
            PPP_SETTING_OFF -> VpnBridge.PPP_POLICY_OFF
            else -> VpnBridge.PPP_POLICY_AUTO
        }
    const val PPP_AUTH_AUTO = "auto"
    const val PPP_AUTH_MSCHAPV2 = "mschapv2"
    const val PPP_AUTH_CHAP_MD5 = "chap-md5"
    const val PPP_AUTH_PAP = "pap"
    const val MPPE_AUTO = "auto"
    const val MPPE_ON = "on"
    const val MPPE_OFF = "off"
    const val PPP_SETTING_AUTO = "auto"
    const val PPP_SETTING_ON = "on"
    const val PPP_SETTING_OFF = "off"
    const val SPLIT_TUNNEL_MODE_INCLUSIVE = "inclusive"
    const val SPLIT_TUNNEL_MODE_EXCLUSIVE = "exclusive"

    /** Flutter [MethodChannel.invokeMethod] from Android -> Dart. */
    const val ON_TUNNEL_STATE = "onTunnelState"

    const val ARG_TUNNEL_STATE = "tunnelState"
    const val ARG_TUNNEL_DETAIL = "tunnelDetail"
    const val ARG_TUNNEL_FAILURE = "failure"
    const val ARG_TUNNEL_IP_STACK = "tunnelIpStack"
    const val ARG_LAST_TERMINAL = "lastTerminal"

    const val IP_STACK_UNKNOWN = "unknown"
    const val IP_STACK_IPV4_ONLY = "ipv4Only"
    const val IP_STACK_DUAL_STACK = "dualStack"
    const val IP_STACK_IPV6_ONLY = "ipv6Only"

    const val ON_ENGINE_LOG_BATCH = "onEngineLogBatch"

    const val ARG_ENGINE_LOG_ENTRIES = "entries"
    const val ARG_ENGINE_LOG_LEVEL = "engineLogLevel"
    const val ARG_ENGINE_LOG_SOURCE = "engineLogSource"
    const val ARG_ENGINE_LOG_TAG = "engineLogTag"
    const val ARG_ENGINE_LOG_MESSAGE = "engineLogMessage"

    const val ON_PROXY_EXPOSURE_CHANGED = "onProxyExposureChanged"
    const val ON_BATTERY_OPTIMIZATION_STATUS_CHANGED = "onBatteryOptimizationStatusChanged"

    const val ARG_PROXY_EXPOSURE_ACTIVE = "proxyExposureActive"
    const val ARG_PROXY_EXPOSURE_BIND_ADDRESS = "proxyExposureBindAddress"
    const val ARG_PROXY_EXPOSURE_DISPLAY_ADDRESS = "proxyExposureDisplayAddress"
    const val ARG_PROXY_EXPOSURE_HTTP_PORT = "proxyExposureHttpPort"
    const val ARG_PROXY_EXPOSURE_SOCKS_PORT = "proxyExposureSocksPort"
    const val ARG_PROXY_EXPOSURE_LAN_REQUESTED = "proxyExposureLanRequested"
    const val ARG_PROXY_EXPOSURE_LAN_ACTIVE = "proxyExposureLanActive"
    const val ARG_PROXY_EXPOSURE_LAN_IPV6 = "proxyExposureLanIpv6"
    const val ARG_PROXY_EXPOSURE_WARNING = "proxyExposureWarning"

    const val LOG_SOURCE_DART = "dart"
    const val LOG_SOURCE_KOTLIN = "kotlin"
    const val LOG_SOURCE_NATIVE = "native"

    const val TUNNEL_CONNECTING = "connecting"
    const val TUNNEL_CONNECTED = "connected"
    const val TUNNEL_WAITING_FOR_NETWORK = "waitingForNetwork"
    const val TUNNEL_RECONNECTING = "reconnecting"
    const val TUNNEL_FAILED = "failed"
    const val TUNNEL_STOPPED = "stopped"
}

/** Method-channel contract for Android Quick Settings tile sync and launch. */
object QuickSettingsContract {
    const val METHOD_CHANNEL = "io.github.evokelektrique.tunnelforge/quickSettings"

    const val SYNC_PROFILE = "syncQuickSettingsProfile"
    const val CONSUME_PENDING_CONNECT = "consumePendingQuickSettingsConnect"
    const val ON_CONNECT = "onQuickSettingsConnect"
}
