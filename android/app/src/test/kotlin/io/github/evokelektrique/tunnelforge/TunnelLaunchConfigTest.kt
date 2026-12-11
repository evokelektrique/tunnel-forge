package io.github.evokelektrique.tunnelforge

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class TunnelLaunchConfigTest {
    @Test
    fun `toMap and fromMap round-trip preserves all protocol, cert, DNS, split-tunnel, and proxy fields`() {
        val original =
            TunnelLaunchConfig(
                profileId = "p-1",
                profileName = "Office L2TPv3",
                server = "vpn.example.com",
                user = "alice",
                password = "secret",
                psk = "psk-123",
                ipsecAuth = VpnContract.IPSEC_AUTH_CERT,
                verifyServerCert = false,
                clientCertPem = "-----BEGIN CERTIFICATE-----\nAAA\n-----END CERTIFICATE-----",
                clientKeyPem = "-----BEGIN PRIVATE KEY-----\nBBB\n-----END PRIVATE KEY-----",
                caCertPem = "-----BEGIN CERTIFICATE-----\nCCC\n-----END CERTIFICATE-----",
                secretsMissing = false,
                dnsAutomatic = false,
                dnsServers = listOf(
                    DnsServerConfig("1.1.1.1", DnsProtocol.dnsOverUdp),
                    DnsServerConfig("dns.google", DnsProtocol.dnsOverTls),
                ),
                mtu = 1380,
                connectionMode = VpnContract.MODE_PROXY_ONLY,
                splitTunnelEnabled = true,
                splitTunnelMode = VpnContract.SPLIT_TUNNEL_MODE_EXCLUSIVE,
                inclusivePackages = listOf("com.one"),
                exclusivePackages = listOf("com.two"),
                proxyHttpPort = 18080,
                proxySocksPort = 18081,
                proxyAllowLan = true,
                protocol = VpnContract.PROTOCOL_L2TPV3,
                pppAuth = VpnContract.PPP_AUTH_MSCHAPV2,
                mppe = VpnContract.MPPE_AUTO,
                lcpExtensions = VpnContract.PPP_SETTING_OFF,
                swCompression = VpnContract.PPP_SETTING_ON,
                multilink = VpnContract.PPP_SETTING_ON,
                forceUserspaceVpn = true,
                l2tpv3Mode = VpnContract.L2TPV3_MODE_IP115,
                disableIpv6 = true,
                proxyAuthEnabled = true,
                proxyAuthUsername = "proxyuser",
                proxyAuthPassword = "proxypass",
                allowDirectLan = true,
            )

        val roundTripped = TunnelLaunchConfig.fromMap(original.toMap())
        assertEquals(original, roundTripped)
        assertNull(original.validationError())

        val defaults =
            TunnelLaunchConfig.fromMap(
                mapOf(VpnContract.ARG_SERVER to "vpn.example.com"),
            )!!
        assertEquals(false, defaults.allowDirectLan)
    }

    @Test
    fun `validationError catches equal proxy ports and incomplete proxy auth`() {
        val base =
            TunnelLaunchConfig.fromMap(
                mapOf(
                    VpnContract.ARG_SERVER to "vpn.example.com",
                    VpnContract.ARG_PROXY_HTTP_PORT to 10808,
                    VpnContract.ARG_PROXY_SOCKS_PORT to 10808,
                ),
            )!!
        assertNotNull(base.validationError())

        val incompleteAuth =
            base.copy(
                proxyHttpPort = 10809,
                proxySocksPort = 10808,
                proxyAuthEnabled = true,
                proxyAuthUsername = "user",
                proxyAuthPassword = "",
            )
        assertNotNull(incompleteAuth.validationError())

        val emptyInclusiveVpn =
            base.copy(
                proxyHttpPort = 10809,
                proxySocksPort = 10808,
                connectionMode = VpnContract.MODE_VPN_TUNNEL,
                splitTunnelEnabled = true,
                splitTunnelMode = VpnContract.SPLIT_TUNNEL_MODE_INCLUSIVE,
                inclusivePackages = listOf("  ", ""),
            )
        assertNotNull(emptyInclusiveVpn.validationError())
        assertNull(emptyInclusiveVpn.copy(connectionMode = VpnContract.MODE_PROXY_ONLY).validationError())
    }

    @Test
    fun `toNativeConfig maps protocol, root runtime, and IPsec cert config without global state`() {
        val cfg =
            TunnelLaunchConfig.fromMap(
                mapOf(
                    VpnContract.ARG_SERVER to "vpn.example.com",
                    VpnContract.ARG_USER to "alice",
                    VpnContract.ARG_PASSWORD to "pw",
                    VpnContract.ARG_PROTOCOL to VpnContract.PROTOCOL_L2TPV3,
                    VpnContract.ARG_IPSEC_AUTH to VpnContract.IPSEC_AUTH_CERT,
                    VpnContract.ARG_MTU to 1400,
                ),
            )!!
        val native =
            cfg.toNativeConfig(
                socketProtectionEnabled = true,
                rootConfig =
                    NativeRootRuntimeConfig(
                        l2tpHelperPath = "/lib/libl2tp_root_helper.so",
                        bindInterface = "wlan0",
                        bindInterfaceV6 = "wlan0",
                        l2tpUseRoot = true,
                        l2tpV3IpEncap = true,
                    ),
                ipsecAuthConfig =
                    NativeIpsecAuthConfig(
                        authMode = VpnBridge.IPSEC_AUTH_CERT,
                        clientCertPem = "CERT",
                        clientKeyPem = "KEY",
                        caCertPem = "CA",
                        hasCustomCa = true,
                        verifyServerCert = true,
                    ),
            )
        assertEquals(VpnBridge.PROTOCOL_L2TPV3, native.protocol)
        assertEquals(VpnBridge.IPSEC_AUTH_CERT, native.ipsecAuthMode)
        assertEquals(1400, native.tunMtu)
        assertTrue(native.socketProtectionEnabled)
        assertTrue(native.l2tpUseRoot)
        assertTrue(native.l2tpV3IpEncap)
        assertEquals("CA", native.caCertPem)
    }
}
