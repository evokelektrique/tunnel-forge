package io.github.evokelektrique.tunnelforge

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class AppLogTest {
    @Test
    fun renderForwardedMessageLeavesPlainLogsUntouched() {
        assertEquals("vpn ready", AppLog.renderForwardedMessage("vpn ready", null))
    }

    @Test
    fun renderForwardedMessageRedactsStructuredSensitiveFields() {
        val rendered =
            AppLog.renderForwardedMessage(
                "connect server=vpn.example.com password=hunter2 target=secure.example.net:443 uri=https://example.com/token",
                null,
            )

        assertFalse(rendered.contains("vpn.example.com"))
        assertFalse(rendered.contains("hunter2"))
        assertFalse(rendered.contains("secure.example.net"))
        assertFalse(rendered.contains("https://example.com/token"))
        assertTrue(rendered.contains("server=[REDACTED_HOST]"))
        assertTrue(rendered.contains("password=[REDACTED]"))
        assertTrue(rendered.contains("target=[REDACTED_TARGET]:443"))
        assertTrue(rendered.contains("uri=[REDACTED_URI]"))
    }

    @Test
    fun renderForwardedMessageRedactsEntireDnsLists() {
        val rendered =
            AppLog.renderForwardedMessage(
                "connect dns=a.example[UDP],b.example[TLS] mtu=1400",
                null,
            )

        assertFalse(rendered.contains("a.example"))
        assertFalse(rendered.contains("b.example"))
        assertTrue(rendered.contains("dns=[REDACTED_HOST]"))
        assertTrue(rendered.contains("mtu=1400"))
    }

    @Test
    fun renderForwardedMessageKeepsNumericExpectedDiagnostics() {
        val rendered =
            AppLog.renderForwardedMessage(
                "Ignored out-of-order inbound TCP payload seq=7 expected=12",
                null,
            )

        assertTrue(rendered.contains("expected=12"))
    }

    @Test
    fun renderForwardedMessageStillRedactsEndpointExpectedValues() {
        val rendered =
            AppLog.renderForwardedMessage(
                "proxy dns ignore source=10.0.0.2:5353 expected=8.8.8.8:53 sport=5353",
                null,
            )

        assertFalse(rendered.contains("8.8.8.8"))
        assertTrue(rendered.contains("source=10.0.0.2:5353"))
        assertTrue(rendered.contains("expected=[REDACTED_HOST]:53"))
    }

    @Test
    fun renderForwardedMessageKeepsLocalIpv4FieldsVisible() {
        val rendered =
            AppLog.renderForwardedMessage(
                "tunnel ready clientIpv4=192.168.1.20 source=10.0.0.2:5353 next=172.16.0.4 host=127.0.0.1 public=8.8.8.8",
                null,
            )

        assertTrue(rendered.contains("clientIpv4=192.168.1.20"))
        assertTrue(rendered.contains("source=10.0.0.2:5353"))
        assertTrue(rendered.contains("next=172.16.0.4"))
        assertTrue(rendered.contains("host=127.0.0.1"))
        assertFalse(rendered.contains("public=8.8.8.8"))
        assertTrue(rendered.contains("public=[REDACTED_HOST]"))
    }

    @Test
    fun renderForwardedMessageIncludesThrowableStackTrace() {
        val throwable = captureThrowable()

        val rendered =
            AppLog.renderForwardedMessage(
                "startTunnel failed server=vpn.example.com password=hunter2",
                throwable,
            )

        assertTrue(rendered.contains("startTunnel failed"))
        assertTrue(rendered.contains("IllegalStateException: boom"))
        assertTrue(rendered.contains("captureThrowable"))
        assertTrue(rendered.contains("AppLogTest"))
        assertFalse(rendered.contains("vpn.example.com"))
        assertFalse(rendered.contains("hunter2"))
    }

    @Test
    fun renderForwardedMessageRedactsProfileNamesAndFilenames() {
        val rendered =
            AppLog.renderForwardedMessage(
                """Profile created name="My Home VPN" displayName="Work Office" profileName=CorpVpn file="secret profile.tfp" filename=backup.tfp""",
                null,
            )

        assertFalse(rendered.contains("My Home VPN"))
        assertFalse(rendered.contains("Work Office"))
        assertFalse(rendered.contains("CorpVpn"))
        assertFalse(rendered.contains("secret profile.tfp"))
        assertFalse(rendered.contains("backup.tfp"))
        assertTrue(rendered.contains("""name="[REDACTED]""""))
        assertTrue(rendered.contains("""displayName="[REDACTED]""""))
        assertTrue(rendered.contains("profileName=[REDACTED]"))
        assertTrue(rendered.contains("""file="[REDACTED]""""))
        assertTrue(rendered.contains("filename=[REDACTED]"))
    }

    @Test
    fun renderForwardedMessageRedactsUnderscoreSecretsCommaTokensAndIpv6() {
        val rendered =
            AppLog.renderForwardedMessage(
                "api_key=sec123,456 access_token=tok_a,tok_b host=2001:db8::1 peer=[2001:db8::2]:443",
                null,
            )

        assertFalse(rendered.contains("sec123"))
        assertFalse(rendered.contains(",456"))
        assertFalse(rendered.contains("tok_a"))
        assertFalse(rendered.contains("tok_b"))
        assertFalse(rendered.contains("2001:db8::1"))
        assertFalse(rendered.contains("2001:db8::2"))
        assertTrue(rendered.contains("api_key=[REDACTED]"))
        assertTrue(rendered.contains("access_token=[REDACTED]"))
        assertTrue(rendered.contains("host=[REDACTED_HOST]"))
        assertFalse(rendered.contains("[REDACTED_HOST]:1"))
        assertTrue(rendered.contains("peer=[REDACTED_HOST]:443"))
    }

    @Test
    fun renderForwardedMessageRedactsIpv6EdgeCasesAndExemptsLoopbackOnly() {
        val rendered =
            AppLog.renderForwardedMessage(
                "peerIpv6=2001:db8::5 localIpv6=fd00::7 remoteIpv6=fe80::9 " +
                    "mapped=::ffff:198.51.100.7 nat64=64:ff9b::198.51.100.8 " +
                    "bracket=[::ffff:198.51.100.9]:443 key:2001:db8::aa 2001:db8::bb: " +
                    "loop=::1 loopBracket=[::1]:8080",
                null,
            )

        assertFalse(rendered.contains("198.51.100.7"))
        assertFalse(rendered.contains("198.51.100.8"))
        assertFalse(rendered.contains("198.51.100.9"))
        assertFalse(rendered.contains("2001:db8::5"))
        assertFalse(rendered.contains("fd00::7"))
        assertFalse(rendered.contains("fe80::9"))
        assertFalse(rendered.contains("2001:db8::aa"))
        assertFalse(rendered.contains("2001:db8::bb"))
        assertTrue(rendered.contains("peerIpv6=[REDACTED_HOST]"))
        assertTrue(rendered.contains("localIpv6=[REDACTED_HOST]"))
        assertTrue(rendered.contains("remoteIpv6=[REDACTED_HOST]"))
        assertTrue(rendered.contains("loop=::1"))
        assertTrue(rendered.contains("loopBracket=[::1]:8080"))
    }

    @Test
    fun redactsQuotedJsonKeys() {
        val rendered =
            AppLog.renderForwardedMessage(
                """{"password":"secret","server":"corp.example.com","uri":"https://a.example/x"}""",
                null,
            )

        assertFalse(rendered.contains("secret"))
        assertFalse(rendered.contains("corp.example.com"))
        assertFalse(rendered.contains("a.example"))
        assertTrue(rendered.contains("\"password\":\"[REDACTED]\""))
        assertTrue(rendered.contains("\"server\":\"[REDACTED_HOST]\""))
    }

    private fun captureThrowable(): Throwable {
        return try {
            throw IllegalStateException("boom")
        } catch (t: Throwable) {
            t
        }
    }
}
