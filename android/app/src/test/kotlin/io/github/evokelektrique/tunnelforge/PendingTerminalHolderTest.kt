package io.github.evokelektrique.tunnelforge

import io.flutter.plugin.common.BinaryMessenger
import io.flutter.plugin.common.MethodChannel
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test
import java.lang.reflect.Proxy

class PendingTerminalHolderTest {

    @Test
    fun recordsOnlyTerminalStatesAndConsumesOnce() {
        val holder = PendingTerminalHolder()

        holder.recordIfTerminal(
            VpnContract.TUNNEL_CONNECTING,
            mapOf(VpnContract.ARG_TUNNEL_STATE to VpnContract.TUNNEL_CONNECTING),
            100L,
        )
        assertNull(holder.consume())

        holder.recordIfTerminal(
            VpnContract.TUNNEL_CONNECTED,
            mapOf(VpnContract.ARG_TUNNEL_STATE to VpnContract.TUNNEL_CONNECTED),
            200L,
        )
        assertNull(holder.consume())

        holder.recordIfTerminal(
            VpnContract.TUNNEL_STOPPED,
            mapOf(
                VpnContract.ARG_TUNNEL_STATE to VpnContract.TUNNEL_STOPPED,
                VpnContract.ARG_TUNNEL_DETAIL to "Stopped",
            ),
            300L,
        )
        holder.recordIfTerminal(
            VpnContract.TUNNEL_FAILED,
            mapOf(
                VpnContract.ARG_TUNNEL_STATE to VpnContract.TUNNEL_FAILED,
                VpnContract.ARG_TUNNEL_DETAIL to "Handshake failed",
            ),
            400L,
        )

        val consumed = holder.consume()
        assertEquals(VpnContract.TUNNEL_FAILED, consumed?.get(VpnContract.ARG_TUNNEL_STATE))
        assertEquals("Handshake failed", consumed?.get(VpnContract.ARG_TUNNEL_DETAIL))
        assertEquals(400L, consumed?.get(PendingTerminalHolder.ARG_TIMESTAMP_MS))
        assertNull(holder.consume())
    }

    @Test
    fun stoppedForSameAttemptDoesNotOverwritePendingFailed() {
        val holder = PendingTerminalHolder()
        holder.recordIfTerminal(
            VpnContract.TUNNEL_FAILED,
            mapOf(
                VpnContract.ARG_ATTEMPT_ID to "attempt-1",
                VpnContract.ARG_TUNNEL_STATE to VpnContract.TUNNEL_FAILED,
                VpnContract.ARG_TUNNEL_DETAIL to "L2TP handshake failed",
            ),
            100L,
        )
        holder.recordIfTerminal(
            VpnContract.TUNNEL_STOPPED,
            mapOf(
                VpnContract.ARG_ATTEMPT_ID to "attempt-1",
                VpnContract.ARG_TUNNEL_STATE to VpnContract.TUNNEL_STOPPED,
                VpnContract.ARG_TUNNEL_DETAIL to "Stopped",
            ),
            120L,
        )

        val consumed = holder.consume()
        assertEquals(VpnContract.TUNNEL_FAILED, consumed?.get(VpnContract.ARG_TUNNEL_STATE))
        assertEquals("L2TP handshake failed", consumed?.get(VpnContract.ARG_TUNNEL_DETAIL))
    }

    @Test
    fun detachBeforeMainDeliveryRecordsTerminalStateInPendingTerminal() {
        val messenger =
            Proxy.newProxyInstance(
                BinaryMessenger::class.java.classLoader,
                arrayOf(BinaryMessenger::class.java),
            ) { _, _, _ -> null } as BinaryMessenger
        val ch = MethodChannel(messenger, VpnContract.METHOD_CHANNEL)
        val posted = mutableListOf<Runnable>()
        VpnTunnelEvents.consumePendingTerminal()
        VpnTunnelEvents.postToMainForTest = { posted.add(it) }
        VpnTunnelEvents.attach(ch)
        try {
            VpnTunnelEvents.emit(
                state = VpnContract.TUNNEL_FAILED,
                detail = "Negotiation failed",
                attemptId = "att-race",
            )
            assertEquals(1, posted.size)
            VpnTunnelEvents.detach(ch)
            posted.single().run()

            val pending = VpnTunnelEvents.consumePendingTerminal()
            assertEquals(VpnContract.TUNNEL_FAILED, pending?.get(VpnContract.ARG_TUNNEL_STATE))
            assertEquals("Negotiation failed", pending?.get(VpnContract.ARG_TUNNEL_DETAIL))
        } finally {
            VpnTunnelEvents.detach(ch)
            VpnTunnelEvents.postToMainForTest = null
            VpnTunnelEvents.consumePendingTerminal()
        }
    }
}
