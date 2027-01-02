package io.github.evokelektrique.tunnelforge

import java.io.IOException
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.Inet6Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.nio.charset.StandardCharsets
import java.util.concurrent.atomic.AtomicInteger
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class DirectSocketProxyTransportTest {

    @Test
    fun awaitConnectedRejectsLoopbackIpv6Resolution() {
        val transport =
            DirectSocketProxyTransport(
                resolver = { listOf(InetAddress.getByName("::1")) },
            )
        val session =
            transport.openTcpSession(
                ProxyConnectRequest(host = "ipv6.example", port = 443, protocol = "http-connect"),
            )

        try {
            session.awaitConnected(1_000)
            throw AssertionError("Expected loopback IPv6 resolution to fail")
        } catch (e: IOException) {
            assertTrue(e.message.orEmpty().contains("local or unspecified"))
        } finally {
            session.close()
        }
    }

    @Test
    fun pumpBidirectionalRelaysClientTraffic() {
        ServerSocket(0).use { remoteServer ->
            val remoteThread =
                Thread {
                    remoteServer.accept().use { socket ->
                        val request = socket.getInputStream().readNBytes(4)
                        socket.getOutputStream().write(request)
                        socket.getOutputStream().flush()
                    }
                }.also { it.start() }

            ServerSocket(0).use { localPair ->
                val localClient = Socket("127.0.0.1", localPair.localPort)
                val localAccepted = localPair.accept()
                localClient.soTimeout = 1_000

                val transport =
                    DirectSocketProxyTransport(
                        resolver = { listOf(InetAddress.getByName("127.0.0.1")) },
                        allowLoopbackTargets = true,
                    )
                val session =
                    transport.openTcpSession(
                        ProxyConnectRequest(
                            host = "echo.test",
                            port = remoteServer.localPort,
                            protocol = "http-connect",
                        ),
                    )
                session.awaitConnected(1_000)

                val pumpThread =
                    Thread {
                        session.use {
                            it.pumpBidirectional(
                                ProxyClientConnection(
                                    socket = localAccepted,
                                    input = localAccepted.getInputStream(),
                                    output = localAccepted.getOutputStream(),
                                ),
                            )
                        }
                    }.also { it.start() }

                localClient.getOutputStream().write("ping".toByteArray(StandardCharsets.US_ASCII))
                localClient.getOutputStream().flush()
                val echoed = localClient.getInputStream().readNBytes(4)
                assertEquals("ping", echoed.toString(StandardCharsets.US_ASCII))

                localClient.close()
                pumpThread.join(2_000)
                remoteThread.join(2_000)
                assertTrue(!pumpThread.isAlive)
            }
        }
    }

    @Test
    fun pumpBidirectionalPreservesRemoteResponseAfterClientHalfClose() {
        ServerSocket(0).use { remoteServer ->
            val remoteThread =
                Thread {
                    remoteServer.accept().use { socket ->
                        socket.soTimeout = 1_000
                        val request = socket.getInputStream().readNBytes(4)
                        assertEquals("ping", request.toString(StandardCharsets.US_ASCII))
                        val eof = socket.getInputStream().read()
                        assertEquals(-1, eof)
                        socket.getOutputStream().write("pong".toByteArray(StandardCharsets.US_ASCII))
                        socket.getOutputStream().flush()
                    }
                }.also { it.start() }

            ServerSocket(0).use { localPair ->
                val localClient = Socket("127.0.0.1", localPair.localPort)
                val localAccepted = localPair.accept()
                localClient.soTimeout = 1_000

                val transport =
                    DirectSocketProxyTransport(
                        resolver = { listOf(InetAddress.getByName("127.0.0.1")) },
                        allowLoopbackTargets = true,
                    )
                val session =
                    transport.openTcpSession(
                        ProxyConnectRequest(
                            host = "echo.test",
                            port = remoteServer.localPort,
                            protocol = "http-connect",
                        ),
                    )
                session.awaitConnected(1_000)

                val pumpThread =
                    Thread {
                        session.use {
                            it.pumpBidirectional(
                                ProxyClientConnection(
                                    socket = localAccepted,
                                    input = localAccepted.getInputStream(),
                                    output = localAccepted.getOutputStream(),
                                ),
                            )
                        }
                    }.also { it.start() }

                localClient.getOutputStream().write("ping".toByteArray(StandardCharsets.US_ASCII))
                localClient.getOutputStream().flush()
                localClient.shutdownOutput()
                val response = localClient.getInputStream().readNBytes(4)
                assertEquals("pong", response.toString(StandardCharsets.US_ASCII))

                localClient.close()
                pumpThread.join(2_000)
                remoteThread.join(2_000)
                assertFalse(pumpThread.isAlive)
            }
        }
    }

    @Test
    fun udpAssociationRelaysDatagrams() {
        DatagramSocket(0, InetAddress.getByName("127.0.0.1")).use { remote ->
            val remoteThread =
                Thread {
                    val buffer = ByteArray(64)
                    val packet = DatagramPacket(buffer, buffer.size)
                    remote.receive(packet)
                    remote.send(
                        DatagramPacket(
                            packet.data,
                            packet.length,
                            packet.address,
                            packet.port,
                        ),
                    )
                }.also { it.start() }

            val transport =
                DirectSocketProxyTransport(
                    resolver = { listOf(InetAddress.getByName("127.0.0.1")) },
                    allowLoopbackTargets = true,
                )
            val association =
                transport.openUdpAssociation(
                    ProxyConnectRequest(
                        host = "echo.test",
                        port = 0,
                        protocol = "socks5-udp",
                    ),
                )

            association.use {
                it.send(
                    ProxyUdpDatagram(
                        host = "echo.test",
                        port = remote.localPort,
                        payload = "ping".toByteArray(StandardCharsets.US_ASCII),
                    ),
                )
                val received = it.receive(1_000)
                assertEquals("ping", received!!.payload.toString(StandardCharsets.US_ASCII))
                assertEquals(remote.localPort, received.port)
            }
            remoteThread.join(2_000)
            assertTrue(!remoteThread.isAlive)
        }
    }

    @Test
    fun udpAssociationIgnoresDatagramsFromUnsentRemote() {
        DatagramSocket(0, InetAddress.getByName("127.0.0.1")).use { remote ->
            val remoteThread =
                Thread {
                    val buffer = ByteArray(64)
                    val packet = DatagramPacket(buffer, buffer.size)
                    remote.receive(packet)
                    DatagramSocket(0, InetAddress.getByName("127.0.0.1")).use { rogue ->
                        val roguePayload = "rogue".toByteArray(StandardCharsets.US_ASCII)
                        rogue.send(
                            DatagramPacket(
                                roguePayload,
                                roguePayload.size,
                                packet.address,
                                packet.port,
                            ),
                        )
                    }
                    remote.send(
                        DatagramPacket(
                            packet.data,
                            packet.length,
                            packet.address,
                            packet.port,
                        ),
                    )
                }.also { it.start() }

            val transport =
                DirectSocketProxyTransport(
                    resolver = { listOf(InetAddress.getByName("127.0.0.1")) },
                    allowLoopbackTargets = true,
                )
            val association =
                transport.openUdpAssociation(
                    ProxyConnectRequest(
                        host = "echo.test",
                        port = 0,
                        protocol = "socks5-udp",
                    ),
                )

            association.use {
                it.send(
                    ProxyUdpDatagram(
                        host = "echo.test",
                        port = remote.localPort,
                        payload = "ping".toByteArray(StandardCharsets.US_ASCII),
                    ),
                )
                val received = it.receive(1_000)
                assertEquals("ping", received!!.payload.toString(StandardCharsets.US_ASCII))
                assertEquals(remote.localPort, received.port)
            }
            remoteThread.join(2_000)
            assertTrue(!remoteThread.isAlive)
        }
    }

    @Test
    fun udpAssociationSendFailureOnlyRemovesNewlyRecordedRemote() {
        DatagramSocket(0, InetAddress.getByName("127.0.0.1")).use { remote ->
            val transport =
                DirectSocketProxyTransport(
                    resolver = { listOf(InetAddress.getByName("127.0.0.1")) },
                    allowLoopbackTargets = true,
                )
            val association =
                transport.openUdpAssociation(
                    ProxyConnectRequest(
                        host = "echo.test",
                        port = 0,
                        protocol = "socks5-udp",
                    ),
                )

            association.send(
                ProxyUdpDatagram(
                    host = "echo.test",
                    port = remote.localPort,
                    payload = "ping".toByteArray(StandardCharsets.US_ASCII),
                ),
            )
            val received = DatagramPacket(ByteArray(64), 64)
            remote.receive(received)

            val remotes = recordedUdpRemotes(association)
            val existingRemote = InetSocketAddress(InetAddress.getByName("127.0.0.1"), remote.localPort)
            assertTrue(remotes.contains(existingRemote))

            directUdpSocket(association).close()
            try {
                association.send(
                    ProxyUdpDatagram(
                        host = "echo.test",
                        port = remote.localPort,
                        payload = "retry".toByteArray(StandardCharsets.US_ASCII),
                    ),
                )
                throw AssertionError("Expected closed UDP socket send to fail")
            } catch (_: IOException) {
            }
            assertTrue(remotes.contains(existingRemote))

            val newPort = if (remote.localPort == 65535) 65534 else remote.localPort + 1
            val newRemote = InetSocketAddress(InetAddress.getByName("127.0.0.1"), newPort)
            try {
                association.send(
                    ProxyUdpDatagram(
                        host = "echo.test",
                        port = newPort,
                        payload = "new".toByteArray(StandardCharsets.US_ASCII),
                    ),
                )
                throw AssertionError("Expected closed UDP socket send to fail")
            } catch (_: IOException) {
            }
            assertFalse(remotes.contains(newRemote))
            association.close()
        }
    }

    @Test
    fun rejectsLoopbackAndUnspecifiedTargetsByDefault() {
        val transport =
            DirectSocketProxyTransport(
                resolver = { listOf(InetAddress.getByName("127.0.0.1")) },
            )
        for (target in listOf("127.0.0.1", "0.0.0.0", "internal.local", "fe80::1", "ff02::1", "::ffff:127.0.0.1")) {
            val session =
                transport.openTcpSession(
                    ProxyConnectRequest(
                        host = target,
                        port = 8080,
                        protocol = "http-connect",
                    ),
                )
            try {
                session.awaitConnected(500)
                throw AssertionError("Expected rejection for $target")
            } catch (_: ProxyTransportException) {
            } finally {
                session.close()
            }
        }
    }

    @Test
    fun rejectsDisallowedFamilyTargets() {
        val v4OnlyTransport =
            DirectSocketProxyTransport(
                resolver = { listOf(InetAddress.getByName("2001:db8::5")) },
                allowIpv4 = true,
                allowIpv6 = false,
            )
        val session =
            v4OnlyTransport.openTcpSession(
                ProxyConnectRequest(
                    host = "v6only.example",
                    port = 443,
                    protocol = "http-connect",
                ),
            )
        try {
            session.awaitConnected(500)
            throw AssertionError("Expected IPv6 target rejection when allowIpv6=false")
        } catch (_: ProxyTransportException) {
        } finally {
            session.close()
        }
    }

    @Test
    fun targetPolicyDefaultPreservesLegacyBehavior() {
        val connectAttempts = AtomicInteger(0)
        val transport =
            DirectSocketProxyTransport(
                resolver = { listOf(InetAddress.getByName("10.0.0.5")) },
                socketFactory = {
                    connectAttempts.incrementAndGet()
                    failingConnectSocket()
                },
            )
        // Loopback/link-local/unspecified/multicast still fail with networkUnreachable and legacy message.
        for (target in listOf("127.0.0.1", "0.0.0.0", "169.254.169.254", "fe80::1", "ff02::1", "::1")) {
            val session =
                transport.openTcpSession(
                    ProxyConnectRequest(
                        host = target,
                        port = 443,
                        protocol = "http-connect",
                        targetPolicy = ProxyTargetPolicy.DEFAULT,
                    ),
                )
            try {
                session.awaitConnected(500)
                throw AssertionError("Expected DEFAULT rejection for $target")
            } catch (e: ProxyTransportException) {
                assertEquals(ProxyTransportFailureReason.networkUnreachable, e.failureReason)
                assertEquals("Connections to local or unspecified addresses are not allowed.", e.message)
            } finally {
                session.close()
            }
        }
        assertEquals(0, connectAttempts.get())

        // Private IP is allowed under DEFAULT (reaches socket connect).
        val privateSession =
            transport.openTcpSession(
                ProxyConnectRequest(
                    host = "private.example",
                    port = 443,
                    protocol = "http-connect",
                    targetPolicy = ProxyTargetPolicy.DEFAULT,
                ),
            )
        try {
            privateSession.awaitConnected(500)
            throw AssertionError("Expected stub connect failure")
        } catch (e: ProxyTransportException) {
            assertEquals(ProxyTransportFailureReason.upstreamConnectFailed, e.failureReason)
        } finally {
            privateSession.close()
        }
        assertEquals(1, connectAttempts.get())
    }

    @Test
    fun targetPolicyPublicOnlyBlocksPrivateRestrictedAndEmbeddedLiteralsAndHostnames() {
        val connectAttempts = AtomicInteger(0)
        val blockedLiterals =
            listOf(
                "10.0.0.1",
                "172.16.0.1",
                "192.168.1.1",
                "100.64.0.1",
                "198.18.0.1",
                "127.0.0.1",
                "0.0.0.0",
                "169.254.169.254",
                "192.0.0.1",
                "192.0.2.1",
                "198.51.100.1",
                "203.0.113.1",
                "224.0.0.1",
                "240.0.0.1",
                "::1",
                "::",
                "fc00::1",
                "fd12:3456::1",
                "fe80::1",
                "fec0::1",
                "ff02::1",
                "2001:db8::1",
                "::ffff:10.0.0.1",
                "::ffff:127.0.0.1",
                "::ffff:169.254.169.254",
                "::0.0.0.0",
                "::ffff:0:10.0.0.1",
                "64:ff9b::10.0.0.1",
                "64:ff9b:1::1",
                "2002:0a00:0001::1",
                "2002:7f00:0001::1",
            )
        val direct =
            DirectSocketProxyTransport(
                resolver = { emptyList() },
                socketFactory = {
                    connectAttempts.incrementAndGet()
                    failingConnectSocket()
                },
                allowLoopbackTargets = true,
            )
        for (literal in blockedLiterals) {
            val session =
                direct.openTcpSession(
                    ProxyConnectRequest(
                        host = literal,
                        port = 443,
                        protocol = "http-connect",
                        targetPolicy = ProxyTargetPolicy.PUBLIC_ONLY,
                    ),
                )
            try {
                session.awaitConnected(500)
                throw AssertionError("Expected PUBLIC_ONLY to block literal $literal")
            } catch (e: ProxyTransportException) {
                assertEquals("Wrong reason for $literal", ProxyTransportFailureReason.targetBlocked, e.failureReason)
                assertEquals("Target address blocked by proxy policy.", e.message)
            } finally {
                session.close()
            }
        }

        // Also test raw 16-byte Inet6Address IPv4-mapped form returned by a resolver.
        val rawMappedPrivate =
            Inet6Address.getByAddress(
                null,
                byteArrayOf(0, 0, 0, 0, 0, 0, 0, 0, 0, 0, -1, -1, 10, 0, 0, 1),
                -1,
            )
        val resolvedBlockedLists =
            listOf(
                listOf(InetAddress.getByName("10.0.0.1")),
                listOf(InetAddress.getByName("100.64.0.10")),
                listOf(InetAddress.getByName("fc00::1")),
                listOf(InetAddress.getByName("169.254.169.254")),
                listOf(InetAddress.getByName("2001:db8::1")),
                listOf(rawMappedPrivate),
                listOf(InetAddress.getByName("64:ff9b::10.0.0.1")),
                listOf(InetAddress.getByName("2002:0a00:0001::1")),
                // Mixed public + private candidate list must fail-closed before connecting.
                listOf(InetAddress.getByName("93.184.216.34"), InetAddress.getByName("10.0.0.1")),
                listOf(InetAddress.getByName("93.184.216.34"), InetAddress.getByName("fc00::1")),
            )
        for (candidates in resolvedBlockedLists) {
            val resolvedTransport =
                DirectSocketProxyTransport(
                    resolver = { candidates },
                    socketFactory = {
                        connectAttempts.incrementAndGet()
                        failingConnectSocket()
                    },
                    allowLoopbackTargets = true,
                )
            val session =
                resolvedTransport.openTcpSession(
                    ProxyConnectRequest(
                        host = "mixed.example",
                        port = 443,
                        protocol = "http-connect",
                        targetPolicy = ProxyTargetPolicy.PUBLIC_ONLY,
                    ),
                )
            try {
                session.awaitConnected(500)
                throw AssertionError("Expected PUBLIC_ONLY to block candidates $candidates")
            } catch (e: ProxyTransportException) {
                assertEquals(ProxyTransportFailureReason.targetBlocked, e.failureReason)
                assertEquals("Target address blocked by proxy policy.", e.message)
            } finally {
                session.close()
            }
        }
        assertEquals("Blocked targets must never reach socketFactory", 0, connectAttempts.get())

        // Public unicast IP reaches connect.
        val publicTransport =
            DirectSocketProxyTransport(
                resolver = { listOf(InetAddress.getByName("93.184.216.34")) },
                socketFactory = {
                    connectAttempts.incrementAndGet()
                    failingConnectSocket()
                },
            )
        val publicSession =
            publicTransport.openTcpSession(
                ProxyConnectRequest(
                    host = "public.example",
                    port = 443,
                    protocol = "http-connect",
                    targetPolicy = ProxyTargetPolicy.PUBLIC_ONLY,
                ),
            )
        try {
            publicSession.awaitConnected(500)
            throw AssertionError("Expected stub connect failure")
        } catch (e: ProxyTransportException) {
            assertEquals(ProxyTransportFailureReason.upstreamConnectFailed, e.failureReason)
        } finally {
            publicSession.close()
        }
        assertEquals(1, connectAttempts.get())
    }

    @Test
    fun targetPolicyNoRestrictedAllowsPrivateAndBlocksRestricted() {
        val connectAttempts = AtomicInteger(0)
        val privateTargets =
            listOf(
                "10.0.0.1",
                "172.16.0.1",
                "192.168.1.1",
                "100.64.0.1",
                "fc00::1",
                "64:ff9b:1::1",
                "::ffff:10.0.0.1",
                "64:ff9b::10.0.0.1",
                "2002:0a00:0001::1",
            )
        val transport =
            DirectSocketProxyTransport(
                resolver = { emptyList() },
                socketFactory = {
                    connectAttempts.incrementAndGet()
                    failingConnectSocket()
                },
                allowLoopbackTargets = true,
            )
        for (target in privateTargets) {
            val session =
                transport.openTcpSession(
                    ProxyConnectRequest(
                        host = target,
                        port = 443,
                        protocol = "http-connect",
                        targetPolicy = ProxyTargetPolicy.NO_RESTRICTED,
                    ),
                )
            try {
                session.awaitConnected(500)
                throw AssertionError("Expected stub connect failure for allowed private target $target")
            } catch (e: ProxyTransportException) {
                assertEquals("Private target $target should be allowed by NO_RESTRICTED", ProxyTransportFailureReason.upstreamConnectFailed, e.failureReason)
            } finally {
                session.close()
            }
        }
        assertEquals(privateTargets.size, connectAttempts.get())

        val restrictedTargets =
            listOf(
                "127.0.0.1",
                "::1",
                "0.0.0.0",
                "::",
                "169.254.169.254",
                "fe80::1",
                "fec0::1",
                "224.0.0.1",
                "ff02::1",
                "192.0.2.1",
                "2001:db8::1",
                "::ffff:169.254.169.254",
                "64:ff9b::127.0.0.1",
                "2002:7f00:0001::1",
            )
        val beforeBlocked = connectAttempts.get()
        for (target in restrictedTargets) {
            val session =
                transport.openTcpSession(
                    ProxyConnectRequest(
                        host = target,
                        port = 443,
                        protocol = "http-connect",
                        targetPolicy = ProxyTargetPolicy.NO_RESTRICTED,
                    ),
                )
            try {
                session.awaitConnected(500)
                throw AssertionError("Expected NO_RESTRICTED to block $target")
            } catch (e: ProxyTransportException) {
                assertEquals("Wrong reason for $target", ProxyTransportFailureReason.targetBlocked, e.failureReason)
                assertEquals("Target address blocked by proxy policy.", e.message)
            } finally {
                session.close()
            }
        }
        assertEquals(beforeBlocked, connectAttempts.get())
    }

    @Test
    fun gvisorProxyTransportEnforcesTargetPolicyOnLiteralAndTunneledCandidates() {
        val openCalls = AtomicInteger(0)
        val backend =
            object : GvisorTcpBackend {
                override fun open(
                    expectedGen: Long,
                    openId: Long,
                    af: Int,
                    remoteIp: ByteArray,
                    port: Int,
                    timeoutMs: Int,
                ): Long {
                    openCalls.incrementAndGet()
                    return 42L
                }

                override fun read(sessionId: Long, maxLen: Int, timeoutMs: Int): ByteArray? = null

                override fun write(sessionId: Long, bytes: ByteArray, offset: Int, length: Int, timeoutMs: Int): Int = length

                override fun close(sessionId: Long) = Unit
            }

        val candidatesTransport =
            GvisorProxyTransport(
                tunneledCandidatesResolver = { _, _ ->
                    listOf(InetAddress.getByName("93.184.216.34"), InetAddress.getByName("10.0.0.2"))
                },
                backend = backend,
            )
        val blockedSession =
            candidatesTransport.openTcpSession(
                ProxyConnectRequest(
                    host = "rebind.example",
                    port = 443,
                    protocol = "http-connect",
                    targetPolicy = ProxyTargetPolicy.PUBLIC_ONLY,
                ),
            )
        try {
            blockedSession.awaitConnected(500)
            throw AssertionError("Expected gVisor PUBLIC_ONLY to reject mixed public+private candidates")
        } catch (e: ProxyTransportException) {
            assertEquals(ProxyTransportFailureReason.targetBlocked, e.failureReason)
        } finally {
            blockedSession.close()
        }
        assertEquals(0, openCalls.get())

        val singleResolverTransport =
            GvisorProxyTransport(
                tunneledResolver = { "169.254.169.254" },
                backend = backend,
            )
        val restrictedSession =
            singleResolverTransport.openTcpSession(
                ProxyConnectRequest(
                    host = "metadata.example",
                    port = 80,
                    protocol = "http-connect",
                    targetPolicy = ProxyTargetPolicy.NO_RESTRICTED,
                ),
            )
        try {
            restrictedSession.awaitConnected(500)
            throw AssertionError("Expected gVisor NO_RESTRICTED to reject link-local")
        } catch (e: ProxyTransportException) {
            assertEquals(ProxyTransportFailureReason.targetBlocked, e.failureReason)
        } finally {
            restrictedSession.close()
        }
        assertEquals(0, openCalls.get())
    }

    private fun failingConnectSocket(): Socket =
        object : Socket() {
            override fun connect(endpoint: java.net.SocketAddress?, timeout: Int) {
                throw IOException("stub connect failed")
            }
        }

    @Suppress("UNCHECKED_CAST")
    private fun recordedUdpRemotes(association: ProxyUdpAssociation): MutableSet<InetSocketAddress> {
        val field = association.javaClass.getDeclaredField("remotes")
        field.isAccessible = true
        return field.get(association) as MutableSet<InetSocketAddress>
    }

    private fun directUdpSocket(association: ProxyUdpAssociation): DatagramSocket {
        val field = association.javaClass.getDeclaredField("socket")
        field.isAccessible = true
        return field.get(association) as DatagramSocket
    }
}
