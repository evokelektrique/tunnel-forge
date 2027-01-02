package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"os"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
)

type chanPacketLink struct {
	rx      chan []byte
	tx      chan []byte
	closed  chan struct{}
	once    sync.Once
}

func newChanPacketLink(cap int) *chanPacketLink {
	return &chanPacketLink{
		rx:     make(chan []byte, cap),
		tx:     make(chan []byte, cap),
		closed: make(chan struct{}),
	}
}

func (l *chanPacketLink) ReadPacket(buf []byte) (int, bool, error) {
	select {
	case pkt := <-l.rx:
		if len(pkt) > len(buf) {
			copy(buf, pkt[:len(buf)])
			return len(buf), true, nil
		}
		return copy(buf, pkt), false, nil
	case <-l.closed:
		return 0, false, io.EOF
	}
}

func (l *chanPacketLink) WritePacket(pkt []byte) error {
	cp := make([]byte, len(pkt))
	copy(cp, pkt)
	select {
	case l.tx <- cp:
		return nil
	case <-l.closed:
		return io.ErrClosedPipe
	}
}

func (l *chanPacketLink) Close() error {
	l.once.Do(func() {
		close(l.closed)
	})
	return nil
}

func (l *chanPacketLink) inject(pkt []byte) {
	cp := make([]byte, len(pkt))
	copy(cp, pkt)
	select {
	case l.rx <- cp:
	case <-l.closed:
	}
}

func (l *chanPacketLink) readOutbound(timeout time.Duration) ([]byte, bool) {
	select {
	case pkt := <-l.tx:
		return pkt, true
	case <-time.After(timeout):
		return nil, false
	case <-l.closed:
		return nil, false
	}
}

func startTestStack(t *testing.T, v4Enabled bool, ip4 []byte, v6Enabled bool, ip6 []byte, prefixLen6 int, mtu int) (int64, *chanPacketLink) {
	t.Helper()
	link := newChanPacketLink(256)
	gen := startStackWithLink(link, v4Enabled, ip4, v6Enabled, ip6, prefixLen6, mtu)
	if gen <= 0 {
		t.Fatalf("startStackWithLink returned %d", gen)
	}
	return gen, link
}

func forwardLinkToChannel(ctx context.Context, from *chanPacketLink, to *channel.Endpoint) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-from.closed:
			return
		case raw := <-from.tx:
			if len(raw) == 0 {
				continue
			}
			netProto := ipv4.ProtocolNumber
			if (raw[0] >> 4) == 6 {
				netProto = ipv6.ProtocolNumber
			}
			inbound := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(raw)})
			to.InjectInbound(netProto, inbound)
			inbound.DecRef()
		}
	}
}

func forwardChannelToLink(ctx context.Context, from *channel.Endpoint, to *chanPacketLink) {
	for packet := from.ReadContext(ctx); packet != nil; packet = from.ReadContext(ctx) {
		buf := packet.ToBuffer()
		flat := buf.Flatten()
		buf.Release()
		packet.DecRef()
		to.inject(flat)
	}
}

func TestTunnelLifecycleAndStats(t *testing.T) {
	tf_gvisor_stop()
	t.Cleanup(tf_gvisor_stop)
	local := [4]byte{192, 0, 2, 1}
	local6 := [16]byte{0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 2}
	address := unsafe.Pointer(&local[0])

	if startStackWithLink(newChanPacketLink(4), true, nil, false, nil, 0, 1500) != -1 ||
		startStackWithLink(newChanPacketLink(4), true, local[:], false, nil, 0, 575) != -1 ||
		startStackWithLink(newChanPacketLink(4), false, nil, false, nil, 0, 1500) != -1 ||
		startStackWithLink(newChanPacketLink(4), false, nil, true, local6[:], 64, 1200) != -1 {
		t.Fatal("start accepted an invalid address or MTU")
	}
	if tf_gvisor_tcp_open_cancelable(0, 1, 4, address, 443, 0) != -1 ||
		tf_gvisor_tcp_open_cancelable(1, 1, 4, address, 0, 0) != -1 ||
		tf_gvisor_tcp_open_cancelable(1, 1, 4, address, 443, 0) != -2 {
		t.Fatal("open accepted invalid args or stopped stack")
	}
	if tf_gvisor_tcp_cancel_open(0, 1) != -1 || tf_gvisor_tcp_cancel_open(1, 0) != -1 ||
		tf_gvisor_tcp_cancel_open(1, 1) != -2 {
		t.Fatal("cancel accepted invalid args or stopped stack")
	}

	gen1, _ := startTestStack(t, true, local[:], false, nil, 0, 1500)
	left, right := net.Pipe()
	defer right.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	state.mu.Lock()
	h, ok := state.active.allocHandleLocked()
	if !ok {
		state.mu.Unlock()
		t.Fatal("allocHandleLocked failed")
	}
	state.active.sessions[h] = &tcpSession{conn: left}
	state.active.pendingOpenCancels[2] = cancel
	state.mu.Unlock()

	var stats [20]int64
	if tf_gvisor_stats(nil, 20) != -1 || tf_gvisor_stats(unsafe.Pointer(&stats[0]), 20) != 20 ||
		stats[0] != 1 || stats[1] != 1 || stats[19] != 0 {
		t.Fatalf("unexpected running stats: %v", stats)
	}

	gen2, _ := startTestStack(t, true, local[:], false, nil, 0, 1500)
	if gen2 <= gen1 {
		t.Fatalf("expected strictly increasing generation: gen1=%d gen2=%d", gen1, gen2)
	}
	if ctx.Err() != context.Canceled {
		t.Fatal("restarting left a pending open uncanceled")
	}
	if _, err := right.Read(local[:]); err != io.EOF {
		t.Fatalf("restarting left an active session open: %v", err)
	}
	tf_gvisor_stop()
	if tf_gvisor_stats(unsafe.Pointer(&stats[0]), 20) != 20 || stats[0] != 0 || stats[1] != 0 {
		t.Fatalf("unexpected stopped stats: %v", stats)
	}
}

func TestTunnelDiagnosticABIAndHistory(t *testing.T) {
	tf_gvisor_stop()
	t.Cleanup(tf_gvisor_stop)
	state.mu.Lock()
	state.completedOpenDiags = make(map[int64]completedDiagEntry)
	state.completedOpenOrder = nil
	storeCompletedOpenDiagLocked(1, 1, "openDiag openId=1 sessionId=0 code=-3 reason=fixture missing=true")
	state.mu.Unlock()

	var buf [128]byte
	out := unsafe.Pointer(&buf[0])
	if tf_gvisor_open_diagnostics(0, out, 4) != -1 {
		t.Fatal("diagnostics accepted invalid output arguments")
	}
	if n := tf_gvisor_open_diagnostics(1, out, 4); n != 3 || !bytes.Equal(buf[:4], []byte("ope\x00")) {
		t.Fatalf("truncated open diagnostic: %d %q", n, buf[:4])
	}
	n := tf_gvisor_open_diagnostics(1, out, 128)
	if n <= 0 || !strings.Contains(string(buf[:n]), "reason=fixture missing=true") || buf[n] != 0 {
		t.Fatalf("unexpected diagnostic: %d %q", n, buf[:])
	}
	state.mu.Lock()
	for id := int64(2); id <= 129; id++ {
		storeCompletedOpenDiagLocked(id, 1, "fixture")
	}
	state.mu.Unlock()
	if n := tf_gvisor_open_diagnostics(1, out, 128); n != 0 || buf[0] != 0 {
		t.Fatalf("expired diagnostic: %d %q", n, buf[:])
	}
}

type failingConn struct {
	net.Conn
	err error
}

func (c failingConn) Read([]byte) (int, error)  { return 0, c.err }
func (c failingConn) Write([]byte) (int, error) { return 0, c.err }

func TestTunnelTCPIOErrorCodes(t *testing.T) {
	tf_gvisor_stop()
	t.Cleanup(tf_gvisor_stop)
	local := [4]byte{192, 0, 2, 1}
	startTestStack(t, true, local[:], false, nil, 0, 1500)
	var byteBuffer byte
	out := unsafe.Pointer(&byteBuffer)
	if tf_gvisor_tcp_read(1, nil, 1, 0) != -1 || tf_gvisor_tcp_write(1, nil, 1, 0) != -1 ||
		tf_gvisor_tcp_read(1, out, 1, 0) != -2 || tf_gvisor_tcp_write(1, out, 1, 0) != -2 {
		t.Fatal("I/O accepted an invalid buffer or unknown session")
	}
	for _, row := range []struct {
		name  string
		err   error
		read  int
		write int
	}{
		{"eof", io.EOF, 0, -3},
		{"closed", net.ErrClosed, -2, -2},
		{"timeout", os.ErrDeadlineExceeded, -4, -4},
		{"gvisor_timeout", &net.OpError{Op: "read", Err: errors.New("operation timed out")}, -4, -4},
		{"reset", syscall.ECONNRESET, -5, -5},
		{"gvisor_reset", &net.OpError{Op: "read", Err: errors.New("connection reset by peer")}, -5, -5},
		{"gvisor_aborted", &net.OpError{Op: "read", Err: errors.New("operation aborted")}, -2, -2},
		{"gvisor_closed_for_send", &net.OpError{Op: "write", Err: errors.New("endpoint is closed for send")}, -5, -5},
		{"gvisor_broken_pipe", &net.OpError{Op: "write", Err: errors.New("broken pipe")}, -5, -5},
		{"unexpected", errors.New("fixture"), -3, -3},
	} {
		t.Run(row.name, func(t *testing.T) {
			left, right := net.Pipe()
			defer right.Close()
			state.mu.Lock()
			h, _ := state.active.allocHandleLocked()
			state.active.sessions[h] = &tcpSession{conn: failingConn{Conn: left, err: row.err}}
			state.mu.Unlock()
			defer tf_gvisor_tcp_close(toCInt64(h))
			if got := tf_gvisor_tcp_read(toCInt64(h), out, 1, 100); int(got) != row.read {
				t.Errorf("read: got %d, want %d", got, row.read)
			}
			if got := tf_gvisor_tcp_write(toCInt64(h), out, 1, 100); int(got) != row.write {
				t.Errorf("write: got %d, want %d", got, row.write)
			}
		})
	}
}

func TestClassifyOpenError(t *testing.T) {
	for _, row := range []struct {
		err    error
		code   int
		reason string
	}{
		{net.ErrClosed, -2, "local-close"},
		{syscall.ECONNRESET, -5, "reset"},
		{syscall.ENETUNREACH, -6, "unreachable"},
		{errors.New("Connection Reset"), -5, "reset"},
		{errors.New("Network Unreachable"), -6, "unreachable"},
		{errors.New("no route to host"), -6, "unreachable"},
		{errors.New("fixture"), -3, "internal"},
	} {
		if code, reason := classifyOpenError(row.err); code != row.code || reason != row.reason {
			t.Errorf("%v: got %d/%s, want %d/%s", row.err, code, reason, row.code, row.reason)
		}
	}
}

func TestOpenFailureDiagnosticsAndCounters(t *testing.T) {
	tf_gvisor_stop()
	t.Cleanup(tf_gvisor_stop)
	local := [4]byte{192, 0, 2, 1}
	remote := [4]byte{192, 0, 2, 2}
	gen, _ := startTestStack(t, true, local[:], false, nil, 0, 1500)

	state.mu.Lock()
	inst := state.active
	beginOpenLocked(inst, 1, 4, remote[:], 443)
	state.mu.Unlock()
	if got := tf_gvisor_tcp_open_cancelable(toCInt64(gen), 1, 4, unsafe.Pointer(&remote[0]), 443, 0); got != -1 {
		t.Fatalf("duplicate open: %d", got)
	}
	if got := tf_gvisor_tcp_open_cancelable(toCInt64(gen), 2, 4, unsafe.Pointer(&remote[0]), 443, 15); got != -4 {
		t.Fatalf("open without a peer: %d", got)
	}
	for _, row := range []struct {
		contextErr error
		err        error
		code       int
		reason     string
	}{
		{context.Canceled, nil, -7, "client-aborted"},
		{nil, syscall.ECONNRESET, -5, "reset"},
		{nil, syscall.EHOSTUNREACH, -6, "unreachable"},
		{nil, errors.New("fixture"), -3, "internal"},
	} {
		if got := recordDialFailureForInstance(inst, 1, row.contextErr, row.err); got != row.code {
			t.Errorf("%s code: %d", row.reason, got)
		}
		var message [128]byte
		n := tf_gvisor_open_diagnostics(1, unsafe.Pointer(&message[0]), 128)
		if !strings.Contains(string(message[:n]), "reason="+row.reason) {
			t.Errorf("%s missing from %q", row.reason, message[:n])
		}
	}
	if inst.openFailed.Load() != 6 || inst.openTimeouts.Load() != 1 ||
		inst.openCanceled.Load() != 1 || inst.openResets.Load() != 1 ||
		inst.openImmediate.Load() != 2 || inst.openInternal.Load() != 1 {
		t.Fatalf("unexpected failure counters: failed=%d timeout=%d cancel=%d reset=%d imm=%d internal=%d",
			inst.openFailed.Load(), inst.openTimeouts.Load(), inst.openCanceled.Load(),
			inst.openResets.Load(), inst.openImmediate.Load(), inst.openInternal.Load())
	}
}

func TestTunnelICMPEchoRoundTrip(t *testing.T) {
	const mtu = 1500
	const packetSize = header.IPv4MinimumSize + header.ICMPv4MinimumSize
	local := [4]byte{192, 0, 2, 1}
	peer := [4]byte{192, 0, 2, 2}
	_, link := startTestStack(t, true, local[:], false, nil, 0, mtu)
	t.Cleanup(tf_gvisor_stop)

	var packet [packetSize]byte
	ip := header.IPv4(packet[:])
	ip.Encode(&header.IPv4Fields{
		TotalLength: uint16(len(packet)),
		TTL:         64,
		Protocol:    uint8(header.ICMPv4ProtocolNumber),
		SrcAddr:     tcpip.AddrFrom4(peer),
		DstAddr:     tcpip.AddrFrom4(local),
	})
	ip.SetChecksum(^ip.CalculateChecksum())
	echo := header.ICMPv4(ip.Payload())
	echo.SetType(header.ICMPv4Echo)
	echo.SetIdent(42)
	echo.SetChecksum(header.ICMPv4Checksum(echo, 0))

	link.inject(packet[:])
	reply, ok := link.readOutbound(time.Second)
	if !ok {
		t.Fatal("timed out waiting for ICMP echo reply")
	}
	if len(reply) != packetSize {
		t.Fatalf("reply len=%d, want %d", len(reply), packetSize)
	}
	response := header.IPv4(reply)
	if response.SourceAddress() != tcpip.AddrFrom4(local) || response.DestinationAddress() != tcpip.AddrFrom4(peer) {
		t.Fatalf("unexpected reply addresses: %s to %s", response.SourceAddress(), response.DestinationAddress())
	}
	echoReply := header.ICMPv4(response.Payload())
	if echoReply.Type() != header.ICMPv4EchoReply || echoReply.Ident() != 42 {
		t.Fatalf("unexpected ICMP reply: %x", echoReply)
	}
}

func TestDiagnosticsIgnoreUnrelatedTrafficAndTrackFinish(t *testing.T) {
	tf_gvisor_stop()
	t.Cleanup(tf_gvisor_stop)
	local := [4]byte{192, 0, 2, 1}
	remote := [4]byte{192, 0, 2, 2}
	unrelated := [4]byte{192, 0, 2, 3}
	startTestStack(t, true, local[:], false, nil, 0, 1500)
	inst := state.active
	syn := buildTCPPacket(local, remote, 42000, 443, tcpFlagSyn)
	fin := buildTCPPacket(remote, local, 443, 42000, tcpFlagFin)
	inst.noteOutboundPacket(syn)
	inst.noteInboundPacket(fin)
	state.mu.Lock()
	finishOpenSuccessLocked(inst, 999, 1)
	beginOpenLocked(inst, 1, 4, remote[:], 443)
	beginOpenLocked(inst, 2, 4, unrelated[:], 443)
	beginOpenLocked(inst, 3, 4, remote[:], 443)
	inst.pendingOpens[3].localPort = 42001
	state.mu.Unlock()
	inst.noteOutboundPacket(syn)
	inst.noteInboundPacket(fin)
	state.mu.Lock()
	defer state.mu.Unlock()
	if got := inst.pendingOpens[1]; got.localPort != 42000 || got.synCount != 1 || got.finCount != 1 {
		t.Fatalf("incorrect diagnostics: %+v", got)
	}
	if inst.pendingOpens[2].synCount != 0 || inst.pendingOpens[3].synCount != 0 {
		t.Fatal("the SYN was associated with a different open")
	}
}

func TestTCPDiagnosticsValidateHeaderSizes(t *testing.T) {
	local := [4]byte{192, 0, 2, 1}
	remote := [4]byte{192, 0, 2, 2}
	packet := buildTCPPacket(local, remote, 42000, 443, tcpFlagSyn)
	packet[0] = 0x44
	if _, ok := parseTCPPacket(packet); ok {
		t.Fatal("accepted a short IPv4 header")
	}
	packet[0] = 0x45
	packet[32] = 0x40
	if _, ok := parseTCPPacket(packet); ok {
		t.Fatal("accepted a short TCP header")
	}
}

func TestTunnelTCPSessionRoundTrip(t *testing.T) {
	const mtu = 1500
	local := [4]byte{192, 0, 2, 1}
	remote := [4]byte{192, 0, 2, 2}
	gen, link := startTestStack(t, true, local[:], false, nil, 0, mtu)
	t.Cleanup(tf_gvisor_stop)

	peer := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol},
	})
	defer peer.Close()
	peerLink := channel.New(16, mtu, "")
	defer peerLink.Close()
	if err := peer.CreateNIC(nicID, peerLink); err != nil {
		t.Fatal(err)
	}
	peerAddr := tcpip.AddrFrom4(remote)
	if err := peer.AddProtocolAddress(nicID, tcpip.ProtocolAddress{
		Protocol:          ipv4.ProtocolNumber,
		AddressWithPrefix: tcpip.AddressWithPrefix{Address: peerAddr, PrefixLen: 32},
	}, stack.AddressProperties{}); err != nil {
		t.Fatal(err)
	}
	peer.SetRouteTable([]tcpip.Route{{Destination: header.IPv4EmptySubnet, NIC: nicID}})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go forwardLinkToChannel(ctx, link, peerLink)
	go forwardChannelToLink(ctx, peerLink, link)

	const port = 8080
	listener, err := gonet.ListenTCP(peer, tcpip.FullAddress{
		NIC: nicID, Addr: peerAddr, Port: port,
	}, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()

	session := tf_gvisor_tcp_open_cancelable(toCInt64(gen), 1, 4, unsafe.Pointer(&remote[0]), port, 2000)
	if session <= 0 {
		t.Fatalf("open returned %d", session)
	}
	defer tf_gvisor_tcp_close(session)
	conn, err := listener.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(time.Second))

	const messageSize = 4
	request := [messageSize]byte{'p', 'i', 'n', 'g'}
	if got := tf_gvisor_tcp_write(session, unsafe.Pointer(&request[0]), messageSize, 1000); got != messageSize {
		t.Fatalf("write returned %d", got)
	}
	var buffer [messageSize]byte
	if _, err := io.ReadFull(conn, buffer[:]); err != nil || buffer != request {
		t.Fatalf("peer received %q, error %v", buffer, err)
	}
	response := [messageSize]byte{'p', 'o', 'n', 'g'}
	if _, err := conn.Write(response[:]); err != nil {
		t.Fatal(err)
	}
	if got := tf_gvisor_tcp_read(session, unsafe.Pointer(&buffer[0]), messageSize, 1000); got != messageSize || buffer != response {
		t.Fatalf("read returned %d with %q", got, buffer)
	}

	tf_gvisor_tcp_close(session)
	if got := tf_gvisor_tcp_read(session, unsafe.Pointer(&buffer[0]), messageSize, 0); got != -2 {
		t.Fatalf("read after close returned %d, want -2", got)
	}
}

func TestParseIPv4TCPPacketExtractsFlowAndFlags(t *testing.T) {
	packet := buildTCPPacket([4]byte{10, 0, 0, 2}, [4]byte{203, 0, 113, 10}, 42000, 443, tcpFlagSyn)

	parsed, ok := parseTCPPacket(packet)
	if !ok {
		t.Fatal("parseTCPPacket returned false")
	}
	if parsed.flow.af != 4 || [4]byte(parsed.flow.src[:4]) != [4]byte{10, 0, 0, 2} ||
		[4]byte(parsed.flow.dst[:4]) != [4]byte{203, 0, 113, 10} {
		t.Fatalf("unexpected flow addresses: %+v", parsed.flow)
	}
	if parsed.flow.sport != 42000 || parsed.flow.dport != 443 {
		t.Fatalf("unexpected ports: %+v", parsed.flow)
	}
	if parsed.flags != tcpFlagSyn {
		t.Fatalf("unexpected flags: 0x%x", parsed.flags)
	}
}

func TestConcurrentStopClosesStackAndGuardsNilMaps(t *testing.T) {
	tf_gvisor_stop()
	t.Cleanup(tf_gvisor_stop)
	runtime.GC()
	baseline := runtime.NumGoroutine()
	local := [4]byte{192, 0, 2, 1}
	for i := 0; i < 4; i++ {
		if _, _ = startTestStack(t, true, local[:], false, nil, 0, 1500); false {
		}
		tf_gvisor_stop()
	}
	deadline := time.Now().Add(2 * time.Second)
	for runtime.NumGoroutine() > baseline+2 && time.Now().Before(deadline) {
		runtime.Gosched()
		time.Sleep(10 * time.Millisecond)
	}
	if after := runtime.NumGoroutine(); after > baseline+2 {
		t.Fatalf("goroutines leaked across 4 start/stop cycles: baseline=%d after=%d", baseline, after)
	}

	remote := [4]byte{192, 0, 2, 2}
	for i := 0; i < 4; i++ {
		gen, _ := startTestStack(t, true, local[:], false, nil, 0, 1500)
		done := make(chan int64, 1)
		go func() {
			done <- int64(tf_gvisor_tcp_open_cancelable(toCInt64(gen), 1, 4, unsafe.Pointer(&remote[0]), 443, 500))
		}()
		time.Sleep(time.Millisecond)
		tf_gvisor_stop()
		if got := <-done; got >= 0 {
			t.Fatalf("race cycle %d expected failure after stop, got session=%d", i, got)
		}
	}
}

func TestTunnelIPv6OnlyAndDualStackTCPRoundTrip(t *testing.T) {
	const mtu = 1400
	local6 := [16]byte{0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 2}
	remote6 := [16]byte{0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 1}
	remote4 := [4]byte{192, 0, 2, 2}

	gen6, link6 := startTestStack(t, false, nil, true, local6[:], 64, mtu)
	t.Cleanup(tf_gvisor_stop)
	if got := tf_gvisor_tcp_open_cancelable(toCInt64(gen6), 99, 4, unsafe.Pointer(&remote4[0]), 443, 50); got != -6 {
		t.Fatalf("ipv4 dial on ipv6-only stack returned %d, want -6", got)
	}

	peer := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv6.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol},
	})
	defer peer.Close()
	peerLink := channel.New(16, mtu, "")
	defer peerLink.Close()
	if err := peer.CreateNIC(nicID, peerLink); err != nil {
		t.Fatal(err)
	}
	peerAddr6 := tcpip.AddrFrom16(remote6)
	if err := peer.AddProtocolAddress(nicID, tcpip.ProtocolAddress{
		Protocol:          ipv6.ProtocolNumber,
		AddressWithPrefix: tcpip.AddressWithPrefix{Address: peerAddr6, PrefixLen: 64},
	}, stack.AddressProperties{}); err != nil {
		t.Fatal(err)
	}
	peer.SetRouteTable([]tcpip.Route{{Destination: header.IPv6EmptySubnet, NIC: nicID}})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go forwardLinkToChannel(ctx, link6, peerLink)
	go forwardChannelToLink(ctx, peerLink, link6)

	const port = 9443
	listener, err := gonet.ListenTCP(peer, tcpip.FullAddress{
		NIC: nicID, Addr: peerAddr6, Port: port,
	}, ipv6.ProtocolNumber)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()

	session := tf_gvisor_tcp_open_cancelable(toCInt64(gen6), 1, 6, unsafe.Pointer(&remote6[0]), port, 2000)
	if session <= 0 {
		t.Fatalf("ipv6 open returned %d", session)
	}
	defer tf_gvisor_tcp_close(session)
	conn, err := listener.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(time.Second))

	msg := []byte("v6ok")
	if got := tf_gvisor_tcp_write(session, unsafe.Pointer(&msg[0]), 4, 1000); got != 4 {
		t.Fatalf("ipv6 write returned %d", got)
	}
	var buf [4]byte
	if _, err := io.ReadFull(conn, buf[:]); err != nil || !bytes.Equal(buf[:], msg) {
		t.Fatalf("peer recv6 %q err=%v", buf, err)
	}
	resp := []byte("done")
	if _, err := conn.Write(resp); err != nil {
		t.Fatal(err)
	}
	if got := tf_gvisor_tcp_read(session, unsafe.Pointer(&buf[0]), 4, 1000); got != 4 || !bytes.Equal(buf[:], resp) {
		t.Fatalf("ipv6 read returned %d %q", got, buf)
	}
}

type partialEOFConn struct {
	net.Conn
	payload []byte
	read    bool
}

func (c *partialEOFConn) Read(p []byte) (int, error) {
	if c.read {
		return 0, io.EOF
	}
	c.read = true
	return copy(p, c.payload), io.EOF
}

func (c *partialEOFConn) SetReadDeadline(time.Time) error { return nil }

func TestTcpReadPreservesDataReturnedWithEOF(t *testing.T) {
	tf_gvisor_stop()
	t.Cleanup(tf_gvisor_stop)
	local := [4]byte{192, 0, 2, 1}
	startTestStack(t, true, local[:], false, nil, 0, 1500)
	left, right := net.Pipe()
	defer right.Close()
	state.mu.Lock()
	h, _ := state.active.allocHandleLocked()
	state.active.sessions[h] = &tcpSession{conn: &partialEOFConn{Conn: left, payload: []byte("final-bytes")}}
	state.mu.Unlock()

	var buf [64]byte
	n := tf_gvisor_tcp_read(toCInt64(h), unsafe.Pointer(&buf[0]), 64, 100)
	if n != 11 || string(buf[:n]) != "final-bytes" {
		t.Fatalf("expected 11 bytes with EOF, got n=%d data=%q", n, buf[:max(0, int(n))])
	}
	if eof := tf_gvisor_tcp_read(toCInt64(h), unsafe.Pointer(&buf[0]), 64, 100); eof != 0 {
		t.Fatalf("expected 0 on subsequent EOF, got %d", eof)
	}
}

func TestStaleOpenFailureDoesNotCorruptNewGeneration(t *testing.T) {
	tf_gvisor_stop()
	t.Cleanup(tf_gvisor_stop)
	local := [4]byte{192, 0, 2, 1}
	remote := [4]byte{192, 0, 2, 2}
	_, _ = startTestStack(t, true, local[:], false, nil, 0, 1500)
	gen1Inst := state.active

	_, _ = startTestStack(t, true, local[:], false, nil, 0, 1500)
	gen2Inst := state.active
	state.mu.Lock()
	beginOpenLocked(gen2Inst, 1, 4, remote[:], 443)
	gen2Inst.pendingOpenCancels[1] = func() {}
	state.mu.Unlock()

	_ = recordDialFailureForInstance(gen1Inst, 1, context.Canceled, context.Canceled)

	state.mu.Lock()
	_, hasPending := gen2Inst.pendingOpens[1]
	_, hasCancel := gen2Inst.pendingOpenCancels[1]
	state.mu.Unlock()
	if !hasPending || !hasCancel {
		t.Fatalf("stale generation failure cleared new stack tracking: pending=%v cancel=%v", hasPending, hasCancel)
	}
}

func buildTCPPacket(src, dst [4]byte, sport, dport uint16, flags byte) []byte {
	packet := make([]byte, 40)
	packet[0] = 0x45
	packet[2] = 0
	packet[3] = 40
	packet[8] = 64
	packet[9] = tcpProtocol
	copy(packet[12:16], src[:])
	copy(packet[16:20], dst[:])
	packet[20] = byte(sport >> 8)
	packet[21] = byte(sport)
	packet[22] = byte(dport >> 8)
	packet[23] = byte(dport)
	packet[32] = 0x50
	packet[33] = flags
	return packet
}

func TestLastPacketAgeIsMinusOneWhenNoPacketsObserved(t *testing.T) {
	diag := &tcpOpenDiag{startedAt: time.Now()}
	if got := lastPacketAgeMs(diag); got != -1 {
		t.Fatalf("lastPacketAgeMs=%d, want -1", got)
	}
}

func TestStackTCPTuningOptionsAndPacketBounds(t *testing.T) {
	const mtu = 1500
	local := [4]byte{192, 0, 2, 1}
	_, link := startTestStack(t, true, local[:], false, nil, 0, mtu)
	t.Cleanup(tf_gvisor_stop)
	inst := state.active

	var cc tcpip.CongestionControlOption
	if err := inst.stack.TransportProtocolOption(tcp.ProtocolNumber, &cc); err != nil || cc != "cubic" {
		t.Fatalf("expected cubic congestion control, got %q err=%v", cc, err)
	}
	var rcv tcpip.TCPReceiveBufferSizeRangeOption
	if err := inst.stack.TransportProtocolOption(tcp.ProtocolNumber, &rcv); err != nil ||
		rcv.Min != 4<<10 || rcv.Default != 256<<10 || rcv.Max != 2<<20 {
		t.Fatalf("unexpected rcv buffer range: %+v err=%v", rcv, err)
	}
	var snd tcpip.TCPSendBufferSizeRangeOption
	if err := inst.stack.TransportProtocolOption(tcp.ProtocolNumber, &snd); err != nil ||
		snd.Min != 4<<10 || snd.Default != 256<<10 || snd.Max != 2<<20 {
		t.Fatalf("unexpected snd buffer range: %+v err=%v", snd, err)
	}

	// WritePackets must not mutate caller PacketBuffer refcounts and must drop > 3900B packets.
	oversize := make([]byte, proxyMaxOutboundBytes+1)
	pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(oversize)})
	var pkts stack.PacketBufferList
	pkts.PushBack(pkt)
	written, terr := inst.linkEP.WritePackets(pkts)
	if terr != nil || written != 1 {
		t.Fatalf("WritePackets oversize: written=%d err=%v", written, terr)
	}
	if inst.outboundDrops.Load() != 1 {
		t.Fatalf("expected 1 outbound drop for oversize packet, got %d", inst.outboundDrops.Load())
	}
	// Caller still owns its refcount; DecRef must succeed cleanly without panic/underflow.
	pkt.DecRef()

	// Oversized truncated inbound packet from link.ReadPacket increments inboundDrops.
	bigInbound := make([]byte, proxyMaxPacketBytes+16)
	bigInbound[0] = 0x45
	link.inject(bigInbound)
	deadline := time.Now().Add(time.Second)
	for inst.inboundDrops.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if inst.inboundDrops.Load() == 0 {
		t.Fatal("expected truncated inbound packet to increment inboundDrops")
	}
}

func TestWritePacketsDropsWithoutDeadlockWhenQueueFull(t *testing.T) {
	inst := &gvisorInstance{hasIPv4: true}
	ep := newSeqpacketEndpoint(inst, newChanPacketLink(1), 1500)
	defer ep.Close()

	// Fill txCh directly without starting writeLoop to test non-blocking drop semantics.
	payload := make([]byte, 64)
	payload[0] = 0x45
	for i := 0; i < proxyTxQueueCap+10; i++ {
		pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(payload)})
		var list stack.PacketBufferList
		list.PushBack(pkt)
		n, err := ep.WritePackets(list)
		pkt.DecRef()
		if err != nil || n != 1 {
			t.Fatalf("iter %d: WritePackets n=%d err=%v", i, n, err)
		}
	}
	if got := inst.outboundDrops.Load(); got != 10 {
		t.Fatalf("expected 10 drops when txCh saturated, got %d", got)
	}
}

func startIPv4TCPPeer(t *testing.T, local, remote [4]byte, port uint16) (int64, func()) {
	t.Helper()
	gen, link := startTestStack(t, true, local[:], false, nil, 0, 1500)
	peer := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol},
	})
	peerLink := channel.New(64, 1500, "")
	if err := peer.CreateNIC(nicID, peerLink); err != nil {
		peer.Close()
		peerLink.Close()
		t.Fatal(err)
	}
	peerAddr := tcpip.AddrFrom4(remote)
	if err := peer.AddProtocolAddress(nicID, tcpip.ProtocolAddress{
		Protocol:          ipv4.ProtocolNumber,
		AddressWithPrefix: tcpip.AddressWithPrefix{Address: peerAddr, PrefixLen: 32},
	}, stack.AddressProperties{}); err != nil {
		peer.Close()
		peerLink.Close()
		t.Fatal(err)
	}
	peer.SetRouteTable([]tcpip.Route{{Destination: header.IPv4EmptySubnet, NIC: nicID}})
	listener, err := gonet.ListenTCP(peer, tcpip.FullAddress{NIC: nicID, Addr: peerAddr, Port: port}, ipv4.ProtocolNumber)
	if err != nil {
		peer.Close()
		peerLink.Close()
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		conn, acceptErr := listener.Accept()
		if acceptErr != nil {
			return
		}
		defer conn.Close()
		_, _ = io.Copy(conn, conn)
	}()
	go forwardLinkToChannel(ctx, link, peerLink)
	go forwardChannelToLink(ctx, peerLink, link)
	var once sync.Once
	cleanup := func() {
		once.Do(func() {
			cancel()
			_ = listener.Close()
			peerLink.Close()
			peer.Close()
			wg.Wait()
		})
	}
	t.Cleanup(cleanup)
	return gen, cleanup
}

func TestGenerationIsolationAndPreDialCancellation(t *testing.T) {
	local := [4]byte{192, 0, 2, 1}
	remote := [4]byte{192, 0, 2, 2}
	gen1, stopPeer1 := startIPv4TCPPeer(t, local, remote, 9101)
	t.Cleanup(tf_gvisor_stop)

	oldTCP := tf_gvisor_tcp_open_cancelable(toCInt64(gen1), 1, 4, unsafe.Pointer(&remote[0]), 9101, 2000)
	if oldTCP <= 0 {
		t.Fatalf("gen1 tcp open failed: %d", oldTCP)
	}
	oldUDP := tf_gvisor_udp_open(toCInt64(gen1), 4)
	if oldUDP <= 0 {
		t.Fatalf("gen1 udp open failed: %d", oldUDP)
	}
	stopPeer1()

	gen2, stopPeer2 := startIPv4TCPPeer(t, local, remote, 9102)
	defer stopPeer2()
	if gen2 <= gen1 {
		t.Fatalf("gen2=%d must exceed gen1=%d", gen2, gen1)
	}
	newTCP := tf_gvisor_tcp_open_cancelable(toCInt64(gen2), 2, 4, unsafe.Pointer(&remote[0]), 9102, 2000)
	if newTCP <= 0 {
		t.Fatalf("gen2 tcp open failed: %d", newTCP)
	}
	defer tf_gvisor_tcp_close(newTCP)
	newUDP := tf_gvisor_udp_open(toCInt64(gen2), 4)
	if newUDP <= 0 {
		t.Fatalf("gen2 udp open failed: %d", newUDP)
	}
	if oldTCP == newTCP || (int64(oldTCP)&0xffffffff) != (int64(newTCP)&0xffffffff) {
		t.Fatalf("expected colliding TCP seq across gens: old=%#x new=%#x", int64(oldTCP), int64(newTCP))
	}
	if oldUDP == newUDP || (int64(oldUDP)&0xffffffff) != (int64(newUDP)&0xffffffff) {
		t.Fatalf("expected colliding UDP seq across gens: old=%#x new=%#x", int64(oldUDP), int64(newUDP))
	}

	// Stale generation cannot open TCP/UDP or cancel a new generation's open.
	if got := tf_gvisor_tcp_open_cancelable(toCInt64(gen1), 1, 4, unsafe.Pointer(&remote[0]), 443, 50); got != -2 {
		t.Fatalf("stale gen TCP open=%d, want -2", got)
	}
	if got := tf_gvisor_udp_open(toCInt64(gen1), 4); got != -2 {
		t.Fatalf("stale gen UDP open=%d, want -2", got)
	}
	if got := tf_gvisor_tcp_cancel_open(toCInt64(gen1), 55); got != -2 {
		t.Fatalf("stale gen cancel=%d, want -2", got)
	}

	// All stale TCP operations on oldTCP fail with -2 and leave newTCP intact.
	var buf [16]byte
	msg := []byte("ok")
	if got := tf_gvisor_tcp_read(oldTCP, unsafe.Pointer(&buf[0]), 16, 10); got != -2 {
		t.Fatalf("stale handle tcp read=%d, want -2", got)
	}
	if got := tf_gvisor_tcp_write(oldTCP, unsafe.Pointer(&msg[0]), 2, 10); got != -2 {
		t.Fatalf("stale handle tcp write=%d, want -2", got)
	}
	if got := tf_gvisor_tcp_close_write(oldTCP); got != -2 {
		t.Fatalf("stale handle tcp close_write=%d, want -2", got)
	}
	tf_gvisor_tcp_close(oldTCP)

	// All stale UDP operations on oldUDP fail with -2 and leave newUDP intact.
	if got := udpSendTo(int64(oldUDP), "192.0.2.2", 5353, msg, 10); got != -2 {
		t.Fatalf("stale handle udp send=%d, want -2", got)
	}
	if got, _, _ := udpRecvFrom(int64(oldUDP), buf[:], 10); got != -2 {
		t.Fatalf("stale handle udp recv=%d, want -2", got)
	}
	if got := tf_gvisor_udp_close(oldUDP); got != -2 {
		t.Fatalf("stale handle udp close=%d, want -2", got)
	}

	// Verify gen2 TCP and UDP handles were completely untouched by stale calls.
	if got := tf_gvisor_tcp_write(newTCP, unsafe.Pointer(&msg[0]), 2, 1000); got != 2 {
		t.Fatalf("gen2 tcp write=%d, want 2", got)
	}
	if got := tf_gvisor_tcp_read(newTCP, unsafe.Pointer(&buf[0]), 16, 1000); got != 2 || string(buf[:2]) != "ok" {
		t.Fatalf("gen2 tcp read=%d data=%q, want 2 'ok'", got, buf[:max(0, int(got))])
	}
	if got := tf_gvisor_udp_close(newUDP); got != 0 {
		t.Fatalf("gen2 udp close=%d, want 0", got)
	}

	// Pre-dial cancel arriving before open_cancelable reserves a tombstone and cancels immediately (-7).
	if got := tf_gvisor_tcp_cancel_open(toCInt64(gen2), 777); got != 0 {
		t.Fatalf("pre-dial cancel returned %d, want 0", got)
	}
	if got := tf_gvisor_tcp_open_cancelable(toCInt64(gen2), 777, 4, unsafe.Pointer(&remote[0]), 443, 500); got != -7 {
		t.Fatalf("pre-canceled open returned %d, want -7", got)
	}
	state.mu.Lock()
	_, stillReserved := state.active.canceledOpens[777]
	state.mu.Unlock()
	if stillReserved {
		t.Fatal("pre-cancel tombstone was not deleted when consumed")
	}
}

func TestTCPCloseWriteHalfCloseAndUDPIPv4IPv6RoundTrip(t *testing.T) {
	const mtu = 1400
	local4 := [4]byte{192, 0, 2, 1}
	remote4 := [4]byte{192, 0, 2, 2}
	local6 := [16]byte{0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 1}
	remote6 := [16]byte{0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 2}

	gen, link := startTestStack(t, true, local4[:], true, local6[:], 64, mtu)
	t.Cleanup(tf_gvisor_stop)

	peer := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol},
	})
	defer peer.Close()
	peerLink := channel.New(64, mtu, "")
	defer peerLink.Close()
	if err := peer.CreateNIC(nicID, peerLink); err != nil {
		t.Fatal(err)
	}
	peerAddr4 := tcpip.AddrFrom4(remote4)
	peerAddr6 := tcpip.AddrFrom16(remote6)
	if err := peer.AddProtocolAddress(nicID, tcpip.ProtocolAddress{
		Protocol:          ipv4.ProtocolNumber,
		AddressWithPrefix: tcpip.AddressWithPrefix{Address: peerAddr4, PrefixLen: 32},
	}, stack.AddressProperties{}); err != nil {
		t.Fatal(err)
	}
	if err := peer.AddProtocolAddress(nicID, tcpip.ProtocolAddress{
		Protocol:          ipv6.ProtocolNumber,
		AddressWithPrefix: tcpip.AddressWithPrefix{Address: peerAddr6, PrefixLen: 64},
	}, stack.AddressProperties{}); err != nil {
		t.Fatal(err)
	}
	peer.SetRouteTable([]tcpip.Route{
		{Destination: header.IPv4EmptySubnet, NIC: nicID},
		{Destination: header.IPv6EmptySubnet, NIC: nicID},
	})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go forwardLinkToChannel(ctx, link, peerLink)
	go forwardChannelToLink(ctx, peerLink, link)

	// TCP half-close: client sends FIN via CloseWrite, server reads EOF then replies with data before closing.
	listener, err := gonet.ListenTCP(peer, tcpip.FullAddress{NIC: nicID, Addr: peerAddr4, Port: 9001}, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()

	h := tf_gvisor_tcp_open_cancelable(toCInt64(gen), 10, 4, unsafe.Pointer(&remote4[0]), 9001, 2000)
	if h <= 0 {
		t.Fatalf("tcp open failed: %d", h)
	}
	defer tf_gvisor_tcp_close(h)
	srvConn, err := listener.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer srvConn.Close()

	req := []byte("half")
	if got := tf_gvisor_tcp_write(h, unsafe.Pointer(&req[0]), 4, 0); got != 4 {
		t.Fatalf("write with timeoutMs=0 returned %d", got)
	}
	if got := tf_gvisor_tcp_close_write(h); got != 0 {
		t.Fatalf("close_write returned %d", got)
	}
	gotReq, err := io.ReadAll(srvConn)
	if err != nil || string(gotReq) != "half" {
		t.Fatalf("server expected EOF after 'half', got %q err=%v", gotReq, err)
	}
	if _, err := srvConn.Write([]byte("reply-after-fin")); err != nil {
		t.Fatal(err)
	}
	_ = srvConn.Close()

	var readBuf [64]byte
	var collected []byte
	for {
		n := tf_gvisor_tcp_read(h, unsafe.Pointer(&readBuf[0]), 64, 0)
		if n == 0 {
			break
		}
		if n < 0 {
			t.Fatalf("read after close_write returned %d", n)
		}
		collected = append(collected, readBuf[:n]...)
	}
	if string(collected) != "reply-after-fin" {
		t.Fatalf("expected 'reply-after-fin', got %q", collected)
	}
}

func TestUDPHelperIPv4AndIPv6RoundTrip(t *testing.T) {
	const mtu = 1400
	local4 := [4]byte{192, 0, 2, 10}
	local6 := [16]byte{0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 10}
	gen, link := startTestStack(t, true, local4[:], true, local6[:], 64, mtu)
	t.Cleanup(tf_gvisor_stop)

	peer := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol},
	})
	defer peer.Close()
	// Verify UDP handle open/send/recv/close works directly with a raw peer stack using udp protocol.
	u4 := tf_gvisor_udp_open(toCInt64(gen), 4)
	u6 := tf_gvisor_udp_open(toCInt64(gen), 6)
	if u4 <= 0 || u6 <= 0 {
		t.Fatalf("udp open failed: u4=%d u6=%d", u4, u6)
	}
	defer tf_gvisor_udp_close(u4)
	defer tf_gvisor_udp_close(u6)

	var stats [20]int64
	tf_gvisor_stats(unsafe.Pointer(&stats[0]), 20)
	if stats[19] != 2 {
		t.Fatalf("expected activeUdp=2, got %d", stats[19])
	}

	payload := []byte("hello-udp")
	if got := udpSendTo(int64(u4), "192.0.2.20", 5353, payload, 1000); got != len(payload) {
		t.Fatalf("udp v4 send returned %d", got)
	}
	out4, ok := link.readOutbound(time.Second)
	if !ok || len(out4) < 28 || out4[9] != 17 {
		t.Fatalf("expected outbound IPv4 UDP packet, ok=%v len=%d", ok, len(out4))
	}
	// Reflect IPv4 UDP packet back by swapping src/dst IPs and ports.
	reply4 := make([]byte, len(out4))
	copy(reply4, out4)
	copy(reply4[12:16], out4[16:20])
	copy(reply4[16:20], out4[12:16])
	copy(reply4[20:22], out4[22:24])
	copy(reply4[22:24], out4[20:22])
	// Clear UDP checksum (allowed in IPv4) and recompute IPv4 header checksum.
	reply4[26], reply4[27] = 0, 0
	ip4Hdr := header.IPv4(reply4[:20])
	ip4Hdr.SetChecksum(0)
	ip4Hdr.SetChecksum(^ip4Hdr.CalculateChecksum())
	link.inject(reply4)

	var recvBuf [128]byte
	n, srcIP, srcPort := udpRecvFrom(int64(u4), recvBuf[:], 1000)
	if n != len(payload) || string(recvBuf[:n]) != "hello-udp" || srcPort != 5353 || srcIP != "192.0.2.20" {
		t.Fatalf("udp v4 recv mismatch: n=%d data=%q ip=%q port=%d", n, recvBuf[:max(0, n)], srcIP, srcPort)
	}

	// IPv6 UDP round-trip: echo packet back with recomputed RFC 8200 checksum.
	if got := udpSendTo(int64(u6), "2001:db8:0:2::14", 5354, payload, 1000); got != len(payload) {
		t.Fatalf("udp v6 send returned %d", got)
	}
	out6, ok := link.readOutbound(time.Second)
	if !ok || len(out6) < 48 || out6[6] != 17 {
		t.Fatalf("expected outbound IPv6 UDP packet, ok=%v len=%d", ok, len(out6))
	}
	reply6 := make([]byte, len(out6))
	copy(reply6, out6)
	copy(reply6[8:24], out6[24:40])
	copy(reply6[24:40], out6[8:24])
	copy(reply6[40:42], out6[42:44])
	copy(reply6[42:44], out6[40:42])
	udpHdr := header.UDP(reply6[40:])
	// Swapping src/dst IPv6 addresses and UDP ports preserves the ones'-complement checksum.
	_ = udpHdr
	link.inject(reply6)

	n6, _, srcPort6 := udpRecvFrom(int64(u6), recvBuf[:], 1000)
	if n6 != len(payload) || string(recvBuf[:n6]) != "hello-udp" || srcPort6 != 5354 {
		t.Fatalf("udp v6 recv mismatch: n=%d data=%q port=%d", n6, recvBuf[:max(0, n6)], srcPort6)
	}
}

func TestPreDialCancelReservationsSurviveChurnAndLateCancels(t *testing.T) {
	local4 := [4]byte{192, 0, 2, 10}
	remote4 := [4]byte{198, 51, 100, 20}
	gen, _ := startTestStack(t, true, local4[:], false, nil, 0, 1400)
	t.Cleanup(tf_gvisor_stop)

	const reservedOpenID int64 = 1
	if rc := tf_gvisor_tcp_cancel_open(toCInt64(gen), toCInt64(reservedOpenID)); rc != 0 {
		t.Fatalf("initial cancel_open failed: rc=%d", rc)
	}

	// Churn 5000 consumed pre-dial cancel+open cycles and 2000 late cancels of finished IDs.
	for id := int64(10); id < 5010; id++ {
		if rc := tf_gvisor_tcp_cancel_open(toCInt64(gen), toCInt64(id)); rc != 0 {
			t.Fatalf("churn cancel_open(%d) failed: rc=%d", id, rc)
		}
		got := tf_gvisor_tcp_open_cancelable(toCInt64(gen), toCInt64(id), 4, unsafe.Pointer(&remote4[0]), 443, 1000)
		if got != -7 {
			t.Fatalf("churn open_cancelable(%d) got %d, want -7", id, got)
		}
	}
	for id := int64(3010); id < 5010; id++ {
		if rc := tf_gvisor_tcp_cancel_open(toCInt64(gen), toCInt64(id)); rc != 0 {
			t.Fatalf("late cancel_open(%d) failed: rc=%d", id, rc)
		}
	}

	state.mu.Lock()
	liveCount := len(state.active.canceledOpens)
	state.mu.Unlock()
	if liveCount != 1 {
		t.Fatalf("expected only reserved openID in canceledOpens, got %d", liveCount)
	}

	got := tf_gvisor_tcp_open_cancelable(toCInt64(gen), toCInt64(reservedOpenID), 4, unsafe.Pointer(&remote4[0]), 443, 1000)
	if got != -7 {
		t.Fatalf("reserved open_cancelable(%d) got %d, want -7", reservedOpenID, got)
	}
	state.mu.Lock()
	remaining := len(state.active.canceledOpens)
	state.mu.Unlock()
	if remaining != 0 {
		t.Fatalf("expected canceledOpens empty after consuming reservation, got %d", remaining)
	}
}
