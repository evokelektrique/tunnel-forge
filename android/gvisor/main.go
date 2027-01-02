package main

/*
#include <stdint.h>
*/
import "C"

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"runtime/debug"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/icmp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
)

const (
	nicID tcpip.NICID = 1

	proxyMaxPacketBytes       = 4096
	proxyMaxOutboundBytes     = 3900
	proxyTxQueueCap           = 1024
	defaultOpenTimeout     = 15 * time.Second
	maxFinishedOpenHistory = 2048
	maxCompletedOpenDiags  = 128

	tcpProtocol = 6
	tcpFlagFin  = 0x01
	tcpFlagSyn  = 0x02
	tcpFlagRst  = 0x04
	tcpFlagAck  = 0x10
)

type packetLink interface {
	ReadPacket(buf []byte) (n int, truncated bool, err error)
	WritePacket(pkt []byte) error
	Close() error
}

type pooledPacket struct {
	buf [proxyMaxPacketBytes]byte
	n   int
}

var packetPool = sync.Pool{
	New: func() any { return &pooledPacket{} },
}

type seqpacketEndpoint struct {
	inst *gvisorInstance
	link packetLink

	mu            sync.RWMutex
	dispatcher    stack.NetworkDispatcher
	mtu           uint32
	linkAddr      tcpip.LinkAddress
	onCloseAction func()
	closed        bool
	started       bool

	txCh      chan *pooledPacket
	stopCh    chan struct{}
	closeOnce sync.Once
	wg        sync.WaitGroup
}

var _ stack.LinkEndpoint = (*seqpacketEndpoint)(nil)

func newSeqpacketEndpoint(inst *gvisorInstance, link packetLink, mtu uint32) *seqpacketEndpoint {
	return &seqpacketEndpoint{
		inst:   inst,
		link:   link,
		mtu:    mtu,
		txCh:   make(chan *pooledPacket, proxyTxQueueCap),
		stopCh: make(chan struct{}),
	}
}

func (ep *seqpacketEndpoint) MTU() uint32 {
	ep.mu.RLock()
	defer ep.mu.RUnlock()
	return ep.mtu
}

func (ep *seqpacketEndpoint) SetMTU(mtu uint32) {
	ep.mu.Lock()
	ep.mtu = mtu
	ep.mu.Unlock()
}

func (*seqpacketEndpoint) MaxHeaderLength() uint16 { return 0 }

func (ep *seqpacketEndpoint) LinkAddress() tcpip.LinkAddress {
	ep.mu.RLock()
	defer ep.mu.RUnlock()
	return ep.linkAddr
}

func (ep *seqpacketEndpoint) SetLinkAddress(addr tcpip.LinkAddress) {
	ep.mu.Lock()
	ep.linkAddr = addr
	ep.mu.Unlock()
}

func (*seqpacketEndpoint) Capabilities() stack.LinkEndpointCapabilities { return stack.CapabilityNone }

func (*seqpacketEndpoint) ARPHardwareType() header.ARPHardwareType { return header.ARPHardwareNone }

func (*seqpacketEndpoint) AddHeader(*stack.PacketBuffer) {}

func (*seqpacketEndpoint) ParseHeader(*stack.PacketBuffer) bool { return true }

func (ep *seqpacketEndpoint) SetOnCloseAction(action func()) {
	ep.mu.Lock()
	ep.onCloseAction = action
	ep.mu.Unlock()
}

func (ep *seqpacketEndpoint) Attach(dispatcher stack.NetworkDispatcher) {
	if dispatcher == nil {
		ep.mu.Lock()
		ep.dispatcher = nil
		ep.mu.Unlock()
		return
	}
	ep.mu.Lock()
	ep.dispatcher = dispatcher
	startLoops := !ep.started && !ep.closed
	if startLoops {
		ep.started = true
		ep.wg.Add(2)
	}
	ep.mu.Unlock()
	if startLoops {
		go ep.readLoop()
		go ep.writeLoop()
	}
}

func (ep *seqpacketEndpoint) IsAttached() bool {
	ep.mu.RLock()
	defer ep.mu.RUnlock()
	return ep.dispatcher != nil
}

// WritePackets copies outbound payloads into pooled buffers without touching caller PacketBuffer refcounts.
func (ep *seqpacketEndpoint) WritePackets(pkts stack.PacketBufferList) (int, tcpip.Error) {
	ep.mu.RLock()
	closed := ep.closed
	ep.mu.RUnlock()
	if closed {
		return 0, &tcpip.ErrClosedForSend{}
	}

	written := 0
	for _, pkt := range pkts.AsSlice() {
		sz := pkt.Size()
		if sz <= 0 || sz > proxyMaxOutboundBytes {
			ep.inst.outboundDrops.Add(1)
			written++
			continue
		}
		p := packetPool.Get().(*pooledPacket)
		off := 0
		for _, slice := range pkt.AsSlices() {
			off += copy(p.buf[off:], slice)
		}
		p.n = off
		select {
		case ep.txCh <- p:
		default:
			packetPool.Put(p)
			ep.inst.outboundDrops.Add(1)
		}
		written++
	}
	return written, nil
}

func (ep *seqpacketEndpoint) NumQueued() int {
	return len(ep.txCh)
}

func (ep *seqpacketEndpoint) isClosed() bool {
	ep.mu.RLock()
	defer ep.mu.RUnlock()
	return ep.closed
}

func (ep *seqpacketEndpoint) Close() {
	var action func()
	didClose := false
	ep.closeOnce.Do(func() {
		didClose = true
		ep.mu.Lock()
		ep.closed = true
		action = ep.onCloseAction
		ep.mu.Unlock()
		close(ep.stopCh)
		if ep.link != nil {
			_ = ep.link.Close()
		}
	})
	if didClose && action != nil {
		action()
	}
}

func (ep *seqpacketEndpoint) Wait() {
	ep.wg.Wait()
}

func (ep *seqpacketEndpoint) readLoop() {
	defer ep.wg.Done()
	var buf [proxyMaxPacketBytes]byte
	for {
		n, truncated, err := ep.link.ReadPacket(buf[:])
		if err != nil {
			if !ep.isClosed() {
				ep.Close()
			}
			return
		}
		if truncated || n <= 0 || n > proxyMaxPacketBytes {
			ep.inst.inboundDrops.Add(1)
			continue
		}
		var netProto tcpip.NetworkProtocolNumber
		switch buf[0] >> 4 {
		case 4:
			if !ep.inst.hasIPv4 {
				continue
			}
			netProto = ipv4.ProtocolNumber
		case 6:
			if !ep.inst.hasIPv6 {
				continue
			}
			netProto = ipv6.ProtocolNumber
		default:
			ep.inst.inboundDrops.Add(1)
			continue
		}
		ep.mu.RLock()
		d := ep.dispatcher
		ep.mu.RUnlock()
		if d == nil {
			continue
		}
		data := buf[:n]
		pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{
			Payload: buffer.MakeWithData(data),
		})
		d.DeliverNetworkPacket(netProto, pkt)
		pkt.DecRef()
		ep.inst.inboundPackets.Add(1)
		ep.inst.noteInboundPacket(data)
	}
}

func (ep *seqpacketEndpoint) writeLoop() {
	defer ep.wg.Done()
	defer func() {
		for {
			select {
			case p := <-ep.txCh:
				packetPool.Put(p)
			default:
				return
			}
		}
	}()
	for {
		select {
		case <-ep.stopCh:
			return
		case p := <-ep.txCh:
			ep.inst.noteOutboundPacket(p.buf[:p.n])
			err := ep.link.WritePacket(p.buf[:p.n])
			packetPool.Put(p)
			if err != nil {
				ep.inst.outboundDrops.Add(1)
				if !ep.isClosed() {
					ep.Close()
				}
				return
			}
			ep.inst.outboundPackets.Add(1)
		}
	}
}

type tcpSession struct {
	conn net.Conn
}

type udpSession struct {
	conn     *gonet.UDPConn
	ipFamily int
}

type tcpFlowKey struct {
	af    uint8
	src   [16]byte
	dst   [16]byte
	sport uint16
	dport uint16
}

type ipTCPPacket struct {
	flow  tcpFlowKey
	flags byte
}

type tcpOpenDiag struct {
	openID        int64
	af            uint8
	remoteIP      [16]byte
	remotePort    uint16
	localPort     uint16
	synCount      int
	synAckCount   int
	rstCount      int
	finCount      int
	startedAt     time.Time
	lastObserved  time.Time
	failureCode   int
	failureReason string
}

type completedDiagEntry struct {
	gen     uint64
	summary string
}

type gvisorInstance struct {
	generation          uint64
	stack               *stack.Stack
	linkEP              *seqpacketEndpoint
	hasIPv4             bool
	hasIPv6             bool
	running             bool
	nextSeq             uint32
	sessions            map[int64]*tcpSession
	udpSessions         map[int64]*udpSession
	pendingOpens        map[int64]*tcpOpenDiag
	pendingOpenCancels  map[int64]context.CancelFunc
	canceledOpens       map[int64]struct{}
	finishedOpens       map[int64]struct{}
	finishedOpenOrder   []int64
	flowToOpenAttemptID map[tcpFlowKey]int64

	outboundPackets  atomic.Uint64
	inboundPackets   atomic.Uint64
	outboundDrops    atomic.Uint64
	inboundDrops     atomic.Uint64
	pendingOpenCount atomic.Int32
	openAttempts     atomic.Uint64
	openOK           atomic.Uint64
	openFailed       atomic.Uint64
	openTimeouts     atomic.Uint64
	openImmediate    atomic.Uint64
	openResets       atomic.Uint64
	openInternal     atomic.Uint64
	openCanceled     atomic.Uint64
	openSynOut       atomic.Uint64
	openSynAckIn     atomic.Uint64
	openRstIn        atomic.Uint64
}

type gvisorGlobalState struct {
	mu                 sync.Mutex
	active             *gvisorInstance
	completedOpenDiags map[int64]completedDiagEntry
	completedOpenOrder []int64
}

var (
	globalStackGen atomic.Uint32
	memLimitOnce   sync.Once
	state          gvisorGlobalState
)

func nextGeneration() uint64 {
	for {
		g := globalStackGen.Add(1) & 0x7fffffff
		if g != 0 {
			return uint64(g)
		}
	}
}

func bytesFromPtr(ptr unsafe.Pointer, length C.int) []byte {
	if ptr == nil || length <= 0 {
		return nil
	}
	return C.GoBytes(ptr, length)
}

func ipv4AddrFromOctets(octets []byte) tcpip.Address {
	var raw [4]byte
	copy(raw[:], octets)
	return tcpip.AddrFrom4(raw)
}

func ipv6AddrFromBytes(octets []byte) tcpip.Address {
	var raw [16]byte
	copy(raw[:], octets)
	return tcpip.AddrFrom16(raw)
}

func handleGeneration(handle int64) uint64 {
	if handle <= 0 {
		return 0
	}
	return uint64(handle >> 32)
}

func (inst *gvisorInstance) allocHandleLocked() (int64, bool) {
	genBits := int64(inst.generation&0x7fffffff) << 32
	for tries := 0; tries < 65536; tries++ {
		inst.nextSeq++
		if inst.nextSeq == 0 {
			inst.nextSeq = 1
		}
		h := genBits | int64(inst.nextSeq)
		if _, exists := inst.sessions[h]; exists {
			continue
		}
		if _, exists := inst.udpSessions[h]; exists {
			continue
		}
		return h, true
	}
	return 0, false
}

func verifyActiveHandleLocked(handle int64) (*gvisorInstance, bool) {
	inst := state.active
	if handle <= 0 || inst == nil || !inst.running {
		return nil, false
	}
	if handleGeneration(handle) != inst.generation {
		return nil, false
	}
	return inst, true
}

func applyStackTCPTuning(s *stack.Stack) tcpip.Error {
	cc := tcpip.CongestionControlOption("cubic")
	if err := s.SetTransportProtocolOption(tcp.ProtocolNumber, &cc); err != nil {
		return err
	}
	rcvRange := tcpip.TCPReceiveBufferSizeRangeOption{
		Min:     4 << 10,
		Default: 256 << 10,
		Max:     2 << 20,
	}
	if err := s.SetTransportProtocolOption(tcp.ProtocolNumber, &rcvRange); err != nil {
		return err
	}
	sndRange := tcpip.TCPSendBufferSizeRangeOption{
		Min:     4 << 10,
		Default: 256 << 10,
		Max:     2 << 20,
	}
	return s.SetTransportProtocolOption(tcp.ProtocolNumber, &sndRange)
}

func detachActiveLocked() *gvisorInstance {
	prev := state.active
	if prev != nil {
		prev.running = false
		prev.pendingOpenCount.Store(0)
	}
	state.active = nil
	return prev
}

func closeDetachedInstance(inst *gvisorInstance) {
	if inst == nil {
		return
	}
	for _, session := range inst.sessions {
		_ = session.conn.Close()
	}
	for _, session := range inst.udpSessions {
		_ = session.conn.Close()
	}
	for _, cancel := range inst.pendingOpenCancels {
		cancel()
	}
	if inst.linkEP != nil {
		inst.linkEP.Close()
	}
	if inst.stack != nil {
		inst.stack.Close()
		inst.stack.Wait()
	}
	if inst.linkEP != nil {
		inst.linkEP.Wait()
	}
}

func startStackWithLink(link packetLink, v4Enabled bool, ip4 []byte, v6Enabled bool, ip6 []byte, v6Prefix int, mtu int) int64 {
	if link == nil {
		return -1
	}
	if (!v4Enabled && !v6Enabled) || mtu < 576 || mtu > 1500 {
		_ = link.Close()
		return -1
	}
	if v4Enabled && len(ip4) != 4 {
		_ = link.Close()
		return -1
	}
	if v6Enabled {
		if mtu < 1280 || len(ip6) != 16 {
			_ = link.Close()
			return -1
		}
		if v6Prefix <= 0 || v6Prefix > 128 {
			v6Prefix = 128
		} else if v6Prefix < 64 {
			v6Prefix = 64
		}
	}

	memLimitOnce.Do(func() {
		debug.SetMemoryLimit(96 << 20)
	})

	for {
		state.mu.Lock()
		if state.active == nil || !state.active.running {
			break
		}
		prev := detachActiveLocked()
		state.mu.Unlock()
		closeDetachedInstance(prev)
	}
	defer state.mu.Unlock()

	var netProtos []stack.NetworkProtocolFactory
	var transProtos []stack.TransportProtocolFactory
	transProtos = append(transProtos, tcp.NewProtocol, udp.NewProtocol)
	if v4Enabled {
		netProtos = append(netProtos, ipv4.NewProtocol)
		transProtos = append(transProtos, icmp.NewProtocol4)
	}
	if v6Enabled {
		netProtos = append(netProtos, ipv6.NewProtocol)
		transProtos = append(transProtos, icmp.NewProtocol6)
	}

	inst := &gvisorInstance{
		generation:          nextGeneration(),
		hasIPv4:             v4Enabled,
		hasIPv6:             v6Enabled,
		sessions:            make(map[int64]*tcpSession),
		udpSessions:         make(map[int64]*udpSession),
		pendingOpens:        make(map[int64]*tcpOpenDiag),
		pendingOpenCancels:  make(map[int64]context.CancelFunc),
		canceledOpens:       make(map[int64]struct{}),
		finishedOpens:       make(map[int64]struct{}),
		flowToOpenAttemptID: make(map[tcpFlowKey]int64),
	}
	linkEP := newSeqpacketEndpoint(inst, link, uint32(mtu))
	s := stack.New(stack.Options{
		NetworkProtocols:   netProtos,
		TransportProtocols: transProtos,
	})
	if err := applyStackTCPTuning(s); err != nil {
		s.Close()
		linkEP.Close()
		return -4
	}
	if err := s.CreateNIC(nicID, linkEP); err != nil {
		s.Close()
		linkEP.Close()
		return -2
	}

	var routes []tcpip.Route
	if v4Enabled {
		protocolAddr := tcpip.ProtocolAddress{
			Protocol:          ipv4.ProtocolNumber,
			AddressWithPrefix: tcpip.AddressWithPrefix{Address: ipv4AddrFromOctets(ip4), PrefixLen: 32},
		}
		if err := s.AddProtocolAddress(nicID, protocolAddr, stack.AddressProperties{}); err != nil {
			s.Close()
			linkEP.Close()
			linkEP.Wait()
			return -3
		}
		routes = append(routes, tcpip.Route{Destination: header.IPv4EmptySubnet, NIC: nicID})
	}
	if v6Enabled {
		protocolAddr6 := tcpip.ProtocolAddress{
			Protocol:          ipv6.ProtocolNumber,
			AddressWithPrefix: tcpip.AddressWithPrefix{Address: ipv6AddrFromBytes(ip6), PrefixLen: v6Prefix},
		}
		if err := s.AddProtocolAddress(nicID, protocolAddr6, stack.AddressProperties{}); err != nil {
			s.Close()
			linkEP.Close()
			linkEP.Wait()
			return -3
		}
		routes = append(routes, tcpip.Route{Destination: header.IPv6EmptySubnet, NIC: nicID})
	}
	s.SetRouteTable(routes)

	inst.stack = s
	inst.linkEP = linkEP
	inst.running = true
	state.active = inst
	return int64(inst.generation)
}

//export tf_gvisor_start
func tf_gvisor_start(clientIPv4 unsafe.Pointer, hasIPv4 C.int, clientIPv6 unsafe.Pointer, prefixLen C.int, hasIPv6 C.int, mtu C.int, packetFD C.int) C.int64_t {
	// Take exclusive ownership of packetFD immediately so C never double-closes it on any path.
	link, err := attachSeqpacketFD(int(packetFD))
	if err != nil {
		return -1
	}
	v4Enabled := hasIPv4 != 0
	v6Enabled := hasIPv6 != 0
	var ip4 []byte
	if v4Enabled {
		ip4 = bytesFromPtr(clientIPv4, 4)
		if len(ip4) != 4 {
			_ = link.Close()
			return -1
		}
	}
	var ip6 []byte
	if v6Enabled {
		ip6 = bytesFromPtr(clientIPv6, 16)
		if len(ip6) != 16 {
			_ = link.Close()
			return -1
		}
	}
	return C.int64_t(startStackWithLink(link, v4Enabled, ip4, v6Enabled, ip6, int(prefixLen), int(mtu)))
}

//export tf_gvisor_stop
func tf_gvisor_stop() {
	state.mu.Lock()
	prev := detachActiveLocked()
	state.mu.Unlock()
	closeDetachedInstance(prev)
}

//export tf_gvisor_tcp_open_cancelable
func tf_gvisor_tcp_open_cancelable(expectedGen C.int64_t, openID C.int64_t, af C.int, remoteIP unsafe.Pointer, port C.int, timeoutMs C.int) C.int64_t {
	if expectedGen <= 0 || openID <= 0 || (af != 4 && af != 6) || port <= 0 || port > 65535 {
		return -1
	}
	addrLen := C.int(4)
	if af == 6 {
		addrLen = 16
	}
	ip := bytesFromPtr(remoteIP, addrLen)
	if len(ip) != int(addrLen) {
		return -1
	}

	gen := uint64(expectedGen)
	id := int64(openID)

	state.mu.Lock()
	inst := state.active
	if inst == nil || !inst.running || inst.generation != gen {
		state.mu.Unlock()
		return -2
	}
	inst.openAttempts.Add(1)
	if _, preCanceled := inst.canceledOpens[id]; preCanceled {
		delete(inst.canceledOpens, id)
		recordFinishedOpenLocked(inst, id)
		inst.openFailed.Add(1)
		inst.openCanceled.Add(1)
		storeCompletedOpenDiagLocked(id, gen, fmt.Sprintf("openDiag openId=%d sessionId=0 code=-7 reason=client-aborted preCanceled=true", id))
		state.mu.Unlock()
		return -7
	}
	if inst.pendingOpens[id] != nil {
		inst.openFailed.Add(1)
		inst.openImmediate.Add(1)
		state.mu.Unlock()
		return -1
	}
	if (af == 4 && !inst.hasIPv4) || (af == 6 && !inst.hasIPv6) {
		inst.openFailed.Add(1)
		inst.openImmediate.Add(1)
		beginOpenLocked(inst, id, uint8(af), ip, uint16(port))
		finishOpenFailureLocked(inst, id, -6, "unreachable")
		state.mu.Unlock()
		return -6
	}

	beginOpenLocked(inst, id, uint8(af), ip, uint16(port))
	timeout := defaultOpenTimeout
	if timeoutMs > 0 {
		timeout = time.Duration(timeoutMs) * time.Millisecond
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	inst.pendingOpenCancels[id] = cancel
	s := inst.stack
	state.mu.Unlock()

	defer func() {
		cancel()
		state.mu.Lock()
		if state.active == inst && inst.pendingOpenCancels != nil {
			delete(inst.pendingOpenCancels, id)
		}
		state.mu.Unlock()
	}()

	netProto := ipv4.ProtocolNumber
	var dstAddr tcpip.Address
	if af == 6 {
		netProto = ipv6.ProtocolNumber
		dstAddr = ipv6AddrFromBytes(ip)
	} else {
		dstAddr = ipv4AddrFromOctets(ip)
	}
	conn, err := gonet.DialTCPWithBind(
		ctx,
		s,
		tcpip.FullAddress{NIC: nicID},
		tcpip.FullAddress{NIC: nicID, Addr: dstAddr, Port: uint16(port)},
		netProto,
	)
	if err != nil {
		return C.int64_t(recordDialFailureForInstance(inst, id, ctx.Err(), err))
	}
	return C.int64_t(commitOpenSession(inst, id, conn))
}

func commitOpenSession(inst *gvisorInstance, openID int64, conn net.Conn) int64 {
	state.mu.Lock()
	if state.active != inst || !inst.running || inst.sessions == nil {
		if state.active == inst {
			delete(inst.pendingOpenCancels, openID)
			finishOpenFailureLocked(inst, openID, -2, "stack-stopped")
		}
		state.mu.Unlock()
		_ = conn.Close()
		return -2
	}
	delete(inst.pendingOpenCancels, openID)
	handle, ok := inst.allocHandleLocked()
	if !ok {
		finishOpenFailureLocked(inst, openID, -3, "handle-exhausted")
		state.mu.Unlock()
		_ = conn.Close()
		inst.openFailed.Add(1)
		inst.openInternal.Add(1)
		return -3
	}
	inst.sessions[handle] = &tcpSession{conn: conn}
	finishOpenSuccessLocked(inst, openID, handle)
	state.mu.Unlock()
	inst.openOK.Add(1)
	return handle
}

func recordDialFailureForInstance(inst *gvisorInstance, openID int64, contextErr, err error) int {
	var code int
	var reason string
	switch contextErr {
	case context.DeadlineExceeded:
		code, reason = -4, "timeout"
	case context.Canceled:
		code, reason = -7, "client-aborted"
	default:
		code, reason = classifyOpenError(err)
	}
	state.mu.Lock()
	if inst == nil || state.active != inst {
		state.mu.Unlock()
		return code
	}
	finishOpenFailureLocked(inst, openID, code, reason)
	state.mu.Unlock()
	inst.openFailed.Add(1)
	switch code {
	case -4:
		inst.openTimeouts.Add(1)
	case -7:
		inst.openCanceled.Add(1)
	case -5:
		inst.openResets.Add(1)
	case -6:
		inst.openImmediate.Add(1)
	default:
		inst.openInternal.Add(1)
	}
	return code
}

//export tf_gvisor_tcp_cancel_open
func tf_gvisor_tcp_cancel_open(expectedGen C.int64_t, openID C.int64_t) C.int {
	if expectedGen <= 0 || openID <= 0 {
		return -1
	}
	gen := uint64(expectedGen)
	id := int64(openID)

	state.mu.Lock()
	inst := state.active
	if inst == nil || !inst.running || inst.generation != gen {
		state.mu.Unlock()
		return -2
	}
	if cancel, ok := inst.pendingOpenCancels[id]; ok {
		state.mu.Unlock()
		cancel()
		return 0
	}
	if _, alreadyFinished := inst.finishedOpens[id]; alreadyFinished {
		state.mu.Unlock()
		return 0
	}
	inst.canceledOpens[id] = struct{}{}
	state.mu.Unlock()
	return 0
}

func recordFinishedOpenLocked(inst *gvisorInstance, openID int64) {
	if _, exists := inst.finishedOpens[openID]; exists {
		return
	}
	inst.finishedOpens[openID] = struct{}{}
	inst.finishedOpenOrder = append(inst.finishedOpenOrder, openID)
	for len(inst.finishedOpenOrder) > maxFinishedOpenHistory {
		oldest := inst.finishedOpenOrder[0]
		inst.finishedOpenOrder = inst.finishedOpenOrder[1:]
		delete(inst.finishedOpens, oldest)
	}
}

func beginOpenLocked(inst *gvisorInstance, openID int64, af uint8, remoteIP []byte, remotePort uint16) {
	var ip [16]byte
	copy(ip[:], remoteIP)
	inst.pendingOpens[openID] = &tcpOpenDiag{
		openID:     openID,
		af:         af,
		remoteIP:   ip,
		remotePort: remotePort,
		startedAt:  time.Now(),
	}
	inst.pendingOpenCount.Store(int32(len(inst.pendingOpens)))
}

func finishOpenSuccessLocked(inst *gvisorInstance, openID int64, handle int64) {
	diag := inst.pendingOpens[openID]
	if diag == nil {
		return
	}
	diag.failureCode = 0
	diag.failureReason = "ok"
	storeCompletedOpenDiagLocked(openID, inst.generation, formatOpenDiagLocked(diag, handle))
	removeOpenMappingsLocked(inst, openID, diag)
	delete(inst.pendingOpens, openID)
	delete(inst.pendingOpenCancels, openID)
	recordFinishedOpenLocked(inst, openID)
	inst.pendingOpenCount.Store(int32(len(inst.pendingOpens)))
}

func finishOpenFailureLocked(inst *gvisorInstance, openID int64, code int, reason string) {
	diag := inst.pendingOpens[openID]
	if diag == nil {
		recordFinishedOpenLocked(inst, openID)
		storeCompletedOpenDiagLocked(openID, inst.generation, fmt.Sprintf("openDiag openId=%d sessionId=0 code=%d reason=%s missing=true", openID, code, reason))
		return
	}
	diag.failureCode = code
	diag.failureReason = reason
	storeCompletedOpenDiagLocked(openID, inst.generation, formatOpenDiagLocked(diag, 0))
	removeOpenMappingsLocked(inst, openID, diag)
	delete(inst.pendingOpens, openID)
	delete(inst.pendingOpenCancels, openID)
	recordFinishedOpenLocked(inst, openID)
	inst.pendingOpenCount.Store(int32(len(inst.pendingOpens)))
}

func storeCompletedOpenDiagLocked(openID int64, gen uint64, summary string) {
	if state.completedOpenDiags == nil {
		state.completedOpenDiags = make(map[int64]completedDiagEntry)
	}
	state.completedOpenDiags[openID] = completedDiagEntry{gen: gen, summary: summary}
	state.completedOpenOrder = append(state.completedOpenOrder, openID)
	for len(state.completedOpenOrder) > maxCompletedOpenDiags {
		oldest := state.completedOpenOrder[0]
		state.completedOpenOrder = state.completedOpenOrder[1:]
		delete(state.completedOpenDiags, oldest)
	}
}

func removeOpenMappingsLocked(inst *gvisorInstance, attempt int64, diag *tcpOpenDiag) {
	if diag.localPort == 0 || inst.flowToOpenAttemptID == nil {
		return
	}
	for flow, mappedAttempt := range inst.flowToOpenAttemptID {
		if mappedAttempt == attempt {
			delete(inst.flowToOpenAttemptID, flow)
		}
	}
}

func classifyOpenError(err error) (int, string) {
	if errors.Is(err, net.ErrClosed) {
		return -2, "local-close"
	}
	if errors.Is(err, syscall.ECONNRESET) {
		return -5, "reset"
	}
	if errors.Is(err, syscall.ENETUNREACH) || errors.Is(err, syscall.EHOSTUNREACH) {
		return -6, "unreachable"
	}
	msg := strings.ToLower(err.Error())
	switch {
	case strings.Contains(msg, "reset"):
		return -5, "reset"
	case strings.Contains(msg, "unreachable") || strings.Contains(msg, "no route"):
		return -6, "unreachable"
	default:
		return -3, "internal"
	}
}

func sessionByHandle(handle int64) (*tcpSession, bool) {
	state.mu.Lock()
	defer state.mu.Unlock()
	inst, ok := verifyActiveHandleLocked(handle)
	if !ok {
		return nil, false
	}
	session, ok := inst.sessions[handle]
	return session, ok
}

func udpSessionByHandle(handle int64) (*udpSession, bool) {
	state.mu.Lock()
	defer state.mu.Unlock()
	inst, ok := verifyActiveHandleLocked(handle)
	if !ok {
		return nil, false
	}
	session, ok := inst.udpSessions[handle]
	return session, ok
}

func classifyIOError(err error) C.int {
	if errors.Is(err, net.ErrClosed) {
		return -2
	}
	if ne, ok := err.(net.Error); ok && ne.Timeout() {
		return -4
	}
	if errors.Is(err, syscall.ECONNRESET) {
		return -5
	}
	msg := strings.ToLower(err.Error())
	switch {
	case strings.Contains(msg, "timed out"):
		return -4
	case strings.Contains(msg, "operation aborted"):
		return -2
	case strings.Contains(msg, "reset"),
		strings.Contains(msg, "closed for send"),
		strings.Contains(msg, "broken pipe"),
		strings.Contains(msg, "connection aborted"):
		return -5
	default:
		return -3
	}
}

func deadlineFromTimeoutMs(timeoutMs C.int) time.Time {
	if timeoutMs <= 0 {
		return time.Time{}
	}
	return time.Now().Add(time.Duration(timeoutMs) * time.Millisecond)
}

//export tf_gvisor_tcp_read
func tf_gvisor_tcp_read(handle C.int64_t, out unsafe.Pointer, maxLen C.int, timeoutMs C.int) C.int {
	if out == nil || maxLen <= 0 {
		return -1
	}
	session, ok := sessionByHandle(int64(handle))
	if !ok {
		return -2
	}
	_ = session.conn.SetReadDeadline(deadlineFromTimeoutMs(timeoutMs))
	buf := unsafe.Slice((*byte)(out), int(maxLen))
	n, err := session.conn.Read(buf)
	if n > 0 {
		return C.int(n)
	}
	if err != nil {
		if errors.Is(err, io.EOF) {
			return 0
		}
		return classifyIOError(err)
	}
	return 0
}

//export tf_gvisor_tcp_write
func tf_gvisor_tcp_write(handle C.int64_t, data unsafe.Pointer, length C.int, timeoutMs C.int) C.int {
	if data == nil || length < 0 {
		return -1
	}
	session, ok := sessionByHandle(int64(handle))
	if !ok {
		return -2
	}
	payload := bytesFromPtr(data, length)
	_ = session.conn.SetWriteDeadline(deadlineFromTimeoutMs(timeoutMs))
	n, err := session.conn.Write(payload)
	if err != nil {
		return classifyIOError(err)
	}
	return C.int(n)
}

//export tf_gvisor_tcp_close_write
func tf_gvisor_tcp_close_write(handle C.int64_t) C.int {
	session, ok := sessionByHandle(int64(handle))
	if !ok {
		return -2
	}
	cw, ok := session.conn.(interface{ CloseWrite() error })
	if !ok {
		return -3
	}
	if err := cw.CloseWrite(); err != nil {
		return classifyIOError(err)
	}
	return 0
}

//export tf_gvisor_tcp_close
func tf_gvisor_tcp_close(handle C.int64_t) {
	state.mu.Lock()
	inst, ok := verifyActiveHandleLocked(int64(handle))
	var session *tcpSession
	if ok {
		session = inst.sessions[int64(handle)]
		delete(inst.sessions, int64(handle))
	}
	state.mu.Unlock()
	if session != nil {
		_ = session.conn.Close()
	}
}

//export tf_gvisor_udp_open
func tf_gvisor_udp_open(expectedGen C.int64_t, ipFamily C.int) C.int64_t {
	if expectedGen <= 0 || (ipFamily != 4 && ipFamily != 6) {
		return -1
	}
	gen := uint64(expectedGen)
	state.mu.Lock()
	inst := state.active
	if inst == nil || !inst.running || inst.generation != gen {
		state.mu.Unlock()
		return -2
	}
	if (ipFamily == 4 && !inst.hasIPv4) || (ipFamily == 6 && !inst.hasIPv6) {
		state.mu.Unlock()
		return -6
	}
	s := inst.stack
	state.mu.Unlock()

	netProto := ipv4.ProtocolNumber
	if ipFamily == 6 {
		netProto = ipv6.ProtocolNumber
	}
	conn, err := gonet.DialUDP(s, &tcpip.FullAddress{NIC: nicID}, nil, netProto)
	if err != nil {
		code, _ := classifyOpenError(err)
		return C.int64_t(code)
	}

	state.mu.Lock()
	if state.active != inst || !inst.running || inst.generation != gen {
		state.mu.Unlock()
		_ = conn.Close()
		return -2
	}
	handle, ok := inst.allocHandleLocked()
	if !ok {
		state.mu.Unlock()
		_ = conn.Close()
		return -3
	}
	inst.udpSessions[handle] = &udpSession{conn: conn, ipFamily: int(ipFamily)}
	state.mu.Unlock()
	return C.int64_t(handle)
}

func udpSendTo(handle int64, dstIP string, dstPort int, payload []byte, timeoutMs int) int {
	if dstPort <= 0 || dstPort > 65535 {
		return -1
	}
	session, ok := udpSessionByHandle(handle)
	if !ok {
		return -2
	}
	parsed := net.ParseIP(dstIP)
	if parsed == nil {
		return -1
	}
	var addrIP net.IP
	if session.ipFamily == 4 {
		addrIP = parsed.To4()
		if addrIP == nil {
			return -1
		}
	} else {
		if parsed.To4() != nil {
			return -1
		}
		addrIP = parsed.To16()
		if addrIP == nil {
			return -1
		}
	}
	_ = session.conn.SetWriteDeadline(deadlineFromTimeoutMs(C.int(timeoutMs)))
	n, err := session.conn.WriteTo(payload, &net.UDPAddr{IP: addrIP, Port: dstPort})
	if err != nil {
		return int(classifyIOError(err))
	}
	return n
}

//export tf_gvisor_udp_send_to
func tf_gvisor_udp_send_to(handle C.int64_t, dstIP *C.char, dstPort C.int, data unsafe.Pointer, dataLen C.int, timeoutMs C.int) C.int {
	if dstIP == nil || dstPort <= 0 || dstPort > 65535 || dataLen < 0 || (dataLen > 0 && data == nil) {
		return -1
	}
	var payload []byte
	if dataLen > 0 {
		payload = bytesFromPtr(data, dataLen)
	} else {
		payload = []byte{}
	}
	return C.int(udpSendTo(int64(handle), C.GoString(dstIP), int(dstPort), payload, int(timeoutMs)))
}

func udpRecvFrom(handle int64, buf []byte, timeoutMs int) (int, string, int) {
	if len(buf) == 0 {
		return -1, "", 0
	}
	session, ok := udpSessionByHandle(handle)
	if !ok {
		return -2, "", 0
	}
	_ = session.conn.SetReadDeadline(deadlineFromTimeoutMs(C.int(timeoutMs)))
	n, addr, err := session.conn.ReadFrom(buf)
	if err != nil {
		return int(classifyIOError(err)), "", 0
	}
	if ua, ok := addr.(*net.UDPAddr); ok {
		return n, ua.IP.String(), ua.Port
	}
	return n, "", 0
}

//export tf_gvisor_udp_recv_from
func tf_gvisor_udp_recv_from(handle C.int64_t, outBuf unsafe.Pointer, maxLen C.int, outSrcIP *C.char, srcIPCap C.int, outSrcPort *C.int, timeoutMs C.int) C.int {
	if outBuf == nil || maxLen <= 0 {
		return -1
	}
	buf := unsafe.Slice((*byte)(outBuf), int(maxLen))
	n, ip, port := udpRecvFrom(int64(handle), buf, int(timeoutMs))
	if n >= 0 {
		if outSrcIP != nil && srcIPCap > 0 {
			dst := unsafe.Slice((*byte)(unsafe.Pointer(outSrcIP)), int(srcIPCap))
			copied := copy(dst, []byte(ip))
			if copied >= len(dst) {
				copied = len(dst) - 1
			}
			dst[copied] = 0
		}
		if outSrcPort != nil {
			*outSrcPort = C.int(port)
		}
	}
	return C.int(n)
}

//export tf_gvisor_udp_close
func tf_gvisor_udp_close(handle C.int64_t) C.int {
	state.mu.Lock()
	inst, ok := verifyActiveHandleLocked(int64(handle))
	var session *udpSession
	if ok {
		session = inst.udpSessions[int64(handle)]
		delete(inst.udpSessions, int64(handle))
	}
	state.mu.Unlock()
	if session == nil {
		return -2
	}
	_ = session.conn.Close()
	return 0
}

//export tf_gvisor_stats
func tf_gvisor_stats(out unsafe.Pointer, count C.int) C.int {
	if out == nil || count < 16 {
		return -1
	}
	state.mu.Lock()
	inst := state.active
	running := false
	activeTCP := 0
	activeUDP := 0
	pending := 0
	queued := 0
	if inst != nil && inst.running {
		running = true
		activeTCP = len(inst.sessions)
		activeUDP = len(inst.udpSessions)
		pending = len(inst.pendingOpens)
		if inst.linkEP != nil {
			queued = inst.linkEP.NumQueued()
		}
	}
	state.mu.Unlock()

	stats := unsafe.Slice((*C.int64_t)(out), int(count))
	for i := range stats {
		stats[i] = 0
	}
	// Positional ABI: keep aligned with Kotlin formatGvisorStats and native callers.
	stats[0] = boolInt64(running)
	stats[1] = C.int64_t(activeTCP)
	stats[2] = C.int64_t(queued)
	stats[8] = C.int64_t(pending)
	if inst != nil {
		stats[3] = C.int64_t(inst.openAttempts.Load())
		stats[4] = C.int64_t(inst.openOK.Load())
		stats[5] = C.int64_t(inst.openFailed.Load())
		stats[6] = C.int64_t(inst.outboundPackets.Load())
		stats[7] = C.int64_t(inst.inboundPackets.Load())
		stats[9] = C.int64_t(inst.openTimeouts.Load())
		stats[10] = C.int64_t(inst.openImmediate.Load())
		stats[11] = C.int64_t(inst.openResets.Load())
		stats[12] = C.int64_t(inst.openInternal.Load())
		stats[13] = C.int64_t(inst.openCanceled.Load())
		stats[14] = C.int64_t(inst.openSynOut.Load())
		stats[15] = C.int64_t(inst.openSynAckIn.Load())
		if count > 16 {
			stats[16] = C.int64_t(inst.openRstIn.Load())
		}
		if count > 17 {
			stats[17] = C.int64_t(inst.outboundDrops.Load())
		}
		if count > 18 {
			stats[18] = C.int64_t(inst.inboundDrops.Load())
		}
	}
	if count > 19 {
		stats[19] = C.int64_t(activeUDP)
		return 20
	}
	if count > 16 {
		return count
	}
	return 16
}

//export tf_gvisor_open_diagnostics
func tf_gvisor_open_diagnostics(openID C.int64_t, out unsafe.Pointer, count C.int) C.int {
	if openID <= 0 || out == nil || count <= 0 {
		return -1
	}
	state.mu.Lock()
	entry := state.completedOpenDiags[int64(openID)]
	state.mu.Unlock()
	buf := unsafe.Slice((*byte)(out), int(count))
	n := copy(buf, []byte(entry.summary))
	if n >= len(buf) {
		n = len(buf) - 1
	}
	buf[n] = 0
	return C.int(n)
}

func parseTCPPacket(data []byte) (ipTCPPacket, bool) {
	if len(data) < 40 {
		return ipTCPPacket{}, false
	}
	var pkt ipTCPPacket
	switch data[0] >> 4 {
	case 4:
		ihl := int(data[0]&0x0f) * 4
		if ihl < 20 || ihl+20 > len(data) {
			return ipTCPPacket{}, false
		}
		totalLen := int(data[2])<<8 | int(data[3])
		if totalLen < ihl+20 || totalLen > len(data) || data[9] != tcpProtocol {
			return ipTCPPacket{}, false
		}
		tcpHeaderLen := int(data[ihl+12]>>4) * 4
		if tcpHeaderLen < 20 || ihl+tcpHeaderLen > totalLen {
			return ipTCPPacket{}, false
		}
		pkt.flow.af = 4
		copy(pkt.flow.src[:4], data[12:16])
		copy(pkt.flow.dst[:4], data[16:20])
		pkt.flow.sport = uint16(data[ihl])<<8 | uint16(data[ihl+1])
		pkt.flow.dport = uint16(data[ihl+2])<<8 | uint16(data[ihl+3])
		pkt.flags = data[ihl+13]
		return pkt, true
	case 6:
		payloadLen := int(data[4])<<8 | int(data[5])
		totalLen := 40 + payloadLen
		if totalLen > len(data) {
			return ipTCPPacket{}, false
		}
		nextHdr := data[6]
		off := 40
		for depth := 0; depth < 8; depth++ {
			if nextHdr == 44 {
				if off+8 > totalLen {
					return ipTCPPacket{}, false
				}
				fragOff := uint16(data[off+2])<<8 | uint16(data[off+3])
				if (fragOff & 0xFFF8) != 0 {
					return ipTCPPacket{}, false
				}
				nextHdr = data[off]
				off += 8
				continue
			}
			if nextHdr == 0 || nextHdr == 43 || nextHdr == 60 {
				if off+2 > totalLen {
					return ipTCPPacket{}, false
				}
				extLen := (int(data[off+1]) + 1) * 8
				if extLen > totalLen-off {
					return ipTCPPacket{}, false
				}
				nextHdr = data[off]
				off += extLen
				continue
			}
			break
		}
		if nextHdr != tcpProtocol || off+20 > totalLen {
			return ipTCPPacket{}, false
		}
		tcpHeaderLen := int(data[off+12]>>4) * 4
		if tcpHeaderLen < 20 || off+tcpHeaderLen > totalLen {
			return ipTCPPacket{}, false
		}
		pkt.flow.af = 6
		copy(pkt.flow.src[:], data[8:24])
		copy(pkt.flow.dst[:], data[24:40])
		pkt.flow.sport = uint16(data[off])<<8 | uint16(data[off+1])
		pkt.flow.dport = uint16(data[off+2])<<8 | uint16(data[off+3])
		pkt.flags = data[off+13]
		return pkt, true
	default:
		return ipTCPPacket{}, false
	}
}

func (inst *gvisorInstance) noteOutboundPacket(data []byte) {
	if inst.pendingOpenCount.Load() == 0 {
		return
	}
	pkt, ok := parseTCPPacket(data)
	if !ok || pkt.flags&tcpFlagSyn == 0 || pkt.flags&tcpFlagAck != 0 {
		return
	}
	state.mu.Lock()
	defer state.mu.Unlock()
	if state.active != inst {
		return
	}
	diag := findPendingOpenForOutboundSynLocked(inst, pkt)
	if diag == nil {
		return
	}
	diag.localPort = pkt.flow.sport
	diag.synCount++
	diag.lastObserved = time.Now()
	inst.flowToOpenAttemptID[pkt.flow] = diag.openID
	inst.openSynOut.Add(1)
}

func findPendingOpenForOutboundSynLocked(inst *gvisorInstance, pkt ipTCPPacket) *tcpOpenDiag {
	if attempt, ok := inst.flowToOpenAttemptID[pkt.flow]; ok {
		return inst.pendingOpens[attempt]
	}
	var selected *tcpOpenDiag
	for _, diag := range inst.pendingOpens {
		if diag.af != pkt.flow.af || diag.remotePort != pkt.flow.dport || diag.remoteIP != pkt.flow.dst {
			continue
		}
		if diag.localPort != 0 && diag.localPort != pkt.flow.sport {
			continue
		}
		if selected == nil || diag.startedAt.Before(selected.startedAt) {
			selected = diag
		}
	}
	return selected
}

func (inst *gvisorInstance) noteInboundPacket(data []byte) {
	if inst.pendingOpenCount.Load() == 0 {
		return
	}
	pkt, ok := parseTCPPacket(data)
	if !ok || (pkt.flags&(tcpFlagSyn|tcpFlagRst|tcpFlagFin)) == 0 {
		return
	}
	reverse := tcpFlowKey{
		af:    pkt.flow.af,
		src:   pkt.flow.dst,
		dst:   pkt.flow.src,
		sport: pkt.flow.dport,
		dport: pkt.flow.sport,
	}
	state.mu.Lock()
	defer state.mu.Unlock()
	if state.active != inst {
		return
	}
	attempt := inst.flowToOpenAttemptID[reverse]
	diag := inst.pendingOpens[attempt]
	if diag == nil {
		return
	}
	diag.lastObserved = time.Now()
	if pkt.flags&tcpFlagSyn != 0 && pkt.flags&tcpFlagAck != 0 {
		diag.synAckCount++
		inst.openSynAckIn.Add(1)
	}
	if pkt.flags&tcpFlagRst != 0 {
		diag.rstCount++
		inst.openRstIn.Add(1)
	}
	if pkt.flags&tcpFlagFin != 0 {
		diag.finCount++
	}
}

func formatOpenDiagLocked(diag *tcpOpenDiag, handle int64) string {
	return fmt.Sprintf(
		"openDiag openId=%d sessionId=%d code=%d reason=%s remotePort=%d localPort=%d syn=%d synAck=%d rst=%d fin=%d elapsedMs=%d lastPacketAgeMs=%d",
		diag.openID,
		handle,
		diag.failureCode,
		diag.failureReason,
		diag.remotePort,
		diag.localPort,
		diag.synCount,
		diag.synAckCount,
		diag.rstCount,
		diag.finCount,
		time.Since(diag.startedAt).Milliseconds(),
		lastPacketAgeMs(diag),
	)
}

func lastPacketAgeMs(diag *tcpOpenDiag) int64 {
	if diag.lastObserved.IsZero() {
		return -1
	}
	return time.Since(diag.lastObserved).Milliseconds()
}

func boolInt64(v bool) C.int64_t {
	if v {
		return 1
	}
	return 0
}

func toCInt64(v int64) C.int64_t { return C.int64_t(v) }

func main() {}
