//go:build linux || android

package main

import (
	"bytes"
	"syscall"
	"testing"
)

func TestSeqpacketLinkRoundTripAndMsgTrunc(t *testing.T) {
	sv, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_SEQPACKET|syscall.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatalf("Socketpair: %v", err)
	}
	defer syscall.Close(sv[0])

	link, err := attachSeqpacketFD(sv[1])
	if err != nil {
		t.Fatalf("attachSeqpacketFD: %v", err)
	}
	defer link.Close()

	// Normal round-trip.
	want := []byte("seqpacket-roundtrip")
	if err := link.WritePacket(want); err != nil {
		t.Fatalf("WritePacket: %v", err)
	}
	var peerBuf [64]byte
	pn, err := syscall.Read(sv[0], peerBuf[:])
	if err != nil || !bytes.Equal(peerBuf[:pn], want) {
		t.Fatalf("peer Read got %q err=%v, want %q", peerBuf[:pn], err, want)
	}

	// Send oversized message to trigger MSG_TRUNC on bounded ReadPacket buffer.
	oversized := bytes.Repeat([]byte{0x45}, 128)
	if _, err := syscall.Write(sv[0], oversized); err != nil {
		t.Fatalf("peer Write oversized: %v", err)
	}
	var small [32]byte
	_, truncated, err := link.ReadPacket(small[:])
	if err != nil {
		t.Fatalf("ReadPacket oversized err: %v", err)
	}
	if !truncated {
		t.Fatal("expected truncated=true for oversized SOCK_SEQPACKET datagram")
	}
}
