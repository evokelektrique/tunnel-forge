//go:build !linux && !android

package main

import (
	"os"
	"syscall"
)

// attachSeqpacketFD still closes fd on non-Linux hosts so callers never double-close it.
func attachSeqpacketFD(fd int) (packetLink, error) {
	if fd >= 0 {
		if rawFile := os.NewFile(uintptr(fd), "proxy-seqpacket"); rawFile != nil {
			_ = rawFile.Close()
		}
	}
	return nil, syscall.ENOTSUP
}
