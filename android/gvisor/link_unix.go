//go:build linux || android

package main

import (
	"io"
	"net"
	"os"
	"syscall"
)

type seqpacketLink struct {
	conn *net.UnixConn
}

// attachSeqpacketFD takes exclusive ownership of fd and always closes the original descriptor once.
func attachSeqpacketFD(fd int) (packetLink, error) {
	if fd < 0 {
		return nil, syscall.EBADF
	}
	rawFile := os.NewFile(uintptr(fd), "proxy-seqpacket")
	if rawFile == nil {
		return nil, syscall.EBADF
	}
	defer rawFile.Close()

	conn, err := net.FileConn(rawFile)
	if err != nil {
		return nil, err
	}
	uc, ok := conn.(*net.UnixConn)
	if !ok {
		_ = conn.Close()
		return nil, syscall.EPROTOTYPE
	}
	return &seqpacketLink{conn: uc}, nil
}

func (l *seqpacketLink) ReadPacket(buf []byte) (int, bool, error) {
	n, _, flags, _, err := l.conn.ReadMsgUnix(buf, nil)
	if err != nil {
		return 0, false, err
	}
	if n == 0 {
		return 0, false, io.EOF
	}
	if flags&syscall.MSG_TRUNC != 0 {
		return n, true, nil
	}
	return n, false, nil
}

func (l *seqpacketLink) WritePacket(pkt []byte) error {
	_, _, err := l.conn.WriteMsgUnix(pkt, nil, nil)
	return err
}

func (l *seqpacketLink) Close() error {
	return l.conn.Close()
}
