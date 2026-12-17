//go:build android

/* SPDX-License-Identifier: MIT */

package conn

import (
	"net"
	"runtime"
	"syscall"

	"golang.org/x/sys/unix"
)

// peekSocketFD returns an owned duplicate of conn's descriptor. The caller
// must close the returned descriptor. It never exposes Go's live descriptor.
func peekSocketFD(conn *net.UDPConn) (int, error) {
	if conn == nil {
		return -1, nil
	}
	raw, err := conn.SyscallConn()
	if err != nil {
		return -1, err
	}
	dupFD := -1
	var dupErr error
	err = raw.Control(func(fd uintptr) {
		dupFD, dupErr = unix.Dup(int(fd))
		if dupErr == nil {
			unix.CloseOnExec(dupFD)
		}
	})
	runtime.KeepAlive(conn)
	if err != nil {
		if dupFD >= 0 {
			_ = unix.Close(dupFD)
		}
		return -1, err
	}
	if dupErr != nil {
		return -1, dupErr
	}
	return dupFD, nil
}

// PeekLookAtSocketFd4 returns an owned duplicate of the IPv4 UDP socket FD.
func (s *StdNetBind) PeekLookAtSocketFd4() (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return peekSocketFD(s.ipv4)
}

// PeekLookAtSocketFd6 returns an owned duplicate of the IPv6 UDP socket FD.
func (s *StdNetBind) PeekLookAtSocketFd6() (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return peekSocketFD(s.ipv6)
}

var _ syscall.RawConn = (syscall.RawConn)(nil)
