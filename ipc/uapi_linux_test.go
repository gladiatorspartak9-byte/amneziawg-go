//go:build linux

/* SPDX-License-Identifier: MIT */

package ipc

import (
	"net"
	"sync"
	"testing"
	"time"
)

type testBlockingListener struct {
	closed    chan struct{}
	closeOnce sync.Once
}

func newTestBlockingListener() *testBlockingListener {
	return &testBlockingListener{closed: make(chan struct{})}
}

func (l *testBlockingListener) Accept() (net.Conn, error) {
	<-l.closed
	return nil, net.ErrClosed
}

func (l *testBlockingListener) Close() error {
	l.closeOnce.Do(func() { close(l.closed) })
	return nil
}

func (l *testBlockingListener) Addr() net.Addr {
	return &net.UnixAddr{Name: "test", Net: "unix"}
}

func newTestUAPIListener(listener net.Listener) *UAPIListener {
	return &UAPIListener{
		listener:  listener,
		connNew:   make(chan net.Conn, 1),
		connErr:   make(chan error, 1),
		done:      make(chan struct{}),
		inotifyFd: -1,
	}
}

func TestUAPIListenerCloseUnblocksAcceptAndIsIdempotent(t *testing.T) {
	uapi := newTestUAPIListener(newTestBlockingListener())

	result := make(chan error, 1)
	go func() {
		_, err := uapi.Accept()
		result <- err
	}()

	if err := uapi.Close(); err != nil {
		t.Fatalf("Close() failed: %v", err)
	}

	select {
	case err := <-result:
		if err != net.ErrClosed {
			t.Fatalf("Accept() error = %v, want %v", err, net.ErrClosed)
		}
	case <-time.After(time.Second):
		t.Fatal("Accept() did not return after Close()")
	}

	if err := uapi.Close(); err != nil {
		t.Fatalf("second Close() failed: %v", err)
	}
}

func TestUAPIListenerCloseDrainsQueuedConnections(t *testing.T) {
	uapi := newTestUAPIListener(newTestBlockingListener())
	client, accepted := net.Pipe()
	uapi.connNew <- accepted

	if err := uapi.Close(); err != nil {
		t.Fatalf("Close() failed: %v", err)
	}

	if _, err := client.Write([]byte("probe")); err == nil {
		t.Fatal("queued accepted connection remained open after Close()")
	}
	_ = client.Close()
}
