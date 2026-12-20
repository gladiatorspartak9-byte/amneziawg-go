/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2017-2025 WireGuard LLC. All Rights Reserved.
 */

package ipc

import (
	"errors"
	"net"
	"os"
	"sync"

	"github.com/amnezia-vpn/amneziawg-go/v3/rwcancel"
	"golang.org/x/sys/unix"
)

type UAPIListener struct {
	listener        net.Listener // unix socket listener
	connNew         chan net.Conn
	connErr         chan error
	done            chan struct{}
	inotifyFd       int
	inotifyRWCancel *rwcancel.RWCancel

	goroutines sync.WaitGroup
	closeOnce  sync.Once
	closeErr   error
}

func (l *UAPIListener) sendError(err error) {
	select {
	case l.connErr <- err:
	case <-l.done:
	}
}

func (l *UAPIListener) Accept() (net.Conn, error) {
	// Prefer shutdown over a connection or error queued just before Close.
	select {
	case <-l.done:
		return nil, net.ErrClosed
	default:
	}

	select {
	case <-l.done:
		return nil, net.ErrClosed
	case conn := <-l.connNew:
		// Close may become ready at the same time as connNew. A select may
		// choose either case, so re-check shutdown before handing ownership
		// of the accepted connection to the caller.
		select {
		case <-l.done:
			if conn != nil {
				_ = conn.Close()
			}
			return nil, net.ErrClosed
		default:
			return conn, nil
		}
	case err := <-l.connErr:
		// Do not surface a stale listener error after shutdown has started.
		select {
		case <-l.done:
			return nil, net.ErrClosed
		default:
			return nil, err
		}
	}
}

func (l *UAPIListener) Close() error {
	l.closeOnce.Do(func() {
		close(l.done)

		// Wake the inotify reader and the socket acceptor before waiting for
		// either goroutine. The inotify fd itself is closed only after its
		// reader has exited, avoiding a close/reuse race on the raw fd.
		if l.inotifyRWCancel != nil {
			// The watcher may already have exited and closed its cancellation
			// pipe after observing socket deletion; cancellation is best-effort.
			_ = l.inotifyRWCancel.Cancel()
		}
		if l.listener != nil {
			l.closeErr = errors.Join(l.closeErr, l.listener.Close())
		}

		l.goroutines.Wait()

		if l.inotifyFd >= 0 {
			l.closeErr = errors.Join(l.closeErr, unix.Close(l.inotifyFd))
			l.inotifyFd = -1
		}

		// An accepted connection may have been queued while no caller was
		// waiting in Accept. Close it rather than leaking it after shutdown.
		for {
			select {
			case conn := <-l.connNew:
				if conn != nil {
					l.closeErr = errors.Join(l.closeErr, conn.Close())
				}
			default:
				return
			}
		}
	})
	return l.closeErr
}

func (l *UAPIListener) Addr() net.Addr {
	return l.listener.Addr()
}

func UAPIListen(name string, file *os.File) (net.Listener, error) {
	// net.FileListener duplicates file's descriptor. Keep the duplicate's
	// lifetime explicit on every subsequent initialization failure.
	listener, err := net.FileListener(file)
	if err != nil {
		return nil, err
	}

	if unixListener, ok := listener.(*net.UnixListener); ok {
		unixListener.SetUnlinkOnClose(true)
	}

	inotifyFd, err := unix.InotifyInit()
	if err != nil {
		_ = listener.Close()
		return nil, err
	}

	socketPath := sockPath(name)
	_, err = unix.InotifyAddWatch(
		inotifyFd,
		socketPath,
		unix.IN_ATTRIB|
			unix.IN_DELETE|
			unix.IN_DELETE_SELF,
	)
	if err != nil {
		_ = unix.Close(inotifyFd)
		_ = listener.Close()
		return nil, err
	}

	inotifyRWCancel, err := rwcancel.NewRWCancel(inotifyFd)
	if err != nil {
		_ = unix.Close(inotifyFd)
		_ = listener.Close()
		return nil, err
	}

	uapi := &UAPIListener{
		listener:        listener,
		connNew:         make(chan net.Conn, 1),
		connErr:         make(chan error, 1),
		done:            make(chan struct{}),
		inotifyFd:       inotifyFd,
		inotifyRWCancel: inotifyRWCancel,
	}

	uapi.goroutines.Add(2)
	go func(l *UAPIListener) {
		defer l.goroutines.Done()
		defer l.inotifyRWCancel.Close()

		var buf [0]byte
		for {
			// Start with lstat to avoid a race condition.
			if _, err := os.Lstat(socketPath); os.IsNotExist(err) {
				l.sendError(err)
				return
			}
			_, err := l.inotifyRWCancel.Read(buf[:])
			if err != nil {
				l.sendError(err)
				return
			}
		}
	}(uapi)

	go func(l *UAPIListener) {
		defer l.goroutines.Done()
		for {
			conn, err := l.listener.Accept()
			if err != nil {
				l.sendError(err)
				return
			}

			select {
			case <-l.done:
				_ = conn.Close()
				return
			case l.connNew <- conn:
			}
		}
	}(uapi)

	return uapi, nil
}
