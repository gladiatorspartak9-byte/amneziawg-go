/* SPDX-License-Identifier: MIT */

package netstack

import (
	"errors"
	"net/netip"
	"os"
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)


func TestCreateNetTUNRejectsInvalidMTU(t *testing.T) {
	for _, mtu := range []int{0, -1, 65536} {
		if _, _, err := CreateNetTUN(nil, nil, mtu); err == nil {
			t.Errorf("CreateNetTUN accepted invalid MTU %d", mtu)
		}
	}
	if _, _, err := CreateNetTUN([]netip.Addr{netip.MustParseAddr("2001:db8::1")}, nil, 1279); err == nil {
		t.Fatal("CreateNetTUN accepted an IPv6 MTU below 1280")
	}
}

func TestWriteAfterCloseReturnsClosed(t *testing.T) {
	dev, _, err := CreateNetTUN(
		[]netip.Addr{netip.MustParseAddr("10.0.0.1")},
		nil,
		1420,
	)
	if err != nil {
		t.Fatalf("CreateNetTUN: %v", err)
	}
	if err := dev.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	packet := make([]byte, 20)
	packet[0] = 0x45
	if _, err := dev.Write([][]byte{packet}, 0); !errors.Is(err, os.ErrClosed) {
		t.Fatalf("Write after Close error = %v, want %v", err, os.ErrClosed)
	}
}

func TestConcurrentWriteAndClose(t *testing.T) {
	dev, _, err := CreateNetTUN(
		[]netip.Addr{netip.MustParseAddr("10.0.0.1")},
		nil,
		1420,
	)
	if err != nil {
		t.Fatalf("CreateNetTUN: %v", err)
	}

	started := make(chan struct{})
	finished := make(chan error, 1)
	go func() {
		packet := make([]byte, 20)
		packet[0] = 0x45
		close(started)
		for {
			if _, err := dev.Write([][]byte{packet}, 0); err != nil {
				finished <- err
				return
			}
		}
	}()
	<-started
	if err := dev.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	select {
	case err := <-finished:
		if !errors.Is(err, os.ErrClosed) {
			t.Fatalf("concurrent Write error = %v, want %v", err, os.ErrClosed)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("concurrent Write did not stop after Close")
	}
}

func TestCloseUnblocksRead(t *testing.T) {
	dev, _, err := CreateNetTUN(
		[]netip.Addr{netip.MustParseAddr("10.0.0.1")},
		nil,
		1420,
	)
	if err != nil {
		t.Fatalf("CreateNetTUN: %v", err)
	}

	readResult := make(chan error, 1)
	go func() {
		buf := make([]byte, 1500)
		_, err := dev.Read([][]byte{buf}, []int{0}, 0)
		readResult <- err
	}()

	if err := dev.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if err := dev.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}

	select {
	case err := <-readResult:
		if !errors.Is(err, os.ErrClosed) {
			t.Fatalf("Read error = %v, want %v", err, os.ErrClosed)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Read remained blocked after Close")
	}
}

func TestCloseDrainsQueuedPacketsAndRejectsNewOnes(t *testing.T) {
	dev, _, err := CreateNetTUN(
		[]netip.Addr{netip.MustParseAddr("10.0.0.1")},
		nil,
		1420,
	)
	if err != nil {
		t.Fatalf("CreateNetTUN: %v", err)
	}

	netDev := dev.(*netTun)
	newView := func() *buffer.View {
		packet := stack.NewPacketBuffer(stack.PacketBufferOptions{
			Payload: buffer.MakeWithData([]byte{1}),
		})
		view := packet.ToView()
		packet.DecRef()
		return view
	}

	if !netDev.enqueuePacket(newView()) {
		t.Fatal("enqueuePacket rejected a packet before Close")
	}
	if got := len(netDev.incomingPacket); got != 1 {
		t.Fatalf("queued packets before Close = %d, want 1", got)
	}

	if err := dev.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if got := len(netDev.incomingPacket); got != 0 {
		t.Fatalf("queued packets after Close = %d, want 0", got)
	}

	if netDev.enqueuePacket(newView()) {
		t.Fatal("enqueuePacket accepted a packet after Close")
	}
	if got := len(netDev.incomingPacket); got != 0 {
		t.Fatalf("queued packets after post-close enqueue = %d, want 0", got)
	}
}
