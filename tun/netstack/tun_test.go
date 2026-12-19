/* SPDX-License-Identifier: MIT */

package netstack

import (
	"errors"
	"net/netip"
	"os"
	"testing"
	"time"
)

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
