//go:build linux

/* SPDX-License-Identifier: MIT */

package tun

import (
	"errors"
	"os"
	"testing"
)

func TestCreateTUNFromFileClosesFileOnInitializationFailure(t *testing.T) {
	file, err := os.CreateTemp(t.TempDir(), "not-a-tun-device")
	if err != nil {
		t.Fatalf("CreateTemp: %v", err)
	}
	_, err = CreateTUNFromFile(file, 1420)
	if err == nil {
		t.Fatal("CreateTUNFromFile unexpectedly accepted a regular file")
	}
	if _, statErr := file.Stat(); !errors.Is(statErr, os.ErrClosed) {
		t.Fatalf("file after failed initialization: Stat error = %v, want %v", statErr, os.ErrClosed)
	}
}
