//go:build android

package conn

import (
	"testing"

	"golang.org/x/sys/unix"
)

func TestPeekLookAtSocketFdReturnsOwnedDuplicates(t *testing.T) {
	bind := NewStdNetBind().(*StdNetBind)
	_, _, err := bind.Open(0)
	if err != nil {
		t.Fatal(err)
	}

	var duplicates []int
	for _, get := range []func() (int, error){bind.PeekLookAtSocketFd4, bind.PeekLookAtSocketFd6} {
		fd, err := get()
		if err != nil {
			t.Fatalf("socket descriptor lookup failed: %v", err)
		}
		if fd >= 0 {
			duplicates = append(duplicates, fd)
		}
	}
	if len(duplicates) == 0 {
		_ = bind.Close()
		t.Fatal("no UDP socket was opened")
	}

	if err := bind.Close(); err != nil {
		t.Fatalf("close bind: %v", err)
	}
	for _, fd := range duplicates {
		var stat unix.Stat_t
		if err := unix.Fstat(fd, &stat); err != nil {
			t.Errorf("duplicated descriptor %d became invalid after bind close: %v", fd, err)
		}
		_ = unix.Close(fd)
	}

	for _, get := range []func() (int, error){bind.PeekLookAtSocketFd4, bind.PeekLookAtSocketFd6} {
		fd, err := get()
		if err != nil {
			t.Errorf("lookup after close: %v", err)
		}
		if fd != -1 {
			t.Errorf("expected absent socket (-1) after close, got %d", fd)
			if fd >= 0 {
				_ = unix.Close(fd)
			}
		}
	}
}
