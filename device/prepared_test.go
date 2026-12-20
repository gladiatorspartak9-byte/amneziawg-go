/* SPDX-License-Identifier: MIT */

package device

import (
	"testing"

	"github.com/amnezia-vpn/amneziawg-go/v3/conn/bindtest"
	"github.com/amnezia-vpn/amneziawg-go/v3/tun/tuntest"
)

func newPreparedTestDevice(t *testing.T) (*Device, string) {
	t.Helper()
	cfgs, _ := genConfigs(t)
	binds := bindtest.NewChannelBinds()
	tunDevice := tuntest.NewChannelTUN()
	// ChannelTUN emits EventUp at construction. Drain it so the device remains
	// down until the test explicitly exercises PrepareUp.
	select {
	case <-tunDevice.TUN().Events():
	default:
	}
	dev := NewDevice(tunDevice.TUN(), binds[0], NewLogger(LogLevelError, "prepared-test: "))
	t.Cleanup(dev.Close)
	if err := dev.IpcSet(cfgs[0]); err != nil {
		t.Fatalf("IpcSet: %v", err)
	}
	return dev, cfgs[0]
}

func TestPreparedActivationPausesUntilSocketsAreProtected(t *testing.T) {
	dev, config := newPreparedTestDevice(t)

	if err := dev.PrepareUp(); err != nil {
		t.Fatalf("PrepareUp: %v", err)
	}
	if err := dev.Up(); err == nil {
		t.Fatal("Up unexpectedly accepted a prepared device")
	}
	if !dev.IsPrepared() {
		t.Fatal("rejected Up cleared prepared state")
	}
	if err := dev.IpcSet(config); err == nil {
		t.Fatal("UAPI update was accepted while socket protection was pending")
	}
	if dev.net.netlinkCancel != nil {
		t.Fatal("route listener started before socket protection")
	}
	if len(dev.net.pendingRecvFns) == 0 {
		t.Fatal("prepared bind did not retain receive callbacks")
	}
	dev.peers.RLock()
	for _, peer := range dev.peers.keyMap {
		if peer.isRunning.Load() {
			dev.peers.RUnlock()
			t.Fatal("peer started before socket protection")
		}
	}
	dev.peers.RUnlock()

	if err := dev.FinishUp(); err != nil {
		t.Fatalf("FinishUp: %v", err)
	}
	if dev.IsPrepared() {
		t.Fatal("device remains prepared after FinishUp")
	}
	if len(dev.net.pendingRecvFns) != 0 {
		t.Fatal("pending receive callbacks were not consumed")
	}
	dev.peers.RLock()
	for _, peer := range dev.peers.keyMap {
		if !peer.isRunning.Load() {
			dev.peers.RUnlock()
			t.Fatal("peer was not started after FinishUp")
		}
	}
	dev.peers.RUnlock()
}

func TestPreparedActivationCanBeAborted(t *testing.T) {
	dev, _ := newPreparedTestDevice(t)
	if err := dev.PrepareUp(); err != nil {
		t.Fatalf("PrepareUp: %v", err)
	}
	if err := dev.Down(); err != nil {
		t.Fatalf("Down: %v", err)
	}
	if got := dev.deviceState(); got != deviceStateDown {
		t.Fatalf("device state = %v, want DOWN", got)
	}
	if dev.IsPrepared() {
		t.Fatal("aborted device remains prepared")
	}
	if len(dev.net.pendingRecvFns) != 0 {
		t.Fatal("aborted receive callbacks were not discarded")
	}
}

func TestPrepareUpRejectsAnAlreadyActiveDevice(t *testing.T) {
	dev, _ := newPreparedTestDevice(t)
	if err := dev.Up(); err != nil {
		t.Fatalf("Up: %v", err)
	}
	if err := dev.PrepareUp(); err == nil {
		t.Fatal("PrepareUp unexpectedly accepted an active device")
	}
	if dev.IsPrepared() {
		t.Fatal("failed PrepareUp changed the active device to prepared")
	}
}
