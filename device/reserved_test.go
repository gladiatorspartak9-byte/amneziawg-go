/* SPDX-License-Identifier: MIT */

package device

import "testing"

func TestApplyReservedField(t *testing.T) {
	reserved := uint32(0xAFBD3C)
	cases := []struct {
		name string
		packet []byte
		want bool
	}{
		{"initiation", make([]byte, MessageInitiationSize), true},
		{"response", make([]byte, MessageResponseSize), true},
		{"cookie", make([]byte, MessageCookieReplySize), true},
		{"transport", make([]byte, MessageTransportSize), true},
		{"junk", make([]byte, 200), false},
		{"short", make([]byte, 3), false},
	}
	cases[0].packet[0] = byte(MessageInitiationType)
	cases[1].packet[0] = byte(MessageResponseType)
	cases[2].packet[0] = byte(MessageCookieReplyType)
	cases[3].packet[0] = byte(MessageTransportType)
	cases[4].packet[0] = 0x7f
	cases[5].packet[0] = byte(MessageInitiationType)

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := applyReservedField(tc.packet, reserved); got != tc.want {
				t.Fatalf("applyReservedField() = %v, want %v", got, tc.want)
			}
			if tc.want && (tc.packet[1] != 0x3c || tc.packet[2] != 0xbd || tc.packet[3] != 0xaf) {
				t.Fatalf("reserved bytes = %02x %02x %02x", tc.packet[1], tc.packet[2], tc.packet[3])
			}
		})
	}
}

func TestApplyReservedFieldLeavesOrdinaryAndJunkPacketsUntouched(t *testing.T) {
	packet := []byte{0x7f, 0x11, 0x22, 0x33, 0x44}
	before := append([]byte(nil), packet...)
	if applyReservedField(packet, 0xAABBCC) {
		t.Fatal("junk packet was treated as WireGuard")
	}
	for i := range packet {
		if packet[i] != before[i] {
			t.Fatalf("junk packet changed at byte %d", i)
		}
	}
	ordinary := make([]byte, MessageInitiationSize)
	ordinary[0] = byte(MessageInitiationType)
	if applyReservedField(ordinary, 0) {
		t.Fatal("zero reserved value should be a no-op")
	}
}

func TestParseReserved(t *testing.T) {
	got, err := parseReserved("60, 189, 175")
	if err != nil {
		t.Fatalf("parseReserved() error = %v", err)
	}
	if got != 0xAFBD3C {
		t.Fatalf("parseReserved() = %#06x, want %#06x", got, uint32(0xAFBD3C))
	}
	for _, invalid := range []string{"1,2", "1,2,3,4", "-1,2,3", "1,2,256", "1,x,3"} {
		if _, err := parseReserved(invalid); err == nil {
			t.Errorf("parseReserved(%q) unexpectedly succeeded", invalid)
		}
	}
}

func TestStripReservedField(t *testing.T) {
	packet := make([]byte, MessageTransportSize)
	packet[0], packet[1], packet[2], packet[3] = byte(MessageTransportType), 0x3c, 0xbd, 0xaf
	reserved, ok := stripReservedField(packet)
	if !ok {
		t.Fatal("stripReservedField() did not recognize a WireGuard transport frame")
	}
	if reserved != [3]byte{0x3c, 0xbd, 0xaf} {
		t.Fatalf("reserved = %x, want 3c bd af", reserved)
	}
	if packet[1] != 0 || packet[2] != 0 || packet[3] != 0 {
		t.Fatalf("reserved header was not cleared: %x", packet[:4])
	}
	copy(packet[1:4], reserved[:])
	if packet[1] != 0x3c || packet[2] != 0xbd || packet[3] != 0xaf {
		t.Fatal("rollback did not restore original reserved bytes")
	}

	for _, tc := range []struct {
		name string
		typeByte byte
		size int
	}{
		{"initiation", byte(MessageInitiationType), MessageInitiationSize},
		{"response", byte(MessageResponseType), MessageResponseSize},
		{"cookie", byte(MessageCookieReplyType), MessageCookieReplySize},
		{"transport", byte(MessageTransportType), MessageTransportSize},
	} {
		t.Run(tc.name, func(t *testing.T) {
			frame := make([]byte, tc.size)
			frame[0], frame[1], frame[2], frame[3] = tc.typeByte, 1, 2, 3
			if _, ok := stripReservedField(frame); !ok {
				t.Fatal("valid-size WireGuard frame was rejected")
			}
		})
	}

	junk := []byte{0x7f, 0x11, 0x22, 0x33}
	if _, ok := stripReservedField(junk); ok {
		t.Fatal("stripReservedField() accepted a non-WireGuard frame")
	}
	if junk[1] != 0x11 || junk[2] != 0x22 || junk[3] != 0x33 {
		t.Fatal("non-WireGuard frame was modified")
	}
	shortTaggedTransport := []byte{byte(MessageTransportType), 0x11, 0x22, 0x33}
	if _, ok := stripReservedField(shortTaggedTransport); ok {
		t.Fatal("stripReservedField() accepted a truncated transport frame")
	}
	if _, ok := stripReservedField([]byte{1, 2, 3}); ok {
		t.Fatal("stripReservedField() accepted a short frame")
	}
}
