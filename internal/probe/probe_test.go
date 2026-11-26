package probe

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"testing"
)

func TestDecodeRawEventIPv4AndIPv6(t *testing.T) {
	t.Run("ipv4", func(t *testing.T) {
		var wire dbtapDbEvent
		wire.TimestampNs = 123456789
		wire.CgroupId = 42
		wire.Pid = 1001
		wire.Tid = 1002
		wire.OrigLen = 18
		wire.Sport = 54321
		wire.Dport = 5432
		wire.PayloadLen = 11
		wire.Direction = uint8(DirTX)
		wire.IpFamily = 4
		copy(wire.Saddr[:4], []byte{127, 0, 0, 1})
		copy(wire.Daddr[:4], []byte{127, 0, 0, 1})
		copy(wire.Comm[:], "psql\x00ignored")
		copy(wire.Payload[:], "SELECT 1;\x00!")

		var buf bytes.Buffer
		if err := binary.Write(&buf, binary.LittleEndian, &wire); err != nil {
			t.Fatal(err)
		}

		ev, err := DecodeRawEvent(buf.Bytes())
		if err != nil {
			t.Fatalf("DecodeRawEvent failed: %v", err)
		}
		if ev.PID != 1001 || ev.DstPort != 5432 || ev.Direction != DirTX {
			t.Fatalf("unexpected metadata: %+v", ev)
		}
		if ev.Comm != "psql" {
			t.Fatalf("expected comm 'psql', got %q", ev.Comm)
		}
		if ev.SrcAddr != netip.MustParseAddr("127.0.0.1") || ev.DstAddr != netip.MustParseAddr("127.0.0.1") {
			t.Fatalf("unexpected addresses: src=%v dst=%v", ev.SrcAddr, ev.DstAddr)
		}
		if string(ev.Payload) != "SELECT 1;\x00!" {
			t.Fatalf("unexpected payload: %q", string(ev.Payload))
		}
	})

	t.Run("ipv4-mapped-ipv6-unmaps", func(t *testing.T) {
		var wire dbtapDbEvent
		wire.IpFamily = 6
		wire.PayloadLen = 4
		wire.Direction = uint8(DirRX)
		mapped := netip.MustParseAddr("::ffff:127.0.0.1").As16()
		wire.Saddr = mapped
		wire.Daddr = mapped
		copy(wire.Payload[:], "OK\x00\x00")

		var buf bytes.Buffer
		if err := binary.Write(&buf, binary.LittleEndian, &wire); err != nil {
			t.Fatal(err)
		}

		ev, err := DecodeRawEvent(buf.Bytes())
		if err != nil {
			t.Fatalf("DecodeRawEvent failed: %v", err)
		}
		if ev.DstAddr != netip.MustParseAddr("127.0.0.1") {
			t.Fatalf("expected unmapped IPv4 127.0.0.1, got %v", ev.DstAddr)
		}
		if ev.Direction != DirRX {
			t.Fatalf("expected RX, got %v", ev.Direction)
		}
	})
}

func TestDecodeRawEventClampsPayloadLen(t *testing.T) {
	var wire dbtapDbEvent
	wire.PayloadLen = 9999 // malformed oversized length must not panic
	var buf bytes.Buffer
	if err := binary.Write(&buf, binary.LittleEndian, &wire); err != nil {
		t.Fatal(err)
	}
	ev, err := DecodeRawEvent(buf.Bytes())
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(ev.Payload) != MaxPayload {
		t.Fatalf("expected payload clamped to %d, got %d", MaxPayload, len(ev.Payload))
	}
}
