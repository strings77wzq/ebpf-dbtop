package probe

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"net/netip"
)

const MaxPayload = 512

// Direction indicates traffic flow relative to the client application socket.
type Direction uint8

const (
	DirTX Direction = 0 // Client -> DB (request)
	DirRX Direction = 1 // DB -> Client (response)
)

func (d Direction) String() string {
	switch d {
	case DirTX:
		return "TX"
	case DirRX:
		return "RX"
	default:
		return fmt.Sprintf("DIR(%d)", uint8(d))
	}
}

// Event is a decoded, immutable TCP payload sample captured from the kernel RingBuffer.
type Event struct {
	TimestampNS uint64     `json:"timestamp_ns"`
	CgroupID    uint64     `json:"cgroup_id"`
	PID         uint32     `json:"pid"`
	TID         uint32     `json:"tid"`
	Comm        string     `json:"comm"`
	SrcAddr     netip.Addr `json:"src_addr"`
	SrcPort     uint16     `json:"src_port"`
	DstAddr     netip.Addr `json:"dst_addr"`
	DstPort     uint16     `json:"dst_port"`
	Direction   Direction  `json:"direction"`
	OrigLen     uint32     `json:"orig_len"`
	Payload     []byte     `json:"payload"`
}

// EventSource decouples kernel eBPF RingBuffer capture from downstream Go protocol decoding.
type EventSource interface {
	Events(ctx context.Context) (<-chan Event, <-chan error)
	DroppedEvents() uint64
	Close() error
}

// DecodeRawEvent parses a raw little-endian dbtapDbEvent RingBuf record into an Event.
func DecodeRawEvent(raw []byte) (Event, error) {
	var wire dbtapDbEvent
	if err := binary.Read(bytes.NewReader(raw), binary.LittleEndian, &wire); err != nil {
		return Event{}, fmt.Errorf("decode db_event (%d bytes): %w", len(raw), err)
	}
	return fromWireEvent(&wire), nil
}

func fromWireEvent(w *dbtapDbEvent) Event {
	plen := int(w.PayloadLen)
	if plen > len(w.Payload) {
		plen = len(w.Payload)
	}
	payload := make([]byte, plen)
	copy(payload, w.Payload[:plen])

	return Event{
		TimestampNS: w.TimestampNs,
		CgroupID:    w.CgroupId,
		PID:         w.Pid,
		TID:         w.Tid,
		Comm:        trimNullString(w.Comm[:]),
		SrcAddr:     decodeAddr(w.IpFamily, w.Saddr),
		SrcPort:     w.Sport,
		DstAddr:     decodeAddr(w.IpFamily, w.Daddr),
		DstPort:     w.Dport,
		Direction:   Direction(w.Direction),
		OrigLen:     w.OrigLen,
		Payload:     payload,
	}
}

func trimNullString(b []byte) string {
	if idx := bytes.IndexByte(b, 0); idx >= 0 {
		return string(b[:idx])
	}
	return string(b)
}

func decodeAddr(family uint8, raw [16]uint8) netip.Addr {
	switch family {
	case 4:
		var a [4]byte
		copy(a[:], raw[:4])
		return netip.AddrFrom4(a)
	case 6:
		return netip.AddrFrom16(raw).Unmap()
	default:
		return netip.Addr{}
	}
}
