package app

import (
	"bytes"
	"context"
	"encoding/json"
	"net/netip"
	"strings"
	"testing"

	"github.com/strings77wzq/ebpf-dbtop/internal/probe"
)

type fakeSource struct {
	events []probe.Event
}

func (f *fakeSource) Events(_ context.Context) (<-chan probe.Event, <-chan error) {
	evCh := make(chan probe.Event, len(f.events))
	errCh := make(chan error, 1)
	for _, e := range f.events {
		evCh <- e
	}
	close(evCh)
	close(errCh)
	return evCh, errCh
}

func (f *fakeSource) DroppedEvents() uint64 { return 0 }
func (f *fakeSource) Close() error          { return nil }

func TestRunRawTapJSONOutput(t *testing.T) {
	src := &fakeSource{
		events: []probe.Event{
			{
				TimestampNS: 100,
				PID:         4242,
				CgroupID:    7,
				Comm:        "psql",
				SrcAddr:     netip.MustParseAddr("127.0.0.1"),
				SrcPort:     50000,
				DstAddr:     netip.MustParseAddr("127.0.0.1"),
				DstPort:     5432,
				Direction:   probe.DirTX,
				OrigLen:     14,
				Payload:     []byte("Q\x00\x00\x00\x0dSELECT 1;\x00"),
			},
		},
	}

	var buf bytes.Buffer
	count, err := RunRawTap(context.Background(), src, Config{JSONOut: true}, &buf)
	if err != nil {
		t.Fatalf("RunRawTap failed: %v", err)
	}
	if count != 1 {
		t.Fatalf("expected 1 event, got %d", count)
	}

	var decoded map[string]any
	if err := json.Unmarshal([]byte(strings.TrimSpace(buf.String())), &decoded); err != nil {
		t.Fatalf("invalid JSON line: %v\n%s", err, buf.String())
	}
	if decoded["comm"] != "psql" || decoded["dir"] != "TX" {
		t.Fatalf("unexpected decoded output: %+v", decoded)
	}
	if ascii, _ := decoded["ascii"].(string); !strings.Contains(ascii, "SELECT 1;") {
		t.Fatalf("expected SELECT 1; in ascii preview, got %q", ascii)
	}
}
