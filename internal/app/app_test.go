package app

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"net/netip"
	"strings"
	"testing"
	"time"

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

func makeMySQLQueryPkt(sql string) []byte {
	payload := append([]byte{0x03}, []byte(sql)...)
	n := len(payload)
	pkt := make([]byte, 4+n)
	pkt[0], pkt[1], pkt[2], pkt[3] = byte(n), byte(n>>8), byte(n>>16), 0
	copy(pkt[4:], payload)
	return pkt
}

func makePGQueryFrame(sql string) []byte {
	body := append([]byte(sql), 0)
	buf := make([]byte, 5+len(body))
	buf[0] = 'Q'
	binary.BigEndian.PutUint32(buf[1:5], uint32(4+len(body)))
	copy(buf[5:], body)
	return buf
}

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
				Payload:     makePGQueryFrame("SELECT 1;"),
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
}

func TestRunPipelineEndToEndJSONReport(t *testing.T) {
	// Feed both MySQL (slow 60ms) and PostgreSQL (error 42P01) binary frames through full pipeline.
	mysqlOK := []byte{0x07, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00}
	pgErrBody := []byte("SERROR\x00C42P01\x00Mmissing table\x00\x00")
	pgErrFrame := make([]byte, 5+len(pgErrBody))
	pgErrFrame[0] = 'E'
	binary.BigEndian.PutUint32(pgErrFrame[1:5], uint32(4+len(pgErrBody)))
	copy(pgErrFrame[5:], pgErrBody)

	src := &fakeSource{
		events: []probe.Event{
			{
				TimestampNS: 10_000_000,
				PID:         1111,
				CgroupID:    1,
				Comm:        "api",
				SrcAddr:     netip.MustParseAddr("127.0.0.1"),
				SrcPort:     41000,
				DstAddr:     netip.MustParseAddr("127.0.0.1"),
				DstPort:     3306,
				Direction:   probe.DirTX,
				Payload:     makeMySQLQueryPkt("SELECT * FROM orders WHERE user_id = 999"),
			},
			{
				TimestampNS: 70_000_000, // 60ms latency
				PID:         1111,
				CgroupID:    1,
				Comm:        "api",
				SrcAddr:     netip.MustParseAddr("127.0.0.1"),
				SrcPort:     41000,
				DstAddr:     netip.MustParseAddr("127.0.0.1"),
				DstPort:     3306,
				Direction:   probe.DirRX,
				Payload:     mysqlOK,
			},
			{
				TimestampNS: 80_000_000,
				PID:         2222,
				CgroupID:    2,
				Comm:        "worker",
				SrcAddr:     netip.MustParseAddr("127.0.0.1"),
				SrcPort:     42000,
				DstAddr:     netip.MustParseAddr("127.0.0.1"),
				DstPort:     5432,
				Direction:   probe.DirTX,
				Payload:     makePGQueryFrame("SELECT * FROM missing_tbl WHERE id = 7"),
			},
			{
				TimestampNS: 85_000_000, // 5ms error
				PID:         2222,
				CgroupID:    2,
				Comm:        "worker",
				SrcAddr:     netip.MustParseAddr("127.0.0.1"),
				SrcPort:     42000,
				DstAddr:     netip.MustParseAddr("127.0.0.1"),
				DstPort:     5432,
				Direction:   probe.DirRX,
				Payload:     pgErrFrame,
			},
		},
	}

	var out bytes.Buffer
	err := RunPipeline(context.Background(), src, Config{
		Version: "0.1.0-test",
		Ports:   []uint16{3306, 5432},
		Window:  60 * time.Second,
		SortBy:  "p99",
		JSONOut: true,
	}, &out)
	if err != nil {
		t.Fatalf("RunPipeline failed: %v", err)
	}

	var rep Report
	if err := json.Unmarshal(out.Bytes(), &rep); err != nil {
		t.Fatalf("unmarshal report: %v\n%s", err, out.String())
	}
	if rep.TotalQueries != 2 || rep.TotalErrors != 1 || len(rep.Rows) != 2 {
		t.Fatalf("unexpected report totals: %+v", rep)
	}
	// Sorted by P99 desc: MySQL 60ms first, Postgres 5ms error second.
	if rep.Rows[0].Engine != "mysql" || rep.Rows[0].P99MS != 60 || rep.Rows[0].Fingerprint != "SELECT * FROM orders WHERE user_id = ?" {
		t.Fatalf("unexpected row[0]: %+v", rep.Rows[0])
	}
	if rep.Rows[1].Engine != "postgres" || rep.Rows[1].Errors != 1 || rep.Rows[1].LastError != "PG:42P01" {
		t.Fatalf("unexpected row[1]: %+v", rep.Rows[1])
	}
}

func TestRunPipelineMySQL8QueryAttributesNPlusOne(t *testing.T) {
	mysqlOK := []byte{0x07, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00}

	var events []probe.Event
	// Simulate MySQL 8 HandshakeResponse41 with CLIENT_QUERY_ATTRIBUTES (1<<27).
	hsBody := make([]byte, 38)
	binary.LittleEndian.PutUint32(hsBody[0:4], 0x08000000)
	hsPkt := make([]byte, 4+len(hsBody))
	hsPkt[0], hsPkt[1], hsPkt[2], hsPkt[3] = byte(len(hsBody)), 0, 0, 1
	copy(hsPkt[4:], hsBody)
	events = append(events, probe.Event{
		TimestampNS: 1_000_000,
		PID:         3333,
		CgroupID:    3,
		Comm:        "mysql",
		SrcAddr:     netip.MustParseAddr("127.0.0.1"),
		SrcPort:     43000,
		DstAddr:     netip.MustParseAddr("127.0.0.1"),
		DstPort:     3306,
		Direction:   probe.DirTX,
		OrigLen:     uint32(len(hsPkt)),
		Payload:     hsPkt,
	})

	for i := 1; i <= 25; i++ {
		sql := "SELECT id FROM (SELECT 1 AS id) demo_n1 WHERE id = 1"
		payload := append([]byte{0x03, 0x00, 0x01}, []byte(sql)...)
		n := len(payload)
		pkt := make([]byte, 4+n)
		pkt[0], pkt[1], pkt[2], pkt[3] = byte(n), byte(n>>8), byte(n>>16), 0
		copy(pkt[4:], payload)

		baseTS := uint64(10_000_000 + i*1_000_000)
		events = append(events,
			probe.Event{
				TimestampNS: baseTS,
				PID:         3333,
				CgroupID:    3,
				Comm:        "mysql",
				SrcAddr:     netip.MustParseAddr("127.0.0.1"),
				SrcPort:     43000,
				DstAddr:     netip.MustParseAddr("127.0.0.1"),
				DstPort:     3306,
				Direction:   probe.DirTX,
				OrigLen:     uint32(len(pkt)),
				Payload:     pkt,
			},
			probe.Event{
				TimestampNS: baseTS + 400_000,
				PID:         3333,
				CgroupID:    3,
				Comm:        "mysql",
				SrcAddr:     netip.MustParseAddr("127.0.0.1"),
				SrcPort:     43000,
				DstAddr:     netip.MustParseAddr("127.0.0.1"),
				DstPort:     3306,
				Direction:   probe.DirRX,
				OrigLen:     uint32(len(mysqlOK)),
				Payload:     mysqlOK,
			},
		)
	}

	var out bytes.Buffer
	err := RunPipeline(context.Background(), &fakeSource{events: events}, Config{
		Version: "0.1.1-test",
		Ports:   []uint16{3306, 5432},
		Window:  60 * time.Second,
		SortBy:  "qps",
		JSONOut: true,
	}, &out)
	if err != nil {
		t.Fatalf("RunPipeline failed: %v", err)
	}

	var rep Report
	if err := json.Unmarshal(out.Bytes(), &rep); err != nil {
		t.Fatalf("unmarshal report: %v\n%s", err, out.String())
	}
	if rep.TotalQueries != 25 || rep.NPlusOneCount != 1 || len(rep.Rows) != 1 {
		t.Fatalf("expected 25 queries & N+1=1, got %+v", rep)
	}
	row := rep.Rows[0]
	if !row.NPlusOne || row.Peak1sRate < 20 || !strings.HasPrefix(row.Fingerprint, "SELECT ") {
		t.Fatalf("expected clean SELECT N+1 row, got %+v", row)
	}
}
