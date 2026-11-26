package ui

import (
	"strings"
	"testing"
)

func TestRenderFrameShowsNPlusOneErrorsAndDrops(t *testing.T) {
	frame := RenderFrame(ViewData{
		Version:       "0.1.0-dev",
		Ports:         []uint16{3306, 5432},
		WindowSeconds: 10,
		TotalQPS:      42.5,
		TotalQueries:  425,
		TotalErrors:   2,
		NPlusOneCount: 1,
		ActiveConns:   3,
		DroppedEvents: 0,
		TLSFrames:     4,
		Rows: []Row{
			{
				PID:         1234,
				Source:      "ctr:orders-api",
				Engine:      "postgres",
				QPS:         30.0,
				P50MS:       1.2,
				P99MS:       54.8,
				Count:       300,
				Errors:      0,
				NPlusOne:    true,
				Peak1sRate:  35,
				Fingerprint: "SELECT * FROM orders WHERE id = ?",
			},
			{
				PID:         5678,
				Source:      "host:worker",
				Engine:      "mysql",
				QPS:         0.2,
				P50MS:       10.0,
				P99MS:       12.0,
				Count:       2,
				Errors:      2,
				LastError:   "MySQL:1064",
				Fingerprint: "SELECT bad syntax",
			},
		},
	}, "p99", false, 120, 24)

	for _, want := range []string{
		"ebpf-dbtop 0.1.0-dev",
		"ctr:orders-api",
		"[N+1 35/s]",
		"[MySQL:1064]",
		"TLS/Skip: 4",
		"Dropped:",
	} {
		if !strings.Contains(frame, want) {
			t.Fatalf("expected rendered frame to contain %q, got:\n%s", want, frame)
		}
	}
}

func TestNormalizeSortKey(t *testing.T) {
	cases := map[string]string{
		"qps":    "qps",
		"QPS":    "qps",
		"err":    "errors",
		"errors": "errors",
		"count":  "count",
		"":       "p99",
		"other":  "p99",
	}
	for in, want := range cases {
		if got := normalizeSortKey(in); got != want {
			t.Fatalf("normalizeSortKey(%q) = %q, want %q", in, got, want)
		}
	}
}
