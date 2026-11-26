package app

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"sync"
	"time"

	"github.com/strings77wzq/ebpf-dbtop/internal/aggregator"
	"github.com/strings77wzq/ebpf-dbtop/internal/probe"
	"github.com/strings77wzq/ebpf-dbtop/internal/procmeta"
	"github.com/strings77wzq/ebpf-dbtop/internal/protocol"
	"github.com/strings77wzq/ebpf-dbtop/internal/ui"
)

// Config controls the ebpf-dbtop runtime lifecycle.
type Config struct {
	Version    string
	Ports      []uint16
	Duration   time.Duration
	Window     time.Duration
	Interval   time.Duration
	SortBy     string
	DockerSock string
	JSONOut    bool
	RawMode    bool
}

// Report is the machine-readable JSON output emitted by `--json` mode (and asserted in E2E).
type Report struct {
	Version       string           `json:"version"`
	Ports         []uint16         `json:"ports"`
	CapturedAt    time.Time        `json:"captured_at"`
	WindowSeconds float64          `json:"window_seconds"`
	TotalQueries  uint64           `json:"total_queries"`
	TotalErrors   uint64           `json:"total_errors"`
	TotalQPS      float64          `json:"total_qps"`
	NPlusOneCount int              `json:"n_plus_one_count"`
	DroppedEvents uint64           `json:"dropped_events"`
	ActiveConns   int              `json:"active_conns"`
	TLSFrames     uint64           `json:"tls_frames"`
	UnknownFrames uint64           `json:"unknown_frames"`
	Rows          []aggregator.Row `json:"rows"`
}

// RunLive attaches the live CO-RE kernel probe and executes either Raw, JSON, or Interactive TUI mode.
func RunLive(ctx context.Context, cfg Config, out io.Writer, statusOut io.Writer) error {
	src, err := probe.NewKernelSource(cfg.Ports)
	if err != nil {
		return err
	}
	defer func() {
		if cerr := src.Close(); cerr != nil && statusOut != nil {
			fmt.Fprintf(statusOut, "warn: close probe: %v\n", cerr)
		}
	}()

	if cfg.RawMode {
		if !cfg.JSONOut && statusOut != nil {
			fmt.Fprintf(statusOut, "ebpf-dbtop %s raw-tap attached (ports=%v). Press Ctrl+C to stop.\n", cfg.Version, cfg.Ports)
		}
		count, err := RunRawTap(ctx, src, cfg, out)
		if err != nil {
			return err
		}
		if !cfg.JSONOut && statusOut != nil {
			fmt.Fprintf(statusOut, "\nStopped cleanly: captured=%d dropped=%d\n", count, src.DroppedEvents())
		}
		return nil
	}

	if cfg.JSONOut && statusOut != nil {
		fmt.Fprintf(statusOut, "ebpf-dbtop %s attached (ports=%v)\n", cfg.Version, cfg.Ports)
	}

	return RunPipeline(ctx, src, cfg, out)
}

// RunPipeline wires EventSource -> protocol.Tracker -> procmeta.Resolver -> aggregator.Store -> JSON/TUI.
// Decoupled from KernelSource so full end-to-end pipelines run cleanly under `go test -race` without root.
func RunPipeline(ctx context.Context, src probe.EventSource, cfg Config, out io.Writer) error {
	if cfg.Duration > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, cfg.Duration)
		defer cancel()
	}

	tracker := protocol.NewTracker(4096)
	resolver := procmeta.NewResolver(cfg.DockerSock)
	store := aggregator.NewStore(cfg.Window)

	var protoMu sync.RWMutex
	var lastProtoStats protocol.Stats

	evCh, errCh := src.Events(ctx)
	doneCh := make(chan error, 1)

	go func() {
		for {
			select {
			case ev, ok := <-evCh:
				if !ok {
					doneCh <- nil
					return
				}
				pkt := protocol.Packet{
					TimestampNS: ev.TimestampNS,
					CgroupID:    ev.CgroupID,
					PID:         ev.PID,
					Comm:        ev.Comm,
					SrcAddr:     ev.SrcAddr,
					SrcPort:     ev.SrcPort,
					DstAddr:     ev.DstAddr,
					DstPort:     ev.DstPort,
					IsTX:        ev.Direction == probe.DirTX,
					OrigLen:     ev.OrigLen,
					Payload:     ev.Payload,
				}
				samples := tracker.Feed(pkt)
				protoMu.Lock()
				lastProtoStats = tracker.Stats()
				protoMu.Unlock()

				for _, s := range samples {
					info := resolver.Resolve(s.PID, s.Comm)
					store.Record(aggregator.Observation{
						At:        time.Now(),
						PID:       s.PID,
						CgroupID:  s.CgroupID,
						Source:    info.Label,
						Engine:    string(s.Engine),
						RawSQL:    s.RawSQL,
						LatencyNS: s.LatencyNS,
						ErrorCode: s.ErrorCode,
					})
				}

			case err, ok := <-errCh:
				if ok && err != nil {
					doneCh <- err
					return
				}
			}
		}
	}()

	buildReport := func(sortBy string) Report {
		snap := store.Snapshot(time.Now(), parseSortBy(sortBy))
		protoMu.RLock()
		pStats := lastProtoStats
		protoMu.RUnlock()

		return Report{
			Version:       cfg.Version,
			Ports:         cfg.Ports,
			CapturedAt:    snap.CapturedAt,
			WindowSeconds: snap.WindowSeconds,
			TotalQueries:  snap.TotalQueries,
			TotalErrors:   snap.TotalErrors,
			TotalQPS:      snap.TotalQPS,
			NPlusOneCount: snap.NPlusOneCount,
			DroppedEvents: src.DroppedEvents(),
			ActiveConns:   pStats.ActiveConns,
			TLSFrames:     pStats.TLSFrames,
			UnknownFrames: pStats.UnknownFrames,
			Rows:          snap.Rows,
		}
	}

	if cfg.JSONOut {
		// Wait for event stream to drain (via --duration or SIGINT) then emit one deterministic JSON report.
		streamErr := <-doneCh
		if streamErr != nil {
			return streamErr
		}
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		return enc.Encode(buildReport(cfg.SortBy))
	}

	// Interactive TUI mode.
	uiCtx, uiCancel := context.WithCancel(ctx)
	defer uiCancel()

	uiErr := ui.Run(uiCtx, cfg.Interval, cfg.SortBy, func(sortBy string) ui.ViewData {
		rep := buildReport(sortBy)
		rows := make([]ui.Row, 0, len(rep.Rows))
		for _, r := range rep.Rows {
			rows = append(rows, ui.Row{
				PID:         r.PID,
				Source:      r.Source,
				Engine:      r.Engine,
				QPS:         r.QPS,
				P50MS:       r.P50MS,
				P99MS:       r.P99MS,
				Count:       r.Count,
				Errors:      r.Errors,
				LastError:   r.LastError,
				NPlusOne:    r.NPlusOne,
				Peak1sRate:  r.Peak1sRate,
				Fingerprint: r.Fingerprint,
			})
		}
		return ui.ViewData{
			Version:       rep.Version,
			Ports:         rep.Ports,
			WindowSeconds: rep.WindowSeconds,
			TotalQPS:      rep.TotalQPS,
			TotalQueries:  rep.TotalQueries,
			TotalErrors:   rep.TotalErrors,
			NPlusOneCount: rep.NPlusOneCount,
			ActiveConns:   rep.ActiveConns,
			DroppedEvents: rep.DroppedEvents,
			TLSFrames:     rep.TLSFrames,
			Rows:          rows,
		}
	})

	// Trigger source teardown and drain consumer goroutine cleanly.
	uiCancel()
	_ = src.Close()
	<-doneCh
	return uiErr
}

// RunRawTap runs the Phase 2 raw byte-tap verification pipeline using any EventSource.
func RunRawTap(ctx context.Context, src probe.EventSource, cfg Config, out io.Writer) (uint64, error) {
	if cfg.Duration > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, cfg.Duration)
		defer cancel()
	}

	evCh, errCh := src.Events(ctx)
	var count uint64
	enc := json.NewEncoder(out)

	for {
		select {
		case ev, ok := <-evCh:
			if !ok {
				return count, nil
			}
			count++
			if cfg.JSONOut {
				rec := map[string]any{
					"timestamp_ns": ev.TimestampNS,
					"pid":          ev.PID,
					"cgroup_id":    ev.CgroupID,
					"comm":         ev.Comm,
					"src":          fmt.Sprintf("%s:%d", ev.SrcAddr, ev.SrcPort),
					"dst":          fmt.Sprintf("%s:%d", ev.DstAddr, ev.DstPort),
					"dir":          ev.Direction.String(),
					"orig_len":     ev.OrigLen,
					"captured_len": len(ev.Payload),
					"ascii":        printableASCII(ev.Payload),
					"hex":          hex.EncodeToString(ev.Payload),
				}
				if err := enc.Encode(rec); err != nil {
					return count, err
				}
			} else {
				fmt.Fprintf(out, "[%s] pid=%d comm=%-12s cg=%d %s:%d -> %s:%d len=%d/%d preview=%q\n",
					ev.Direction,
					ev.PID,
					ev.Comm,
					ev.CgroupID,
					ev.SrcAddr,
					ev.SrcPort,
					ev.DstAddr,
					ev.DstPort,
					len(ev.Payload),
					ev.OrigLen,
					printableASCII(ev.Payload),
				)
			}
		case err, ok := <-errCh:
			if ok && err != nil {
				return count, err
			}
		}
	}
}

func parseSortBy(s string) aggregator.SortBy {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "qps":
		return aggregator.SortByQPS
	case "errors", "err":
		return aggregator.SortByErrors
	case "count":
		return aggregator.SortByCount
	default:
		return aggregator.SortByP99
	}
}

func printableASCII(b []byte) string {
	limit := len(b)
	if limit > 96 {
		limit = 96
	}
	var sb strings.Builder
	sb.Grow(limit)
	for _, c := range b[:limit] {
		if c >= 32 && c <= 126 {
			sb.WriteByte(c)
		} else {
			sb.WriteByte('.')
		}
	}
	return sb.String()
}
