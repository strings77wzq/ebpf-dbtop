package app

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/strings77wzq/ebpf-dbtop/internal/probe"
)

// Config controls the ebpf-dbtop runtime lifecycle.
type Config struct {
	Ports    []uint16
	Duration time.Duration
	JSONOut  bool
}

// Summary holds honest post-run capture counters.
type Summary struct {
	Captured uint64
	Dropped  uint64
}

// RunKernelRawTap attaches the live CO-RE eBPF kernel probe, streams raw events,
// and detaches cleanly on context cancellation.
func RunKernelRawTap(ctx context.Context, cfg Config, out io.Writer, statusOut io.Writer, version string) (Summary, error) {
	src, err := probe.NewKernelSource(cfg.Ports)
	if err != nil {
		return Summary{}, err
	}
	defer func() {
		if cerr := src.Close(); cerr != nil && statusOut != nil {
			fmt.Fprintf(statusOut, "warn: close probe: %v\n", cerr)
		}
	}()

	if !cfg.JSONOut && statusOut != nil {
		fmt.Fprintf(statusOut, "ebpf-dbtop %s attached (kprobe tcp_sendmsg/tcp_recvmsg, ports=%v). Press Ctrl+C to stop.\n", version, cfg.Ports)
	}

	count, err := RunRawTap(ctx, src, cfg, out)
	return Summary{
		Captured: count,
		Dropped:  src.DroppedEvents(),
	}, err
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
