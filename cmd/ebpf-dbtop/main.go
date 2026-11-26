package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/strings77wzq/ebpf-dbtop/internal/app"
)

const version = "0.1.0-dev"

func main() {
	portsFlag := flag.String("ports", "3306,5432", "comma-separated target DB ports to monitor (client-side dport)")
	durationFlag := flag.Duration("duration", 0, "optional run duration before clean exit (e.g. 10s; 0 = until Ctrl+C)")
	windowFlag := flag.Duration("window", 60*time.Second, "sliding aggregation window")
	intervalFlag := flag.Duration("interval", 500*time.Millisecond, "TUI refresh interval")
	sortFlag := flag.String("sort", "p99", "initial sort order: p99, qps, errors, count")
	dockerSockFlag := flag.String("docker-sock", "/var/run/docker.sock", "Docker Unix socket path for container name attribution")
	jsonFlag := flag.Bool("json", false, "output aggregated JSON summary instead of TUI")
	rawFlag := flag.Bool("raw", false, "output raw captured TCP frames (Phase 2 debug mode)")
	showVersion := flag.Bool("version", false, "print version and exit")
	flag.Parse()

	if *showVersion {
		fmt.Printf("ebpf-dbtop %s\n", version)
		return
	}

	ports, err := parsePorts(*portsFlag)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	err = app.RunLive(ctx, app.Config{
		Version:    version,
		Ports:      ports,
		Duration:   *durationFlag,
		Window:     *windowFlag,
		Interval:   *intervalFlag,
		SortBy:     *sortFlag,
		DockerSock: *dockerSockFlag,
		JSONOut:    *jsonFlag,
		RawMode:    *rawFlag,
	}, os.Stdout, os.Stderr)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
}

func parsePorts(raw string) ([]uint16, error) {
	parts := strings.Split(raw, ",")
	ports := make([]uint16, 0, len(parts))
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		n, err := strconv.Atoi(p)
		if err != nil || n <= 0 || n > 65535 {
			return nil, fmt.Errorf("invalid port %q", p)
		}
		ports = append(ports, uint16(n))
	}
	if len(ports) == 0 {
		return nil, fmt.Errorf("no valid ports specified in %q", raw)
	}
	return ports, nil
}
