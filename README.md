# ebpf-dbtop

> Zero-instrumentation `htop` for MySQL & PostgreSQL — a single Go binary powered by eBPF CO-RE to attribute live SQL QPS, P99 latency, errors, and N+1 bursts to the exact PID and container.

**Status**: `v0.1` in active design & development (see [docs/design.md](./docs/design.md)).

## Architecture (At a Glance)

- **Kernel Tap (`bpf/dbtap.c`, ~150 lines C)**: Minimal CO-RE eBPF `kprobe/tcp_sendmsg` + `tcp_recvmsg` byte tap filtering DB ports and streaming raw frames via `BPF_MAP_TYPE_RINGBUF`. No SQL parsing in kernel space.
- **Go DB-Proxy Engine (`internal/protocol`, `internal/aggregator`)**: Pure-Go MySQL & PostgreSQL v3 wire-protocol state machines, request/response RTT pairing, PII-safe SQL fingerprinting, and sliding-window QPS/P99/error/N+1 detection.
- **Container Attribution (`internal/procmeta`)**: Lightweight `/proc/<pid>/cgroup` + Docker Unix socket lookup with zero heavy SDK dependencies.
- **Terminal UI (`internal/ui`)**: Real-time `htop`-style TUI + `--json` mode.

## Requirements

- Linux kernel `>= 5.8` with BTF enabled (`/sys/kernel/btf/vmlinux`)
- `CAP_BPF` / root privileges at runtime
- Development: Go `>= 1.23`, `clang`, `llvm`, `libbpf-dev`, Docker (for real MySQL/Postgres E2E)
