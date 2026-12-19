# ebpf-dbtop

English | [简体中文](./README_CN.md)

[![CI](https://github.com/strings77wzq/ebpf-dbtop/actions/workflows/ci.yml/badge.svg)](https://github.com/strings77wzq/ebpf-dbtop/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/strings77wzq/ebpf-dbtop)](https://github.com/strings77wzq/ebpf-dbtop/releases/latest)
[![Go](https://img.shields.io/badge/Go-1.25+-00ADD8?logo=go&logoColor=white)](https://go.dev/)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](./LICENSE)

**Zero-instrumentation `htop` for MySQL & PostgreSQL** — an **8.1 MiB** Go + CO-RE eBPF binary for plaintext TCP traffic. See QPS, time to first response (P50/P99), errors and possible N+1 bursts by client PID and, when available, Docker container name. No database credentials, sidecar or app changes required.

```text
ebpf-dbtop v0.1.0 [LIVE]  ports=[3306 5432]  win=60s  conns=4  sort=P99
QPS: 63.0  Total: 63  Errors: 2  N+1: 2  Dropped: 0  TLS/Skip: 0
────────────────────────────────────────────────────────────────────────────────────────────────────────
PID     SOURCE             ENGINE       QPS    P50ms    P99ms  COUNT   ERR  NORMALIZED SQL
21574   ctr:orders-api     postgres     2.0    51.15    51.40      2     0  SELECT pg_sleep(?)::text
21574   ctr:orders-api     mysql        2.0    50.95    51.06      2     0  SELECT SLEEP(?)
21574   ctr:orders-api     mysql       25.0     0.37     3.27     25     0  [N+1 25/s] SELECT id FROM (SELECT ? AS id) e2e_n1_mysql WHERE id = ?
21574   ctr:orders-api     mysql        1.0     1.63     1.63      1     1  [MySQL:1146] SELECT * FROM ebpf_dbtop_missing_table_e2e
21574   ctr:orders-api     postgres    25.0     0.32     0.62     25     0  [N+1 25/s] SELECT ? AS e2e_n1_pg WHERE ? = ?
21574   ctr:orders-api     postgres     1.0     0.49     0.49      1     1  [PG:42P01] SELECT * FROM ebpf_dbtop_missing_table_e2e

Keys: [1/p] P99  [2/r] QPS  [3/e] Errors  [4/c] Count  [Space] Pause  [q/Ctrl+C] Quit
```

---

## Why `ebpf-dbtop`?

When database CPU spikes or a connection pool saturates in production, existing tools leave a gap during the critical first 30 seconds of triage:

| Tool | PID / Container Attribution | Zero DB Overhead / No Creds | Live SQL P99 + Errors + N+1 | Deployment Footprint |
| :--- | :---: | :---: | :---: | :--- |
| `slow_query_log` / `pg_stat_statements` | No | No (DB-side overhead) | No N+1 by caller PID | Requires DB config / access |
| Direct DB TUIs (`dbtop` / `dolphie` / `mytop`) | No (DB-side view only) | No (needs DB creds / socket auth) | No caller PID/container attribution | Single binary, DB connection required |
| `tcpdump` / `tshark` | No | Yes | Manual offline parsing | Huge pcap files |
| APM / OTel eBPF stacks (`OTel OBI` / `Datadog` / `Pixie`) | Yes | Partial | Yes | Collector + telemetry backend stack |
| **`ebpf-dbtop`** | **Yes (PID + Docker name)** | **Yes (kernel read-only)** | **Yes (live TUI + `--json`)** | **1 binary (~8 MB), 30s ad-hoc triage** |

---

## Quickstart (30 Seconds)

### Requirements
- Run on the **client host** with plaintext MySQL or PostgreSQL over TCP. Unix sockets and TLS-encrypted SQL are outside v0.1.0's scope.
- Linux/amd64 with BTF (`/sys/kernel/btf/vmlinux`) and kprobes. Tested on Linux 6.18. Ring buffer support since 5.8 alone is insufficient. The probe also needs compatible `iov_iter` fields (`iter_type`, `ubuf`, `__iov`).
- Use `sudo` on the host. In our Linux 6.18 container test, tracing required both `CAP_BPF` and `CAP_PERFMON`. Host security policies may still restrict tracing.
- **No** `clang`, LLVM, or kernel headers required on the target host (CO-RE bytecode is embedded in the binary)

### Option 1: Download Prebuilt Binary (`linux/amd64`)

```bash
curl -sSfL https://github.com/strings77wzq/ebpf-dbtop/releases/latest/download/ebpf-dbtop_linux_amd64.tar.gz \
  | tar -xz
./ebpf-dbtop --version
sudo ./ebpf-dbtop
```

### Option 2: Build from Source

```bash
git clone https://github.com/strings77wzq/ebpf-dbtop.git
cd ebpf-dbtop
go build -o ebpf-dbtop ./cmd/ebpf-dbtop   # uses checked-in CO-RE bytecode (no clang needed)
sudo ./ebpf-dbtop
```

> To recompile `bpf/dbtap.c` from scratch against your host's BTF (`clang`, `llvm`, `libbpf-dev`, `bpftool`), run `make verify`.

### Common Flags

```bash
# Default interactive htop-style TUI on ports 3306 & 5432
sudo ./ebpf-dbtop

# Monitor custom/mapped DB ports (protocol auto-detected on non-standard ports)
sudo ./ebpf-dbtop --ports 3306,5432,15432

# Scriptable / coding-agent JSON triage report for 10 seconds (stdout = pure JSON, stderr = readiness status)
sudo ./ebpf-dbtop --json --duration 10s | jq '.rows[:5]'

# Raw TCP payloads may contain credentials and sensitive data. Use only with test traffic.
sudo ./ebpf-dbtop --raw --ports 5432 --duration 5s
```

### Try It Locally with Live MySQL 8.0 + PostgreSQL 16 Traffic

Use the script from the current `main` checkout on the Linux Docker host. The release archive contains only the executable. Both demo clients use plaintext TCP over isolated container loopback. No database ports are published.

```bash
# Terminal 1: spin up temporary Docker MySQL 8.0 + PG 16 and emit slow queries, errors, and N+1 bursts
./scripts/demo-traffic.sh

# Terminal 2: attach ebpf-dbtop
sudo ./ebpf-dbtop
```

Expect slow queries and intentional missing-table errors from both engines, plus N+1 flags for PostgreSQL. **MySQL 8 CLI caveat:** with `CLIENT_QUERY_ATTRIBUTES`, v0.1.0 can include protocol bytes in the SQL fingerprint and miss the N+1 flag even when it counts all 25 queries. The MySQL Go driver in the E2E test does trigger the flag. Keep TLS enabled on real services.

---

## Architecture: Dumb Kernel Tap + Smart Go DB-Proxy Engine

```mermaid
flowchart LR
    K["Kernel Space<br/>bpf/dbtap.c (339L C)<br/>kprobe/tcp_sendmsg<br/>kprobe+kretprobe/tcp_recvmsg<br/>Client dport filter + 512B RingBuf"]
    -->|"Zero-copy RingBuf"| P["internal/probe<br/>CO-RE loader + EventSource"]
    -->|"protocol.Packet"| D["internal/protocol<br/>Pure-Go MySQL & PG v3<br/>512B frame-head state machine"]
    -->|"QuerySample"| A["internal/aggregator<br/>SQL fingerprinting<br/>Sliding-window P99/QPS/N+1"]
    -->|"Immutable Snapshot"| U["internal/ui / --json<br/>bubbletea TUI or JSON"]
    M["internal/procmeta<br/>/proc/pid + Docker Unix socket"] -.->|"Container label"| A
```

### Three Real Kernel & Protocol Engineering Decisions

1. **`ITER_UBUF` + Entry-Time Buffer Capture (`bpf/dbtap.c`)**
   - On the tested 6.18 kernel, Go single-buffer socket calls use `ITER_UBUF`. Furthermore, `skb_copy_datagram_iter()` mutates `msg_iter.iov_offset` in place during `tcp_recvmsg`.
   - `ebpf-dbtop` resolves `user_buf` (`ITER_UBUF` or `ITER_IOVEC` + `iov_offset`) at `kprobe/tcp_recvmsg` **entry**, stores it in a per-thread BPF HashMap, and reads `min(ret, 512)` bytes at `kretprobe/tcp_recvmsg` exit.
2. **CO-RE PID Namespace Translation (`struct pid.numbers[]`)**
   - `bpf_get_current_pid_tgid()` always returns the root PID namespace ID, breaking `/proc/<pid>/cgroup` attribution inside WSL2 (`systemd=true`) or containerized deployments; meanwhile `bpf_get_ns_current_pid_tgid()` returns `-EINVAL` for nested child containers.
   - The probe matches the observer's `/proc/self/ns/pid` inode against `task->group_leader->thread_pid->numbers[0..3]`. If no entry matches, the fallback PID can differ from the one visible in the observer's `/proc`.
3. **512B Frame-Head TTFB State Machine (No Multi-MB Stream Reassembly)**
   - Attempting full TCP stream reassembly over 512B kernel slices desynchronizes on multi-MB `SELECT` results.
   - Instead, `ebpf-dbtop` tracks per-connection in-flight requests (`COM_QUERY`, `COM_STMT_PREPARE/EXECUTE`, PostgreSQL Simple `'Q'` and pipelined Extended `'P'/'B'/'E'/'S'` in a single write), settles TTFB RTT on the response head (`seq_id==1` for MySQL; first backend result/error frame for PG), and ignores trailing payload chunks.

---

## Verified Benchmarks & Real Kernel E2E

### Pure-Go Engine Microbenchmarks (`Intel Core Ultra 7 255H`, `go test -bench=. -benchmem`)

| Benchmark | Throughput / Latency | Memory |
| :--- | :---: | :---: |
| `BenchmarkTrackerMySQLQuery` (TX + RX RTT pairing) | **197 ns/op** (~5.0M qps/core) | `208 B/op`, `3 allocs/op` |
| `BenchmarkTrackerPostgresPipeline` (`P+B+E+S` -> `C+Z`) | **199 ns/op** (~5.0M qps/core) | `192 B/op`, `3 allocs/op` |
| `BenchmarkNormalizeSQL` (lexical scanner) | **3.43 µs/op** (~290k sql/s) | `545 B/op`, `7 allocs/op` |
| `BenchmarkStoreRecord` (normalize + sliding window) | **2.54 µs/op** (~390k ops/s) | `510 B/op`, `7 allocs/op` |

### Real Linux Kernel + Docker E2E Gate

Verified on **Linux `6.18.58.1` (BTF enabled)** against live **MySQL 8.0.46** and **PostgreSQL 16.16** containers using real `go-sql-driver/mysql` and `lib/pq` drivers (`./scripts/run-e2e.sh`):
- `63/63` queries captured with exact child PID attribution and `dropped_events = 0`
- Slow queries (`SLEEP(0.05)` / `pg_sleep(0.05)`): measured `p99_ms = 51.06ms` (MySQL) and `51.40ms` (Postgres)
- Prepared statements (`COM_STMT_PREPARE/EXECUTE` & PG Extended Query): normalized & matched `3/3` each
- Errors (`MySQL:1146` & `PG:42P01`) and N+1 bursts (`25/s >= 20/s` threshold): `100%` detected
- Graceful `SIGINT` detach & teardown: `331ms` (`exit code 0`, zero leaked kprobes)

```bash
make verify              # bpf2go CO-RE build + DAG check + gofmt + go vet + go test -race + e2e compile
./scripts/run-e2e.sh     # real Linux kernel + Docker MySQL 8.0 & PostgreSQL 16 E2E gate
```

---

## Honest Scope & v0.1 Limitations

- **Plaintext MySQL & PostgreSQL only in v0.1**: TLS-encrypted connections (OpenSSL / Go `crypto/tls` uprobes) are planned for **v0.2**. When `ebpf-dbtop` encounters TLS handshakes (`SSLRequest` / TLS ClientHello), it increments the `TLS/Skip` counter honestly instead of emitting corrupted SQL.
- **512 bytes per syscall**. Long or fragmented statements can be truncated or missed. SQL normalization is best effort. Review fingerprints before sharing.
- **Latency** measures time to the first response, including network time. P50/P99 use up to the most recent 2,048 observations per group in the window. N+1 flags repeated SELECTs for investigation.
- **Docker labels** require a visible client cgroup and access to the Docker socket for name lookup. Otherwise expect a container ID or process label.
- **Client-side `dport` filtering**: Designed to run on the host where application/container clients make outbound TCP connections to DB ports (`3306`/`5432` or custom `--ports`).
- **Architecture**: Prebuilt CO-RE bytecode targets `linux/amd64` in v0.1 (`arm64` planned next).

---

## License

[MIT](./LICENSE)
