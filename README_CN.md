# ebpf-dbtop

[English](./README.md) | 简体中文

[![CI](https://github.com/strings77wzq/ebpf-dbtop/actions/workflows/ci.yml/badge.svg)](https://github.com/strings77wzq/ebpf-dbtop/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/strings77wzq/ebpf-dbtop)](https://github.com/strings77wzq/ebpf-dbtop/releases/latest)
[![Go](https://img.shields.io/badge/Go-1.25+-00ADD8?logo=go&logoColor=white)](https://go.dev/)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](./LICENSE)

**零侵入的 MySQL / PostgreSQL 实时终端 `htop`** —— 一个约 **8.1 MB** 的 Go + CO-RE eBPF 单二进制，无需数据库账号密码、无需代理 Sidecar、无需改业务代码，即可将线上实时 SQL 的 QPS、P50/P99 延迟、错误码与 N+1 突发风暴精准归因到 **宿主机 PID 与 Docker 容器名**。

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

## 为什么做 `ebpf-dbtop`？

数据库 CPU 飙高或连接池打满时，前 30 秒排障往往卡在工具断层里：

| 方案 | 归因到 PID / 容器 | 零库端开销 / 免密码 | 实时 SQL P99 + 错误 + N+1 | 部署成本 |
| :--- | :---: | :---: | :---: | :--- |
| `slow_query_log` / `pg_stat_statements` | 否 | 否（拖慢库端） | 无法按调用方 PID 抓 N+1 | 需连库与权限配置 |
| 直连型数据库 TUI（`dbtop` / `dolphie` / `mytop`） | 否（仅库侧视角） | 否（需账密 / 本地 socket 认证） | 无法归因到发起方 PID / 容器 | 单二进制，但强依赖数据库直连 |
| `tcpdump` / `tshark` | 否 | 是 | 需离线手动解析 | 抓包文件极大 |
| 常驻可观测栈（`OTel OBI` / `Datadog` / `Pixie`） | 是 | 部分 | 是 | 需部署 Collector 与后端采集栈 |
| **`ebpf-dbtop`** | **是（PID + 容器名）** | **是（内核只读旁路）** | **是（实时 TUI + `--json`）** | **单个 ~8MB 二进制，30 秒单机急救** |

---

## 30 秒快速上手

### 运行要求
- Linux 内核 **>= 5.8** 且开启 BTF（存在 `/sys/kernel/btf/vmlinux`）
- 运行时具备 `CAP_BPF` / `root` 权限
- **目标机无需安装** `clang`、LLVM 或内核头文件（CO-RE 字节码已内嵌在单二进制中）

### 方式 1：下载预编译单二进制（`linux/amd64`）

```bash
curl -sSfL https://github.com/strings77wzq/ebpf-dbtop/releases/latest/download/ebpf-dbtop_linux_amd64.tar.gz \
  | tar -xz
sudo ./ebpf-dbtop
```

### 方式 2：从源码构建

```bash
git clone https://github.com/strings77wzq/ebpf-dbtop.git
cd ebpf-dbtop
go build -o ebpf-dbtop ./cmd/ebpf-dbtop   # 复用仓库内置 CO-RE 字节码，无需本机 clang
sudo ./ebpf-dbtop
```

> 如需针对本机 BTF 从零重编译 `bpf/dbtap.c`（需 `clang`、`llvm`、`libbpf-dev`、`bpftool`），运行 `make verify`。

### 常用命令

```bash
# 默认交互式 htop 界面，监听 3306 / 5432
sudo ./ebpf-dbtop

# 监听自定义/映射端口（非标端口自动探测 MySQL/PG 协议）
sudo ./ebpf-dbtop --ports 3306,5432,15432

# 脚本与 Coding Agent 排障 JSON 输出（stdout 纯 JSON，stderr 状态行）
sudo ./ebpf-dbtop --json --sort qps --duration 10s | jq '.rows[:5]'

# 原始抓包帧调试模式
sudo ./ebpf-dbtop --raw --ports 5432 --duration 5s
```

### 本地一键体验（真实 Docker MySQL 8.0 + PostgreSQL 16 流量）

```bash
# 终端 1：拉起临时 MySQL 8.0 + PG 16 容器并持续制造慢查询、报错与 N+1 突发
./scripts/demo-traffic.sh

# 终端 2：启动 ebpf-dbtop 实时观测
sudo ./ebpf-dbtop
```

---

## 架构设计：极薄内核字节探针 + 纯 Go DB-Proxy 解析引擎

```mermaid
flowchart LR
    K["内核态<br/>bpf/dbtap.c (339 行 C)<br/>kprobe/tcp_sendmsg<br/>kprobe+kretprobe/tcp_recvmsg<br/>客户端 dport 过滤 + 512B RingBuf"]
    -->|"零拷贝 RingBuf"| P["internal/probe<br/>CO-RE 装载 + EventSource"]
    -->|"protocol.Packet"| D["internal/protocol<br/>纯 Go MySQL & PG v3<br/>512B 帧头状态机"]
    -->|"QuerySample"| A["internal/aggregator<br/>PII 脱敏归一化<br/>滑动窗口 P99/QPS/N+1"]
    -->|"不可变 Snapshot"| U["internal/ui / --json<br/>bubbletea TUI 或 JSON"]
    M["internal/procmeta<br/>/proc/pid + Docker Unix Socket"] -.->|"容器名归因"| A
```

### 3 个真实踩坑沉淀下来的工程决策

1. **Linux 6.4+ `ITER_UBUF` 与 `tcp_recvmsg` 入口暂存缓冲区地址**
   - Linux 6.4–6.18 下 Go `net.Conn` 默认走 `ITER_UBUF`（而非 `ITER_IOVEC`），且内核 `skb_copy_datagram_iter()` 会在 `tcp_recvmsg` 执行中原地推进 `msg_iter.iov_offset`。
   - 探针必须在 `kprobe/tcp_recvmsg` **入口**解析并暂存 `user_buf` 到线程级 HashMap，在 `kretprobe/tcp_recvmsg` 拿到真实返回长度 `ret` 后再拷贝 `min(ret, 512)` 字节。
2. **CO-RE 遍历 `struct pid.numbers[]` 实现跨 PID Namespace 精准归因**
   - `bpf_get_current_pid_tgid()` 永远返回 root PID namespace 的 PID（在 WSL2 `systemd` 或容器化部署中会导致 `/proc/<pid>/cgroup` 读不到）；而 `bpf_get_ns_current_pid_tgid()` 对嵌套子容器会返回 `-EINVAL`。
   - 启动时把自身 `/proc/self/ns/pid` inode 写入 BPF map，内核态通过 `bpf_core_field_offset(struct pid, numbers)` 遍历 `numbers[0..3]`，在裸机、WSL2 与嵌套容器下都能准确产出匹配 `/proc` 的 PID。
3. **512B 帧头 TTFB 状态机（不做无意义的整包流重组）**
   - 对 512B 截断切片强行做多 MB TCP 流重组极易脱同步。改为客户端 `DIR_TX` 登记在途请求（支持 MySQL `COM_QUERY` / `PREPARE`+`EXECUTE`、PG 简单查询 `'Q'` 与单包 Pipeline `'P'/'B'/'E'/'S'`），`DIR_RX` 命中响应首包/错误帧即结算 TTFB RTT 并跳过大结果集后续分片。

---

## 实测数据与验证门禁

### 纯 Go 核心引擎微基准（`Intel Core Ultra 7 255H`，`go test -bench=. -benchmem`）

| 基准项 | 吞吐 / 延迟 | 内存分配 |
| :--- | :---: | :---: |
| `BenchmarkTrackerMySQLQuery`（TX + RX RTT 配对） | **197 ns/op**（~500 万 qps/核） | `208 B/op`, `3 allocs/op` |
| `BenchmarkTrackerPostgresPipeline`（`P+B+E+S` -> `C+Z`） | **199 ns/op**（~500 万 qps/核） | `192 B/op`, `3 allocs/op` |
| `BenchmarkNormalizeSQL`（无重型 Parser 脱敏扫描） | **3.43 µs/op**（~29 万 sql/s） | `545 B/op`, `7 allocs/op` |
| `BenchmarkStoreRecord`（归一化 + 滑动窗口入库） | **2.54 µs/op**（~39 万 ops/s） | `510 B/op`, `7 allocs/op` |

### 真实内核 + Docker E2E 验证

已在 **Linux `6.18.58.1`（开启 BTF）** 与真实 **MySQL 8.0.46** / **PostgreSQL 16.16** 容器上通过完整端到端门禁（`./scripts/run-e2e.sh`）：
- `63/63` 条真实驱动查询精确归因到压测子进程 PID，`dropped_events = 0`；
- 慢查询（`SLEEP(0.05)` / `pg_sleep(0.05)`）实测 `p99_ms = 51.06ms`（MySQL）与 `51.40ms`（PG）；
- Prepared Statement、报错码（`MySQL:1146` / `PG:42P01`）与 N+1 突发（`25/s`）全部命中；
- `SIGINT` 优雅卸载退出耗时 `331ms`，退出码 `0`，内核零残留钩子。

```bash
make verify              # bpf2go 编译 + DAG 架构检查 + gofmt + go vet + go test -race + E2E 编译
./scripts/run-e2e.sh     # 真实 Linux 内核 + Docker MySQL 8.0 / PG 16 E2E 门禁
```

---

## 当前边界（v0.1 诚实说明）

- **暂仅支持明文 MySQL / PostgreSQL**：TLS 加密流量（OpenSSL / Go `crypto/tls` uprobe 零侵入解密）属于下一阶段核心攻坚项；当前遇到加密连接会在 `TLS/Skip` 中如实计数，绝不输出乱码 SQL。
- **单次系统调用前 512B 采样**：超过 ~500 字节的超长 SQL 在指纹中会被安全截断。
- **仅客户端侧 `dport` 过滤**：适用于运行在应用/容器所在宿主机上观测出向数据库连接。
- **架构**：当前仓库预置 `linux/amd64` CO-RE 字节码。

---

## License

[MIT](./LICENSE)
