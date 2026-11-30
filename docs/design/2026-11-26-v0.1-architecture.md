# `ebpf-dbtop` 技术设计稿（v0.1）

> 状态：`v0.1 已评审拍板（2026-11-26）` | 14 天冻结锁：`2026-11-26 ~ 2026-12-09`
> 核心原则：**Dumb Kernel Tap（~150 行极简 eBPF 字节探针） + Smart Go DB-Proxy Engine（~90% 纯 Go 线协议解析与 SQL 诊断）** —— 最大化发挥 **RDS + 数据库中间件 Proxy** 主场优势，同时把内核态复杂度压到最低。

---

## 一、痛点、全局最优解与 Non-Goals

### 1. 锚定痛点与服务对象
- **服务对象**：Linux 后端研发、DBA、SRE（排查容器 / 微服务 / AI Agent 异常打爆 MySQL 或 PostgreSQL 的实时流量）。
- **真实痛点**：线上数据库突然 CPU 飙高或连接池被打满时：
  - 开数据库 `slow_query_log` / `pg_stat_statements` 看不到宿主机上是**哪个进程 PID / Docker 容器**发的，且高频开启拖慢库性能；
  - 用 `tcpdump` 抓包体积巨大、不带进程/容器上下文，无法直接按 SQL 模板聚合 P99 延迟和 N+1 突发风暴；
  - 装 `Coroot` / `Pixie` / `Datadog` 太重，只为了当下 30 秒排障还要部署整套可观测集群。
- **一句话价值主张**：
  *“Zero-instrumentation `htop` for MySQL & PostgreSQL — one Go binary using eBPF to attribute live SQL QPS, P99 latency, errors, and N+1 bursts to the exact PID and container.”*

### 2. 全局最优解：Dumb Kernel Tap + Smart Go DB-Proxy Engine
- **内核态 eBPF（极薄、极蠢，~150–180 行受限 C）**：**严禁在内核态做任何 SQL 或协议解析**。探针只做一件事——在 TCP 收发路径上**仅按远端目标端口 `dport`（默认 `3306`, `5432`）过滤客户端侧 Socket**（避免同宿主机/Docker 环境下把 DB 服务端回包当客户端重复抓两遍），将 `(timestamp_ns, pid, tid, cgroup_id, comm, saddr, sport, daddr, dport, direction, orig_len, payload[<=512B])` 写入 `BPF_MAP_TYPE_RINGBUF`。
- **用户态 Go（核心壁垒，~90% 代码量）**：复用数据库 Proxy 工程思路，基于 512B 帧头状态机（**不做无意义的 10MB 整包流重组**）完成 MySQL/PostgreSQL 二进制线协议解码、请求-响应首包 RTT 配对、SQL 参数脱敏归一化、进程/容器归因及实时终端 TUI 渲染。
- **单二进制零依赖交付（CO-RE）**：开发期用 `clang` + `bpf2go` 将 BPF 字节码直接编译进 Go 二进制；目标 Linux（内核 ≥5.8 且开启 BTF）下载单文件 `sudo ./ebpf-dbtop` 即跑，**无需目标机安装 clang、LLVM 或内核头文件**。

### 3. 显式 Non-Goals（v0.1 14 天范围防火墙）
- **不做**全语言 TLS/SSL `uprobe` 解密（OpenSSL / Go `crypto/tls` 留作 v0.2，v0.1 聚焦明文 MySQL/PG：覆盖本地 Docker、内网集群、预发压测与自建库；遇到加密/未知流量时明确计数展示为 `tls/unknown`，绝不静默误报）；
- **不做**数据库内部锁等待树查询（不连库、不需数据库密码，保持 100% 零侵入）；
- **不做** K8s 控制面集成、历史持久化存储、Web 后台或商业收费壳。

---

## 二、系统分层与唯一所有者（单向 DAG + 时序流）

### 1. 单向依赖 DAG（严禁循环依赖）

```mermaid
flowchart TB
    CMD["cmd/ebpf-dbtop<br/>(CLI 参数解析 + 信号优雅退出)"] --> APP["internal/app<br/>(生命周期唯一编排者)"]
    APP --> PROBE["internal/probe<br/>(cilium/ebpf 装载 + RingBuf 读取<br/>实现 EventSource 接口)"]
    APP --> PROC["internal/procmeta<br/>(/proc/pid 进程 + cgroup 容器名缓存)"]
    APP --> PROTO["internal/protocol<br/>(纯 Go MySQL/PG 线协议状态机<br/>+ 请求/响应 RTT 配对)"]
    APP --> AGG["internal/aggregator<br/>(SQL 归一化 + 滑动窗口 QPS/P99/错误/N+1)"]
    APP --> UI["internal/ui<br/>(bubbletea 实时 TUI / --json 输出)"]

    PROBE -.->|"只读 bpf2go 生成物"| BPF["bpf/dbtap.c<br/>(~150行内核 C 探针)"]
```

- **状态唯一所有者约束**：
  - `internal/probe` 是内核 `link.Link` 与 `ringbuf.Reader` 的唯一所有者，负责 `Close()` 逆序卸载全部探针，确保进程退出后零内核钩子残留；
  - `internal/protocol.Tracker` 是连接四元组状态机（在途请求时间戳、Prepared Statement ID→SQL 映射表、半包缓冲）的唯一写入点，带连接 LRU 驱逐防内存泄漏；
  - `internal/aggregator.Store` 是聚合统计快照的唯一所有者，UI 层只读不可变 `Snapshot` 渲染，消灭数据竞态（强制过 `go test -race`）。

### 2. 数据流与生命周期时序

```mermaid
sequenceDiagram
    participant App as 容器/业务进程 (MySQL/PG 客户端)
    participant Kernel as Linux 内核 (bpf/dbtap.c)
    participant Probe as internal/probe (Go)
    participant Proto as internal/protocol (DB-Proxy 解析)
    participant Agg as internal/aggregator
    participant UI as TUI / JSON

    App->>Kernel: write()/sendto() 发 SQL (tcp_sendmsg)
    Kernel->>Kernel: 端口匹配(3306/5432)? 读 ITER_UBUF/IOVEC 前512B
    Kernel-->>Probe: RingBuf Event{DIR_TX, pid, cgroup, 4-tuple, ts, bytes}
    Probe->>Proto: Feed(event) -> 解码 COM_QUERY / PG 'Q'/'P'/'E'
    Note over Proto: 记录 connKey -> InFlight{sql, startTs}

    App->>Kernel: read()/recvfrom() 收回包 (tcp_recvmsg 退出)
    Kernel-->>Probe: RingBuf Event{DIR_RX, pid, cgroup, 4-tuple, ts, bytes}
    Probe->>Proto: Feed(event) -> 识别首包/OK/ERR/ReadyForQuery
    Proto->>Agg: Emit(QuerySample{pid, cgroup, engine, sql, rttNs, err})
    Agg->>Agg: SQL 脱敏归一化 + 关联 procmeta + 更新滑动窗口 P99/QPS
    UI->>Agg: 每 500ms 拉取只读 Snapshot 刷新终端
```

---

## 三、3 个核心技术选型与 Trade-off

### 1. eBPF 钩子选型：`kprobe/tcp_sendmsg` + `kprobe/kretprobe tcp_recvmsg`（而非 `tc`/`XDP` 或 syscall tracepoint）
- **为什么不选 `tc`/`XDP`？** 网卡层丢失了 `current` 进程上下文（拿不到精准 `pid`、`comm`、`cgroup_id`），违背“按进程/容器归因”的核心卖点。
- **为什么不选 syscall `write`/`read` tracepoint？** 必须同时追踪 `socket`/`connect`/`close`/`dup2` 维护 `fd → 4-tuple` 映射表，且 Go/Java/Python 混用 `write`/`writev`/`sendto`/`sendmsg`，状态极易漂移。
- **最终方案与 Linux 6.4+ 关键避坑**：
  - 挂 `kprobe/tcp_sendmsg(sk, msg, size)` 直接拿到 `struct sock *sk`，**仅过滤远端 `dport`（客户端侧 Socket）**，一步滤掉 99.9% 非 DB 流量，且杜绝同宿主机/Docker 下抓到 `mysqld`/`postgres` 服务端重复事件；
  - 挂 `kprobe/tcp_recvmsg` **在函数入口立即解析并暂存用户态缓冲区基址 `user_buf`**（不可只存 `msg` 指针，因内核在 `tcp_recvmsg` 执行中会原地推进 `msg_iter.iov_offset` / `__iov`）与 `(sk, sport, dport, saddr, daddr)` 到 per-thread BPF HashMap；在 `kretprobe/tcp_recvmsg` 拿到真实返回值 `ret > 0` 后，直接从已保存的 `user_buf` 读出 `min(ret, 512)` 字节；
  - **Linux 6.4+ 必踩大坑预防（本机 WSL2 6.18 BTF 已实测验证）**：`enum iter_type` 中 `ITER_UBUF = 0`、`ITER_IOVEC = 1`，CO-RE 分支兼容 `ITER_UBUF`（`msg_iter.ubuf + iov_offset`）与 `ITER_IOVEC`（`msg_iter.__iov->iov_base + iov_offset`）。
- **诚实可观测性**：RingBuf 满导致内核丢事件时，用单独 `BPF_MAP_TYPE_PERCPU_ARRAY` 累加 `dropped_events`，在 TUI 顶栏明确显示丢包率，绝不静默丢数据。

### 2. MySQL / PostgreSQL 线协议用户态解码边界（纯 Go，发挥 DB-Proxy 长处）
- **512B 帧头状态机（反过度设计，永不脱同步）**：因每次系统调用只采集前 512B，大结果集（如 10MB `SELECT`）中间字节缺失，因此**不做连续字节流重组**——`DIR_TX` 解请求帧头并登记 `InFlight{sql, startTs}`，`DIR_RX` 在 `InFlight != nil` 时识别响应首包/错误帧即结算 TTFB RTT 并清空 `InFlight`，跳过后续大结果集分片。
- **MySQL 协议（端口 `3306`）**：
  - 帧头 4 字节：`payload_len (3B LE) + seq_id (1B)`；
  - 请求解码：`0x03` (`COM_QUERY`) 直接提取 SQL；`0x16` (`COM_STMT_PREPARE`) 记录待绑定的 SQL，回包 `OK` 提取 `stmt_id` 缓存；`0x17` (`COM_STMT_EXECUTE`) 用 `stmt_id` 查表还原 SQL；
  - 响应判定：校验 `seq_id == 1`，识别 `0x00` (`OK`)、`0xff` (`ERR`，提取 `error_code`) 或结果集列数首包即结算 TTFB RTT。
- **PostgreSQL v3 协议（端口 `5432`）**：
  - 帧头 5 字节：`msg_type (1B) + length (4B BE, 含自身 4B)`；
  - **Pipeline 多帧循环解码**：Go `pgx`/`lib/pq` 常把 `Parse('P') + Bind('B') + Describe('D') + Execute('E') + Sync('S')` 拼进单次 `tcp_sendmsg`，解码器在单个 `Payload` 内循环消费多帧，维护 `stmt_name -> sql`（含匿名语句 `""`）与 `portal_name -> stmt_name`；
  - 响应判定：扫描首个 `'E'` (`ErrorResponse`，提取 `SQLSTATE`) 或首个有效响应/完成帧（`'C'`/`'Z'`/`'T'`/`'D'`）结算 TTFB RTT。
- **SQL 脱敏归一化与 N+1 判定**：纯 Go 轻量词法扫描器（零重量级 SQL Parser 依赖）折叠数字、字符串与 `IN (...)` 为 `?`；N+1 突发写死确定性默认规则（同一 `(pid, cgroup_id, fingerprint)` 在 1s 滑动窗口内执行 `SELECT` ≥ 20 次即标记 `[N+1]`，v0.1 不堆多余 CLI 开关）。

### 3. 容器名归因与低侵入原则（零重型 Docker SDK）
- 通过 `/proc/<pid>/cgroup` 提取 64 位容器 ID（兼容 cgroup v1 与 cgroup v2 `docker-<id>.scope` / `cri-containerd-<id>.scope`），结果按 `(pid, start_time)` 缓存，避免高频读 `/proc`；
- 若 `/var/run/docker.sock` 可访问，用标准库 `net/http` 通过 Unix Socket 调一次 `GET /containers/<id>/json` 拿可读容器名；不可访问或非容器进程则诚实降级为 `host:<comm>`。

---

## 四、真实 E2E 验收清单（严禁假 Mock）

所有逻辑必须通过单一确定性门禁命令 `make verify`：
1. **纯 Go 单元测试 + 竞态检测（无需 root）**：
   - `go vet ./...` + `go test -race ./...` 覆盖 MySQL（`COM_QUERY` + `PREPARE/EXECUTE` + `ERR` + 拆包）与 PostgreSQL（`'Q'` + `'P'/'B'/'E'` + `'E'` 错误）二进制报文 fixtures、SQL 归一化脱敏、滑动窗口 P99 计算。
2. **真实 Linux 内核 + 真 Docker 数据库 E2E（`-tags=e2e`，需 `CAP_BPF`/root）**：
   - 在本机真实 Linux 6.18 BTF 内核上用 Docker 启动真实 **MySQL 8.0**（暴露 `3306`）与 **PostgreSQL 16**（暴露 `5432`）；
   - 启动真实编译的 `ebpf-dbtop --json --duration 5s` 挂载真实 eBPF 探针；
   - 由独立 Go 测试子进程向 MySQL 与 Postgres 分别发送：① 已知慢查询（`SELECT SLEEP(0.05)` / `SELECT pg_sleep(0.05)`）；② Prepared Statement 参数化查询；③ 故意触发错误查询；
   - **硬断言**：
     1. 准确捕获两类数据库的归一化 SQL 模板；
     2. 归因的 `pid` 精确匹配压测子进程 PID；
     3. 实测 `p99_ms >= 45ms`（验证真实 RTT 测算准确）；
     4. 错误查询计数 `errors >= 1` 且 `dropped_events == 0`；
     5. 收到 `SIGINT` 后 1 秒内优雅退出，退出码为 `0`，无内核残留钩子。
