# Code Review：`fix/aggregator-high-qps`（`Store` 计数层与延迟采样层解耦）

> 日期：`2026-12-01` | 分支：`fix/aggregator-high-qps` | 状态：`已合并 main`
> 对应设计稿：[2026-11-30-fix-aggregator-high-qps.md](../design/2026-11-30-fix-aggregator-high-qps.md)（已拍板：**方案 A + 选项 2a + 跨秒 N+1 归并**）

---

## 一、改动后代码调用链路树（精确到 `file:line`）

```text
写路径（RingBuf 单消费协程 → Store 写锁）：
app.RunPipeline                                 internal/app/app.go:130
  └─ Store.Record(obs)                          internal/aggregator/store.go:138
     ├─ fp = NormalizeSQL(obs.RawSQL)           store.go:140               ← 锁外脱敏归一化，缩短写锁临界区
     ├─ s.mu.Lock()                             store.go:156
     ├─ 新建 groupState: secBuckets=make(bucketSlots())  store.go:172-177 / :227  ← 固定 ceil(win)+2 槽 (默认 62 槽)
     ├─ [Layer 1 计数层] sec = at.Unix() → slot = sec % len  store.go:194-205     ← O(1) 更新秒桶计数，防乱序覆盖
     └─ [Layer 2 采样层] len < 2048 ? append : 原地覆写 sampleHead  store.go:209-221 ← 环形覆写，零 sub-slice 泄漏

读路径（TUI 500ms Tick / --json 结束 → Store 读锁）：
app.buildReport                                 internal/app/app.go:152
  └─ Store.Snapshot(now, sortBy)                internal/aggregator/store.go:238
     ├─ cutoff = now - window; oldestValidSec   store.go:242-249           ← 子秒余数向上取整防边界多计
     ├─ s.mu.RLock()                            store.go:252
     └─ for each groupState g:                  store.go:263
        ├─ if g.lastSeen.Before(cutoff) → skip  store.go:265-267           ← 选项 2a：快速剔除过期僵尸行
        ├─ [Layer 1 扫描] 累加 [oldestValidSec, nowSec]  store.go:270-280  ← bucketWindowCount / bucketPeak1s
        ├─ [Layer 2 扫描] 按 (sampleHead+i)%n 顺序读环   store.go:283-300  ← latencies[] / maxMS
        ├─ windowCount = max(bucketWindowCount, len(latencies))  store.go:305-311 ← 低QPS精确 / 高QPS无封顶
        ├─ peak1s = max(computePeak1sRing(...), bucketPeak1s)    store.go:315-318 ← 兼顾跨秒突发 + 高QPS峰值
        │  └─ computePeak1sRing (环形双指针 1s 滑窗)             store.go:381-412
        ├─ QPS = float64(windowCount) / effectiveWindow          store.go:336     ← 彻底解除 34.1 QPS 封顶
        └─ P50/P95/P99 = percentile(sorted(latencies))           store.go:337-339
     ├─ s.mu.RUnlock()                          store.go:357
     └─ sortRows(snap.Rows, sortBy)             store.go:359               ← 锁外排序，产出不可变 Snapshot

TDD 单测覆盖：
internal/aggregator/aggregator_test.go:108-200
  ├─ TestStoreHighQPSNotCappedBySampleLimit       :108  ← 60s 写 6000 条 (100 QPS)，验 WindowCount=6000 / QPS≈100 / P99≈99ms
  ├─ TestStoreExpiredGroupOmittedFromActiveWindow :151  ← 滑出 60s 窗口后 TotalQueries=1 且 len(Rows)==0 / TotalQPS==0
  └─ TestStoreSubSecondBurstAcrossSecondBoundary  :175  ← [0.70s, 1.18s] 跨秒 25 次 SELECT 仍触发 N+1 (peak>=25)
```

---

## 二、方案建模图（数据归属与读写并发泳道）

```mermaid
flowchart LR
    OBS["Observation (at, latencyNS, err)"] --> L1["Layer 1: secBuckets (62 槽 1s 环形桶)"]
    OBS --> L2["Layer 2: samples Ring (<=2048 原地环形缓冲)"]

    L1 -->|"汇总 [oldestValidSec..nowSec]"| CNT["bucketWindowCount + bucketPeak1s"]
    L2 -->|"环序 (sampleHead+i)%n 筛 [cutoff..now]"| LAT["latencies[] + ringPeak1s"]

    CNT --> MERGE["不变量归并: windowCount=max(bucket, len) 且 peak1s=max(ring, bucket)"]
    LAT --> MERGE
    MERGE --> OUT["不可变 Row: 无封顶 QPS + 精确 P50/P95/P99 + N+1 (过期组已剔除)"]
```

```mermaid
sequenceDiagram
    participant App as internal/app 消费协程
    participant Norm as NormalizeSQL (锁外)
    participant L1 as secBuckets (Layer 1 计数)
    participant L2 as samples Ring (Layer 2 采样)
    participant UI as TUI / --json 读协程

    App->>Norm: Record(obs) 脱敏归一化
    Norm-->>App: fingerprint
    Note over L1,L2: Store.mu.Lock()
    App->>L1: slot = at.Unix() % len，累加当前秒计数 (守卫 sec > b.sec)
    App->>L2: len < 2048 则 append，否则原地覆写 sampleHead
    Note over L1,L2: Store.mu.Unlock()

    UI->>L1: Snapshot(now): Store.mu.RLock()
    alt g.lastSeen < cutoff (整组滑出窗口)
        L1-->>UI: 选项 2a 快速跳过，不进活跃 Rows
    else 活跃组
        L1-->>UI: 返回 bucketWindowCount + bucketPeak1s
        UI->>L2: 环序读取活跃延迟 + 双指针扫跨秒 1s 突发
        L2-->>UI: 返回 latencies[] + ringPeak1s
        UI->>UI: 归并 windowCount / peak1s，算真实 QPS 与 P50/P95/P99
    end
    Note over L1,L2: Store.mu.RUnlock()，锁外 sortRows 产出不可变 Snapshot
```

---

## 三、Review 核验清单（设计对齐 + 注释规范 + 确定性门禁）

### 1. 关键自审核查
* **单向依赖 DAG**：仅改动 `internal/aggregator/store.go` 与 `aggregator_test.go`，零跨包导入（`make dag-check` 通过）。
* **核心注释规范（`AGENTS.md` §3）**：已为 `Store` / `NewStore` / `Record` / `Snapshot` / `computePeak1sRing` 补齐并发归属与不变量注释，并在锁临界区、容量驱逐、秒桶防乱序覆盖、环形覆写零泄漏、双层归并边界 5 类关键点补齐简洁英文 Why 注释。
* **TDD 严格红→绿**：先补 3 个测试确认旧实现精确复现 `WindowCount=2048` 截断与僵尸行滞留两个失败断言，再改实现全绿。

### 2. 确定性门禁实测结果

| 门禁项 | 结果 | 实测数据 / 说明 |
| :--- | :---: | :--- |
| `gofmt -l .` | ✅ 通过 | 空输出 |
| `make dag-check` | ✅ 通过 | DAG 边界 0 违例 |
| `go vet ./...` | ✅ 通过 | 0 告警 |
| `go test -race -count=1 -v ./...` | ✅ 通过 | 全部 6 个包全绿（含 3 个新增单测） |
| `go test -tags=e2e -c` & `make build` | ✅ 通过 | E2E 编译 & 单二进制构建通过 |
| `BenchmarkStoreRecord` | ✅ 稳定 | `1528 ns/op`（~65 万次/s 单核），`369 B/op`, `7 allocs/op`（均来自 `NormalizeSQL`，环写入零分配） |
| `./scripts/run-e2e.sh`（本机真核） | ⏸️ 未在本会话跑 | 本机 `sudo` 需交互密码；合入或推 PR 后由本地或 GitHub Actions `e2e` job 验证 |

### 3. 显式不保证项（已知边界，按设计稿留存）
* 单条 SQL 超过 `~34 QPS` 时，P50/P95/P99/Max 基于最近 2,048 条样本（实时尾延迟），不做全 60s 均匀蓄水池采样；
* 秒级环形桶在极高 QPS 窗口最老边界存在 `<1s`（~1.6%）的整秒对齐误差；
* `Snapshot()` 在 `RLock` 内对活跃组延迟切片排序，当前 500ms 刷新频率下开销可忽略；若未来单机超过千级高并发热点组，可改为锁内拷贝或直方图。
