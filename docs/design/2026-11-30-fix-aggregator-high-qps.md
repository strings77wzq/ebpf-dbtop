# `fix/aggregator-high-qps` 设计方案：`Store` 计数层与延迟采样层解耦

> 状态：`已拍板（方案 A + 选项 2a + 跨秒 N+1 归并，2026-12-01）` | 关联分支：`fix/aggregator-high-qps`
> 涉及模块：[store.go](../../internal/aggregator/store.go)、[aggregator_test.go](../../internal/aggregator/aggregator_test.go)（不跨包改动，严守单向 DAG）

---

## 一、痛点、根因与不保证边界

### 1. 真实缺陷（Model 6「同物不同层」与「代理指标 / 真实目标」错配）
当前 `internal/aggregator/store.go` 用单个 `groupState.samples` 切片（硬上限 `maxSamplesPerGroup = 2048`）同时承担**滑动窗口流量计数**和**延迟分位数采样**：
1. **高 QPS 严重失真**：默认窗口 `60s` 下，单条热点 SQL 只要超过 `2048 / 60 ≈ 34.1 QPS`（例如压测 100–5,000 QPS），多余样本即被截断，导致 `WindowCount` 封顶 2,048、`QPS` 错报为 `34.1`、`TotalQPS` 与 `Peak1sRate` 同步失真。
2. **过期僵尸行滞留**：查询滑出 60s 窗口后，`len(latencies) == 0`，但对应行仍长期留在 `Snapshot.Rows` 里输出 `QPS=0 / P99=0`，直到被 `maxTrackedGroups=2048` 驱逐。
3. **切片截断内存隐患**：`g.samples = g.samples[len(g.samples)-2048:]` 每次高频写入都会推进切片头并反复扩容拷贝。

### 2. 显式不保证项与失效边界（Non-Goals）
* **不引入**重型外部直方图/时序库，保持零外部依赖。
* **若采用方案 A**：
  * 单条 SQL 超过 `~34 QPS` 时，`P50/P95/P99/Max` 基于**最近 2,048 条**样本（反映近几秒实时尾延迟），**不保证**对整段 60s 做均匀蓄水池采样；
  * 高 QPS 计数基于秒级环形桶（`secBuckets`），窗口最老 1 秒边界存在 `< 1s`（`~1.6%`）对齐误差；低 QPS（窗口内 `<= 2048` 条）由延迟环提供纳秒级精确计数。
* 不改变 `Store.TotalQueries` / `Store.TotalErrors` 的进程生命周期累计语义。

---

## 二、现状代码调用链路树（精确到当前 `main` 的 `file:line`）

```text
写路径（RingBuf 单消费协程 → Store 唯一写锁）：
app.RunPipeline                                 internal/app/app.go:130
  └─ Store.Record(obs)                          internal/aggregator/store.go:121
     ├─ fp = NormalizeSQL(obs.RawSQL)           store.go:122               ← 锁外脱敏归一化
     ├─ s.mu.Lock()                             store.go:138
     ├─ g.samples = append(g.samples, pt)       store.go:169
     └─ if len > 2048: g.samples = g.samples[len-2048:]   store.go:174-176
                                                ↑ 缺陷①：计数与采样耦死在 2048 切片；反复截断扩容

读路径（TUI 500ms Tick / --json）：
app.buildReport                                 internal/app/app.go:152
  └─ Store.Snapshot(now, sortBy)                internal/aggregator/store.go:180
     ├─ cutoff = now.Add(-s.window)             store.go:184
     ├─ s.mu.RLock()                            store.go:186
     └─ for each groupState g:                  store.go:197
        ├─ 遍历 g.samples 筛 sp.at >= cutoff    store.go:203-215           ← 缺陷②：整组过期后 len==0 未跳过
        ├─ computePeak1s(g.samples, cutoff)     store.go:218 / :282
        ├─ WindowCount = len(latencies)         store.go:238               ← 缺陷③：单 SQL >34.1 QPS 被硬封顶
        └─ QPS = len(latencies) / effectiveWindow  store.go:239
```

---

## 三、备选方案对比与目标建模图（待拍板）

### 1. 候选方案权衡表

| 维度 | 方案 A（推荐）：1s 环形桶 + 2048 原地延迟环 | 方案 B：1s 环形桶 + 对数直方图 |
| :--- | :--- | :--- |
| **Layer 1 计数层** | `secBuckets`（`ceil(window)+2` 槽，默认 62 槽 ≈ 1KB/组），写 O(1) | 同方案 A |
| **Layer 2 延迟层** | `samples` 成长到 2,048 后原地覆写 `sampleHead`，零数组泄漏 | 每秒桶挂 64 槽 log-scale histogram，读时无需排序 |
| **分位数精度** | 低流量 100% 精确；高流量反映近 2,048 条精确分位数 | 全 60s 覆盖，但为桶近似值（2%–5% 误差） |
| **跨秒 N+1 检测** | 保留环形双指针与秒桶取 `max`，100% 捕获 `0.7s..1.2s` 跨秒突发 | 丢失精确时间戳，无法做亚秒级跨秒滑窗 |
| **内存与复杂度** | 低（低频 SQL 仅百字节，高频封顶 ~48KB），代码克制 | 中（每组常驻 ~8–16KB，直方图边界测试复杂） |

### 2. 推荐方案 A：双层数据归属图与读写泳道时序图

```mermaid
flowchart LR
    OBS["Observation (at, latencyNS, err)"] --> L1["Layer 1: groupState.secBuckets (62 槽 1s 环形桶)"]
    OBS --> L2["Layer 2: groupState.samples (<=2048 原地环形缓冲)"]

    L1 -->|"汇总 [oldestValidSec..nowSec]"| CNT["bucketWindowCount + bucketPeak1s"]
    L2 -->|"环序 (sampleHead+i)%n 筛 [cutoff..now]"| LAT["latencies[] + ringPeak1s"]

    CNT --> MERGE["不变量归并: windowCount=max(bucket, len) 且 peak1s=max(ring, bucket)"]
    LAT --> MERGE
    MERGE --> OUT["不可变 Row: 无封顶 QPS + 精准 P50/P95/P99 + N+1"]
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
    App->>L1: slot = at.Unix() % len，更新当前秒真实计数 (无 2048 封顶)
    App->>L2: len < 2048 则 append，否则原地覆写 sampleHead (零数组泄漏)
    Note over L1,L2: Store.mu.Unlock()

    UI->>L1: Snapshot(now): Store.mu.RLock()
    alt g.lastSeen < cutoff (整组滑出窗口)
        L1-->>UI: 选项 2a 直接跳过，不进活跃 Rows
    else 活跃组
        L1-->>UI: 返回 bucketWindowCount + bucketPeak1s
        UI->>L2: 环序读取活跃延迟 + 双指针扫跨秒 1s 突发
        L2-->>UI: 返回 latencies[] + ringPeak1s
        UI->>UI: 归并 windowCount / peak1s，算真实 QPS 与 P50/P95/P99
    end
    Note over L1,L2: Store.mu.RUnlock()，锁外 sortRows 产出不可变 Snapshot
```

---

## 四、待拍板选项与 TDD 验收清单

### 已拍板决策（2026-12-01）
1. **架构方案**：**方案 A**（固定 1s 环形桶 `secBuckets` + 2,048 原地延迟环 `samples`/`sampleHead`）；
2. **过期行策略**：**选项 2a**（从活跃 `Rows` 省略已滑出窗口的过期组，保留全局累计 `TotalQueries`/`TotalErrors`）；
3. **N+1 峰值**：`peak1s = max(ringPeak1s, bucketPeak1s)` 同时覆盖跨秒突发与高 QPS。

### 必须先补的失败单测（TDD）
1. `TestStoreHighQPSNotCappedBySampleLimit`：60s 内写入 6,000 条（100 QPS > 34.1 QPS），断言 `WindowCount == 6000`、`QPS ≈ 100`、`TotalQPS ≈ 100`、`Peak1sRate >= 99` 且 `P99` 仍准确；
2. `TestStoreExpiredGroupOmittedFromActiveWindow`：样本滑出 60s 后，`TotalQueries == 1` 且 `len(Rows) == 0`、`TotalQPS == 0`；
3. `TestStoreSubSecondBurstAcrossSecondBoundary`：跨秒边界 `[0.70s, 1.18s]` 写入 25 次 SELECT，断言仍触发 `NPlusOne == true` 且 `Peak1sRate >= 25`。

### 确定性门禁
`gofmt -l .` + `make dag-check` + `go vet ./...` + `go test -race -count=1 -v ./...` + `make build`。
