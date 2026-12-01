# 架构基线与变更设计文档（`docs/design/`）

> 定位：本目录沉淀 `ebpf-dbtop` 的**全局架构基线**与每一次非平凡变更（`feat` / `perf` / `refactor` / 关键 `fix`）的**开发前设计文档**；所有变更必须先在此对齐方案并拍板后再进入 TDD 编码，实现完成后在 [docs/code-review/](../code-review/README.md) 沉淀对应 CR 记录。

---

## 一、全局架构硬边界（唯一事实源）

1. **核心原则**：**Dumb Kernel Tap**（极薄 CO-RE eBPF 字节探针，严禁在内核态做 SQL/协议解析）+ **Smart Go DB-Proxy Engine**（纯 Go 512B 帧头状态机 + 归一化 + 滑动窗口统计）。
2. **单向依赖 DAG**（`make dag-check` 机械门禁）：
   `cmd/ebpf-dbtop` → `internal/app` → `{probe, procmeta, protocol, aggregator, ui}`（同层 `internal/*` 严禁交叉导入）。
3. **唯一所有者**：
   - `internal/probe.KernelSource`：`link.Link` 与 `ringbuf.Reader` 唯一所有者（`Close()` 逆序卸载，零残留）；
   - `internal/protocol.Tracker`：连接状态机唯一写入点（有界 LRU）；
   - `internal/aggregator.Store`：聚合统计唯一所有者（UI 只读不可变 `Snapshot`）。

---

## 二、写作门禁与阈值规则

| 变更类型 | 规范要求 |
| :--- | :--- |
| **`feat` / `perf` / `refactor` / 涉及内核、协议、状态机、并发、指标口径的 `fix`** | **必写** `YYYY-MM-DD-<type>-<topic>.md`（开发前拍板）+ 对应 `docs/code-review/` 文档（开发后验收） |
| **纯 1–5 行 `docs` / typo / 单行 CI 配置微调** | 豁免独立文档，理由直接写进 commit / PR 描述 |

### 单次变更设计文档必备 4 块
1. **痛点与不保证边界**：解决什么具体问题？显式写出不保证什么与失效边界；
2. **现状代码调用链路树**：精确到 `file:line` 与关键状态/校验点；
3. **目标方案建模图**：状态/门控流程图与跨层泳道时序图（标清唯一所有者、失败回滚与新旧路径边界）；
4. **核心权衡与 TDD 验收清单**：关键取舍 + 必须先写的失败测试用例与确定性门禁。

---

## 三、设计文档索引

| 日期 | 分支 / 里程碑 | 状态 | 文档 |
| :--- | :--- | :---: | :--- |
| 2026-11-26 | `v0.1` 初始架构设计基线 | `已落地` | [2026-11-26-v0.1-architecture.md](./2026-11-26-v0.1-architecture.md) |
| 2026-11-30 | `fix/aggregator-high-qps`（计数层与延迟采样层解耦） | `已落地` | [2026-11-30-fix-aggregator-high-qps.md](./2026-11-30-fix-aggregator-high-qps.md) |
