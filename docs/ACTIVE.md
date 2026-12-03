# 当前活跃任务：方向 A-2（临时会话内存/磁盘硬护栏）+ 方向 A-3（Playwright 双内核实测与接入示例）

- **目标与分支**：在 `main` 上推进已确认方案：
  1. 方向 A-2：复用全局 `BrowserDefaults`（`MinFreeMemMiB` / `MinFreeDiskMiB`）在中心调度（自动与指定节点）、`GET /api/v1/sessions/capabilities` 与节点 `SessionManager.Create` 启动前实时复核三处落实硬护栏，不足返回 `503 insufficient_resources` 并记入 `/audit/sessions` 审计（零新增开关、零心跳增重）。
  2. 方向 A-3：隔离环境使用真实 `playwright-core` + `puppeteer-core` 对 `Chromix 157 (cdp)` 与 `Camoufox 159 (bidi)` 做真机兼容验证，并在常青文档 `docs/automation-and-ui.md` 沉淀精简可复用的客户端调用示例。
- **环境安全边界**：全部单测与隔离实测仅使用独立临时目录与回环端口，绝不触碰 `/srv/browser-platform*` 生产实例，保留 `agent-development-workflow-templates/` 原样不动，公开记录零凭据。

## 切片进度表

| 切片 | 范围 | 负责人 | 状态 | 验证命令 |
| :--- | :--- | :--- | :--- | :--- |
| S1 | 方向 A-2：`noderuntime/sessions{,_test}.go`、`nodeweb/sessions{,_test}.go`、`center/sessions{,_test}.go` | Leader | `DONE` | 三端 `go vet ./...` + `go test -count=1 ./internal/noderuntime ./internal/nodeweb ./internal/center` |
| S2 | 方向 A-3：真实 Playwright + Puppeteer 双内核与资源护栏隔离 E2E + 文档示例 + 全量 CI | Leader | `IN_PROGRESS` | 隔离 E2E + `./scripts/ci-check.sh && npm run verify-notes` |

## 当前检查点与资源处置

- 正在实施 S1（内存与磁盘硬护栏）。
