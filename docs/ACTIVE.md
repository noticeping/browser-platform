# 当前活跃任务：自动化临时会话解耦落地（v3 终稿）

- **目标与分支**：在 `main` 上严格按评审定稿的 v3 方案实施「5 轴正交解耦临时自动化会话（`Chromix + CDP`，`xvnc` + `headless`，`native` + `docker` Tier 1 DooD）」，做到主力养号资产零污染、节点现存默认配额 `0` 显式开启、先杀后删无孤儿进程/容器、对外契约协议无关、内部实现扁平无空壳注册表。
- **环境安全边界**：全部单测与真实 `Chromix + puppeteer-core` 并发 E2E 仅使用独立临时目录与回环端口，绝不触碰 `/srv/browser-platform*` 生产目录与生产 R2，不改动工作区外的 `parallel-registrar` 仓库，保留 `agent-development-workflow-templates/` 原样不动，公开记录零凭据。

## 切片进度表

| 切片 | 范围 | 负责人 | 状态 | 验证命令 |
| :--- | :--- | :--- | :--- | :--- |
| S1 | `engines`、`noderuntime/{display,control_endpoint,proc_*,launch,native,docker}`、`cmd/bp-worker` | Codex + Leader 审查 | `DONE` | `GOOS=linux GOARCH=amd64 go vet ./...`<br>`GOOS=darwin GOARCH=arm64 go vet ./...`<br>`GOOS=windows GOARCH=amd64 go vet ./...`<br>`CGO_ENABLED=0 go test -count=1 ./internal/engines ./internal/noderuntime ./cmd/bp-worker` |
| S2 | `noderuntime/sessions.go`、`nodeweb/{sessions,center_control,center_sync,server}` | Codex + Leader 审查 | `DONE` | 三端 `go vet` + `go test ./internal/noderuntime ./internal/nodeweb` 通过 |
| S3 | `sqlstore`、`center/{sessions,scheduler,server,heartbeat,pages_tokens,pages_nodes}` | Codex + Leader 审查 | `DONE` | 三端 `go vet` + `go test ./internal/sqlstore ./internal/center` 通过 |
| S4 | 极简 UI（`/tokens` 权限位、节点 `max_ephemeral_sessions`、`/` 活跃会话状态条） | Leader | `DONE` | 三端 `go vet` + `go test -count=1 ./internal/uikit ./internal/center` 通过 |
| S5 | 真实 `Chromix + puppeteer-core` 并发 E2E + 常青文档 + 架构笔记 + 全量 CI + 精准提交 | Leader | `IN_PROGRESS` | 真实 Chromix + puppeteer-core E2E + `./scripts/ci-check.sh && npm run verify-notes` |

## 当前检查点与资源处置

- S1–S4 全部落地并验证通过；S4 已完成 `/` 活跃临时会话观测条（空闲隐藏、`headless` 隐藏看屏按钮、支持 `恢复追踪` 标识与 CSRF 强杀）、`/nodes` 节点 `max_ephemeral_sessions` 并发配额表单与负载徽章、`/tokens` 的 `allow_automation_sessions` 开关与 `临时 CDP 会话` 徽章，临时 Go 缓存已清理。当前进入 S5 真实 `Chromix + puppeteer-core` 并发 E2E 实测与文档/笔记收尾。
