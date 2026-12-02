# 当前活跃任务：自动化临时会话解耦落地（v3 终稿）

- **目标与分支**：在 `main` 上严格按评审定稿的 v3 方案实施「5 轴正交解耦临时自动化会话（`Chromix + CDP`，`xvnc` + `headless`，`native` + `docker` Tier 1 DooD）」，做到主力养号资产零污染、节点现存默认配额 `0` 显式开启、先杀后删无孤儿进程/容器、对外契约协议无关、内部实现扁平无空壳注册表。
- **环境安全边界**：全部单测与真实 `Chromix + puppeteer-core` 并发 E2E 仅使用独立临时目录与回环端口，绝不触碰 `/srv/browser-platform*` 生产目录与生产 R2，不改动工作区外的 `parallel-registrar` 仓库，保留 `agent-development-workflow-templates/` 原样不动，公开记录零凭据。

## 切片进度表

| 切片 | 范围 | 负责人 | 状态 | 验证命令 |
| :--- | :--- | :--- | :--- | :--- |
| S1 | `engines`、`noderuntime/{display,control_endpoint,proc_*,launch,native,docker}`、`cmd/bp-worker` | Codex + Leader 审查 | `DONE` | `GOOS=linux GOARCH=amd64 go vet ./...`<br>`GOOS=darwin GOARCH=arm64 go vet ./...`<br>`GOOS=windows GOARCH=amd64 go vet ./...`<br>`CGO_ENABLED=0 go test -count=1 ./internal/engines ./internal/noderuntime ./cmd/bp-worker` |
| S2 | `noderuntime/sessions.go`、`nodeweb/{sessions,center_control,center_sync,server}` | Codex + Leader 审查 | `PENDING` | `go test ./internal/noderuntime ./internal/nodeweb` |
| S3 | `sqlstore`、`center/{sessions,scheduler,server,heartbeat,pages_tokens,pages_nodes}` | Codex + Leader 审查 | `PENDING` | `go test ./internal/sqlstore ./internal/center` |
| S4 | 极简 UI（`/tokens` 权限位、节点 `max_ephemeral_sessions`、`/` 活跃会话状态条） | Leader | `PENDING` | `go test ./internal/center ./internal/uikit` |
| S5 | 真实 `Chromix + puppeteer-core` 并发 E2E + 常青文档 + 架构笔记 + 全量 CI + 精准提交 | Leader | `PENDING` | E2E + `./scripts/ci-check.sh && npm run verify-notes` |

## 当前检查点与资源处置

- S1 已完成，三端 `go vet`、目标包单测及 `gofmt -l` 检查通过。真实 Docker daemon 隔离实测验证临时容器与网络清理，临时镜像、容器、网络、测试目录及 Go 缓存/GOPATH 均已清理。笔记 tree、format、archive 三项校验通过，使用临时 Node 22.18 执行，S2 待开始。
