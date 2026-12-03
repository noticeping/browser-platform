# 当前活跃任务：Camoufox + WebDriver BiDi 临时会话与四层解耦重构（v3 终稿）

- **目标与分支**：在 `main` 上按确认定稿的 v3 方案实施四层正交分层（L1 引擎能力单一事实源 → L2 协议端点解析/双栈回环拨号/升级改写 → L3 协议无关运行时与 `bp-worker` → L4 中心网关与 `EngineProtocols` 调度），接入 `Camoufox 159 + WebDriver BiDi`（`headless` + `xvnc`，Native + Docker Tier 1），移除旧版 `protocols` 扁平回退与冗余 `cdp_ws_url` 字段。
- **环境安全边界**：全部单测、真实双内核 E2E 与真实 Docker daemon Tier 1 BiDi 实测仅使用独立临时目录与随机回环端口，绝不触碰 `/srv/browser-platform*` 生产实例，保留 `agent-development-workflow-templates/` 原样不动，公开记录零凭据。

## 切片进度表

| 切片 | 范围 | 负责人 | 状态 | 验证命令 |
| :--- | :--- | :--- | :--- | :--- |
| S1 | L1 + L2：`engines/{automation,engines,engines_test}.go`、`noderuntime/{control_endpoint,control_endpoint_test,native}.go`、`cmd/bp-worker/{main,main_test}.go` | Codex + Leader 审查 | `DONE` (`7629ea73`) | 三端 `go vet ./...` + `CGO_ENABLED=0 go test -count=1 ./internal/engines ./internal/noderuntime ./cmd/bp-worker` |
| S2 | L3 + L4：`noderuntime/sessions{,_test}.go`、`nodeweb/{sessions,sessions_test}.go`、`center/sessions{,_test}.go` | Leader | `DONE` | 三端 `go vet ./...` + `CGO_ENABLED=0 go test -count=1 ./internal/engines ./internal/noderuntime ./internal/nodeweb ./internal/center ./cmd/bp-worker` |
| S3 | UI 文案对齐 + 真实 Chromix(`cdp`)+Camoufox(`bidi`) 双内核四组合 E2E + 真实 Docker Tier 1 BiDi 实测 + 文档/笔记更新 + 全量 CI | Leader | `IN_PROGRESS` | 双内核 E2E + Docker BiDi 实测 + `./scripts/ci-check.sh && npm run verify-notes` |

## 当前检查点与资源处置

- S1 (`7629ea73`) 与 S2 已全部通过三端 `go vet ./...`、五包单测、`gofmt -l` 与零 `else`/`any` 检查；临时 Go 缓存目录已自动清理。
- 下一步进入 S3：完成 `/tokens` 与 `/settings?tab=policies` 文案对齐，随后执行真实 Native 双内核四组合 E2E 与真实 Docker daemon Tier 1 BiDi 实测。
