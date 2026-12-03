# 当前活跃任务：任务 1（hostdzire Camoufox Tier 1 实测）+ 任务 2（临时会话治理与可观测性）

- **目标与分支**：在 `main` 上推进已确认方案：
  1. 任务 1：为 `hostdzire` 安装官方基线 `Camoufox 159.0-beta.43` 并实测生产镜像 `ghcr.io/noticeping/bp-worker:v3-xvnc` 的真实 Docker Tier 1 `Camoufox + WebDriver BiDi`（`headless` + `xvnc`）。
  2. 任务 2：实现单令牌并发上限（`mcp_tokens.max_automation_sessions` + 防竞态 `autoTokenInflight` + `429 token_quota_exceeded`）、能力探测接口（`GET /api/v1/sessions/capabilities`）与中心临时会话审计（`session_audits` 表 + `/audit/sessions` 页面，零心跳增重）。
- **环境安全边界**：所有新功能单测与隔离 E2E 仅使用独立临时目录与回环端口，不触碰 `/srv/browser-platform*` 生产实例，保留 `agent-development-workflow-templates/` 原样不动，公开记录零凭据。

## 切片进度表

| 切片 | 范围 | 负责人 | 状态 | 验证命令 |
| :--- | :--- | :--- | :--- | :--- |
| T1 | `hostdzire` 安装 `Camoufox 159.0-beta.43` + 生产 `bp-worker:v3-xvnc` 真实 Docker Tier 1 BiDi 双模式冒烟 | Leader | `DONE` | 实测 `headless` (`2592ms` / `408.7MiB` / `webdriver=False`) & `xvnc` (`3557ms` / `502.6MiB` / `webdriver=False` / `view.sock 200`) + 零残留容器 |
| S1 | 后端存储与 API：`sqlstore/{sqlstore,center_extra,center_extra_test}.go`、`center/{server,sessions,sessions_test}.go` | Leader | `DONE` | 三端 `go vet ./...` + `go test -count=1 ./internal/sqlstore ./internal/center` |
| S2 | 控制台 UI（`/tokens` 单令牌上限 + `/audit/sessions` 审计页）+ 隔离 E2E + 全量 CI + 文档与笔记同步 | Leader | `IN_PROGRESS` | 隔离 E2E + `./scripts/ci-check.sh && npm run verify-notes` |

## 当前检查点与资源处置

- T1 与 S1 均已通过验证，临时资源均已归零。
- 当前推进 S2：实现 `/tokens` 单令牌并发上限配置与 `/audit/sessions` 审计页面，随后补齐测试、文档与全量 CI。
