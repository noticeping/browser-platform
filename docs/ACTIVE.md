# 当前活跃任务：`/nodes` 轻量联动引擎版本检查（兼容同协议新版）与 `v3.0.17` 发布

- **目标与分支**：在 `main`（基线 `15faf952`）上实现：
  1. `v3/internal/engines/version.go` 语义四态版本比较（`up_to_date` / `ahead` / `update_patch` / `update_major` / `custom`，兼容同协议更新版、自定义分支版与跨主版本提醒）；
  2. `UpstreamChecker.Cached()` 零网络缓存读取；
  3. `/nodes` 现有「检查版本」按钮复用联动刷新集群各 `(goos, goarch)` 引擎上游缓存，列表行仅对确实可升版本低调展示 `↑` 入口，进入 `/nodes/<id>/engines` 直接复用缓存并按四态精准展示；
  4. 连同 `15faf952`（`outbox` 缺失胶囊收敛修复）打包发布 `v3.0.17` 并升级本机与远端 `hostdzire`。
- **环境安全边界**：所有单测使用独立临时目录与回环测试服务器，不触碰 `/srv/browser-platform*` 生产目录直至最终正式升级；不动远端 SSH 配置；保留 `agent-development-workflow-templates/` 原样不动；公开记录零凭据。

## 切片进度表

| 切片 | 范围 | 负责人 | 状态 | 验证命令 |
| :--- | :--- | :--- | :--- | :--- |
| 1 | Go 后端：`engines.CompareVersion` + `UpstreamChecker.Cached` + `center` 节点列表/检查接口联动 + 真实单测 | Codex（Leader 审查） | `DONE` | `CGO_ENABLED=0 go test -count=1 ./internal/engines ./internal/center` |
| 2 | 前端 UI 与文档：`/nodes` 低调 `↑` 标签、`/nodes/<id>/engines` 四态提示与缓存自动回填、`docs/automation-and-ui.md` | Leader | `PENDING` | `./scripts/ci-check.sh` |
| 3 | 全量 CI + 隔离实测验证 + 重置 `docs/ACTIVE.md` + 发布 `v3.0.17` 并升级双机 | Leader | `PENDING` | `./scripts/ci-check.sh` + GitHub Release 9/9 + 双机联检 |

## 当前检查点与资源处置

- 切片 1 后端实现与真实单测已完成；指定隔离 Go 测试和 `npm run verify-notes` 均通过，临时 Go 缓存目录已清理，等待 Leader 审查并继续切片 2。
