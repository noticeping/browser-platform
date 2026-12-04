# 当前活跃任务：高延迟节点代理加速 Phase 1（传输层解耦、预热握手池与多节点测速矩阵）

- **目标与分支**：在 `main` 上交付 Phase 1 修订版（v2）：抽离 `v3/internal/localrelay` 代理传输接口并落地带代际隔离的按需预热握手池、TLS 会话复用与分级超时；统一 `probeProxy` 纯建连 `DialMs` 与端到端 `LatencyMs` 测速口径并修复 SOCKS5 CONNECT 假阳性；在 `bp-center` 落地并发安全、带 `ConfigVersion` 防覆盖的多节点代理测速矩阵与单代理全在线节点测通；在 `/proxies` 控制台直观展示按节点排序的延迟胶囊矩阵。
- **环境安全边界**：全部单测与实测仅使用独立临时目录与回环套接字，绝不触碰 `/srv/browser-platform*` 生产目录，保留 `agent-development-workflow-templates/` 原样不动，公开记录零凭据。

## 切片进度表

| 切片 | 范围 | 负责人 | 状态 | 验证命令 |
| :--- | :--- | :--- | :--- | :--- |
| S1 | `v3/internal/localrelay` 传输接口 + 代际预热池 + 超时分级；`v3/internal/nodeweb` `DialMs` / `LatencyMs` 统一口径 | `codex`（Leader 审查） | `DONE` | `cd v3 && go test -race -count=1 ./internal/localrelay/... ./internal/nodeweb/... ./cmd/bp-relay/...`（全绿） |
| S2 | `v3/internal/center/proxies.go` 多节点测速矩阵、`ConfigVersion` 防覆盖与 `TestProxyAcrossOnlineNodes` | Leader（`codex -p casa` 两次启动无响应兜底） | `DONE` | `cd v3 && go test -race -count=1 ./internal/center/... -run 'TestStructuredProxy\|TestProxyMultiNode'`（全绿） |
| S3 | `/proxies` 控制台多节点延迟胶囊排序展示与「全部在线节点」测通交互 | Leader | `IN_PROGRESS` | `cd v3 && go test -race -count=1 ./internal/center/...` |
| S4 | 常青文档、`.agents/notes/` 取舍笔记、全量 CI 验收与施工板重置 | Leader | `PENDING` | `./scripts/ci-check.sh && npm run verify-notes` |

## 当前检查点与资源处置

- S1 (`807bc1b5`) 与 S2 已通过 `-race` 与零 `else`/`any` 门禁，正在实现前端 S3。
- 复用临时可写模块缓存 `/tmp/bp-s1-gopath`（S4 收尾时统一清理）。
