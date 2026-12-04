# 当前活跃任务：高延迟节点代理加速 Phase 2（纯标准库 HTTP/2 CONNECT 多路复用与自动选路引擎）

- **目标与分支**：在 `main` 上交付 Phase 2：基于 Go 1.26 标准库 `net/http`（零新增外部依赖）实现 `v3/internal/localrelay` `HTTPS` ALPN 自动协商与 `HTTP/2 CONNECT` 单连接多路复用（含 `Reset`/`strict_lease` 强一致断流与 HTTP/1.1 预热池自动回退）；在 `bp-center` 落地多接入入口（`AlternateEndpoints`）、纯函数自动选路引擎 `ResolveProxyRoute`（纯 `DialMs` 优先 + 25%/40ms 迟滞防震荡 + 故障容灾 + 预留 Phase 3 跳板槽）、启动时无污染 `runtime_proxy` 注入（绝不写入 `node.db` 或 `.bpbundle`）与 `/api/v1/sessions` 低延迟节点亲和；在 `/proxies` 与 `/browsers/<id>` 透明展示备用入口与自动选路结果。
- **环境安全边界**：全部单测与实测仅使用独立临时目录与回环套接字，绝不触碰 `/srv/browser-platform*` 生产目录，保留 `agent-development-workflow-templates/` 原样不动，公开记录零凭据。

## 切片进度表

| 切片 | 范围 | 负责人 | 状态 | 验证命令 |
| :--- | :--- | :--- | :--- | :--- |
| S1 | `v3/internal/localrelay` 纯标准库 `HTTP/2 CONNECT` 多路复用与 ALPN 自动协商 | Leader | `DONE` | `cd v3 && go test -race -timeout 30s -count=1 ./internal/localrelay/... ./cmd/bp-relay/...`（全绿） |
| S2 | 多接入入口、`ResolveProxyRoute` 自动选路、启动无污染 `runtime_proxy` 注入与临时会话低延迟亲和 | Leader | `DONE` | `cd v3 && go test -race -count=1 ./internal/noderuntime/... ./internal/nodeweb/... ./internal/center/...`（全绿） |
| S3 | `/proxies` 备用入口编辑与延迟对比展示 + `/browsers/<id>` 自动选路摘要 | Leader | `IN_PROGRESS` | `cd v3 && go test -race -count=1 ./internal/center/...` |
| S4 | 常青文档、`.agents/notes/` 取舍笔记、全量 CI 验收与施工板重置 | Leader | `PENDING` | `./scripts/ci-check.sh && npm run verify-notes` |

## 当前检查点与资源处置

- S1 (`c2d27be0`) 与 S2 已通过 `-race` 与零 `else`/`any` 门禁，正在实现前端 S3。
- 复用临时可写模块缓存 `/tmp/bp-p2-gopath`（S4 收尾时统一清理）。
