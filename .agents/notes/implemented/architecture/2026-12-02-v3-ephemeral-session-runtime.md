# Agent Note: v3 临时自动化会话运行时边界

Status: implemented

## Problem

自动化临时会话需要运行不带持久化显示的浏览器，并向会话客户端提供私有 CDP 控制通道。浏览器和显示进程都可能派生子进程，单独终止主 PID 会留下无法由会话目录清理的孤儿进程；Docker 临时容器也不能进入持久浏览器的重连列表。

## Decision

`Chromix` 通过 `LaunchInput.Headless` 切换至 `--headless=new` 与 `--disable-gpu`，并以 `ControlProtocol="cdp"` 写入回环调试端口和 `DevToolsActivePort` 契约。`bp-worker` 校验端口文件后只在会话运行目录建立权限为 `0600` 的 `control.sock`，将 Unix 流双向转发到 `127.0.0.1` 的 CDP 端口。端口文件中的路径必须是合法的 `/devtools/browser/` 路径。

`NativeBackend` 为临时浏览器和显示进程各自创建 Unix 进程组，并在 `runtime/proc.json` 原子记录 PGID、PID 与创建时间。清理先向进程组发 `SIGTERM`，等待后再发 `SIGKILL`。非 Unix 平台上的进程组操作保持空操作。Docker 临时 worker 与 relay 使用独立名称和 `io.bp.v3.ephemeral_session` 标签，且不带持久浏览器标签，批量清理按会话 ID 去重删除网络。

持久 `Manager.Start` 继续使用既有显示驱动、代理轮次和租约行为，并复用 `launch.go` 中的显示计划及 relay 准备逻辑。原生代理通过 `localrelay.Relay.SetRound` 延续 Resin 用户名后缀，Docker relay 继续从控制目录读取 relay 配置与 Resin 状态。

## Alternatives considered

- **直接让 CDP 客户端连接浏览器调试 TCP 端口**：这能省去 Unix 转发器并降低客户端接入步骤，但需要额外管理可达的调试端口，且扩大浏览器控制面暴露范围。会话只暴露私有 Unix Socket，浏览器调试端口限制在回环地址。
- **仅记录和终止浏览器主 PID**：实现更短，也能处理浏览器主进程本身退出；但浏览器派生的子进程可能继续运行并持有会话资源。临时原生进程使用独立进程组，并在清理记录中同时保存浏览器与显示进程组。

## Consequences

临时 CDP 客户端通过每会话 Unix Socket 控制浏览器，Docker 临时容器不会被持久实例重连逻辑接管。原生清理可以覆盖浏览器和显示进程的派生进程，Docker 清理可以按标签收敛容器和私有网络。持久浏览器的默认 Chromix 参数保持原样，原生和 Docker relay 仍使用原有 Resin 轮次状态。

Unix 进程组清理只在 Unix 系统可用，Windows 的进程组辅助函数保持空操作。Docker worker 现在把 `BackendStartSpec.RuntimeDir` 挂载到 `/run/bp-display`，持久显示 Socket 环境路径对应为 `/run/bp-display/display/...`，映射仍指向原运行目录中的 `display/` 内容。

验证通过 `GOOS=linux GOARCH=amd64 go vet ./...`、`GOOS=darwin GOARCH=arm64 go vet ./...`、`GOOS=windows GOARCH=amd64 go vet ./...` 与 `CGO_ENABLED=0 go test -count=1 ./internal/engines ./internal/noderuntime ./cmd/bp-worker`。测试覆盖真实 Unix Socket 到 loopback TCP 的数据往返、临时进程组终止、Docker 临时标签与网络清理。
