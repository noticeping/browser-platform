# Agent Note: VNC WebSocket 帧完整性与中心隧道并发

Status: implemented

## Problem

`bp-display` 的 VNC 数据泵与 Ping/Pong 控制帧可同时写入同一个 WebSocket 连接，且分帧写入会使帧头和负载交错。客户端扩展长度解析在短扩展长度等于 `127` 时会再次按 64 位长度读取。中心节点看屏请求突发时，反向 mTLS 待命隧道补充速度不足，出现等待超时。Native 显示进程的错误输出也未按实例留存。

## Decision

`bp-display` 通过带互斥锁的 `wsWriter` 构造连续帧并在 15 秒写期限内单次写入。客户端帧长度按 `126`、`127` 标记分支解析，Ping 收到 Pong，Close 收到 Close；每个连接以 20 秒周期发送服务端 Ping。任一数据泵退出后停止保活、关闭两条连接并等待另一数据泵退出。

节点维持 6 个中心隧道工作循环。已认领隧道由内部 HTTP 服务接管后，工作循环立即补建下一条连接。中心保留最多 12 条待命隧道，认领等待为 15 秒，HTTP transport 的空闲连接上限为每节点 16 条、总计 32 条。

Native 显示 socket 的父目录以 `0700` 创建，`display.log` 以 `0600` 打开并连接到显示进程标准错误。父进程在显示进程启动后立即关闭自己的日志文件句柄。

## Alternatives considered

1. **直接替换 TigerVNC 为 KasmVNC 或引入第三方 WebSocket 库（如 `gorilla/websocket`）**：KasmVNC 自带 WebSocket 网关与 WebP 动态编码，第三方 WebSocket 库可直接屏蔽手工帧解析风险。但本次断连实测根因同时位于中心 mTLS 隧道池饿死与 `bp-display` 帧桥接，替换底层 VNC 既无法解决中心转发 5 秒超时，还会带来非官方 Debian 源打包、鉴权/悬浮条重构与额外运行依赖；当前零外部依赖的 `wsWriter` + `switch` 长度解析结构简洁、改动面可控且经 `-race` 回环测试验证。
2. **仅放宽中心 `pool.claim` 超时而不调整节点补给循环**：改动最小，只需调一个常量。但节点每消耗一条隧道后仍硬睡 1 秒且仅有 2 个拨号协程，打开 noVNC 并行加载 25+ 个 ES 模块时依然会引入 5 秒以上的显著卡顿；将补给循环扩至 6 路并在正常认领后立即续建才能从根本上消除并发排队。

## Consequences

WebSocket 控制帧与 VNC 二进制帧通过同一写者保持完整，连接获得周期 Ping，浏览器侧 125、126、127、128 与 70000 字节帧覆盖扩展长度边界。增加的隧道待命容量与认领等待降低 24 路 HTTP 看屏请求加 WebSocket 升级时的连接饥饿。显示进程诊断输出按实例持久化，父进程不保留额外文件描述符。

每节点可保留 12 条待命套接字并维护 6 个拨号工作循环，会增加常驻连接与连接管理开销。`display.log` 每次启动会截断，保留该实例最近一次显示进程输出，并占用实例运行目录空间。

回环测试覆盖长度边界、并发 Ping 与 VNC 输出及服务端 Ping。中心集成测试并发执行 24 个看屏 GET 与一个 WebSocket 升级，并通过 mTLS 隧道验证响应。定向 race 验证命令为 `GOPATH=/tmp/bp-go-work GOMODCACHE=/tmp/bp-go-work/pkg/mod GOCACHE=/tmp/bp-go-cache go test -race -count=1 ./cmd/bp-display ./internal/center ./internal/nodeweb ./internal/noderuntime`。
