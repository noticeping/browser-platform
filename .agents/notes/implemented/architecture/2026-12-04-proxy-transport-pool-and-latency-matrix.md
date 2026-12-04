# Agent Note: 高延迟节点代理传输池与多节点延迟矩阵（Phase 1）

Status: implemented

## Problem

在 [v3.0 胶囊核心与彻底解耦架构](./2026-11-28-v3-decoupled-architecture.md) 交付的多节点代理数据面中，跨区或高 RTT 执行节点访问上游代理存在三处叠加瓶颈，同时缺少面向后续自动选路的可组合延迟观测数据：

1. **逐连接串行握手放大 RTT**：`v3/internal/localrelay` 原实现对浏览器发起的每一条新 TCP 连接都从零建立上游连接，带账密 `SOCKS5` 需串行 4 RTT（TCP + 方法协商 + 账密认证 + CONNECT），`HTTPS` 代理未启用 TLS 会话缓存需 3–4 RTT；且 `handleClient` 固定 10s 本地 deadline 与上游 `DialTimeout` 缺乏层级协调，高延迟加丢包时易触发超时断连。
2. **测速口径混杂且存在假阳性**：`v3/internal/nodeweb` 的 `probeProxy` 将“节点→代理纯建连 RTT”与“代理握手 + 目标 CONNECT 耗时”混入同一 `LatencyMs` 字段，且 `socks5ProxyConnect` 失败时仍返回 `OK: true` 与握手前耗时，无法作为后续自动选路（`RTT(A→J) + RTT(J→P)`）的可组合输入。
3. **单节点覆盖式测速与并发落盘竞态**：`bp-center` 原 `proxy_meta_json` 仅保存单条 `LatestProbe`，跨节点测速互相覆盖，且 `TestProxyViaNode` 在锁外读取旧元数据后再回写，存在并发测速丢失及“边测边改代理配置”后旧结果覆写新配置的竞态。

## Decision

按「出口身份（`bp-center` 全局代理）× 节点路由（中心动态决策，不写入 `.bpbundle`）× 数据面传输（`v3/internal/localrelay`）」三层正交解耦演进，Phase 1 先交付不改网络拓扑即可全局生效的传输底座与多节点测速矩阵：

1. **代理传输接口与代际隔离预热池（`v3/internal/localrelay/transport.go` + `relay.go`）**：
   - `ModeDirect` 保持在 `Relay.connectTarget` 内直拨，不为对称构造空壳实现；非直连模式收敛到最小接口 `upstreamTransport`（`Probe` / `Connect` / `Reset` / `Close`），当前由 `pooledProxyTransport` 实现（为后续 `HTTP/2 CONNECT` 复用与集群跳板预留唯一替换点）；
   - `pooledProxyTransport` 在 `poolMu` 内以单调递增 `gen`、`activeUsername`、`inFlight` 与可取消 `refillCtx` 管理空闲热连接与在途补池，**所有网络拨号与握手均无锁执行**；首次 `Connect` 懒触发按需补池（默认上限 `3`、最大并发补池 `2`、空闲 TTL `15s`），`ModeHTTPS` 启用实例级隔离 `tls.NewLRUClientSessionCache(32)`，`Config` 支持 `DisableWarmPool` 与 `WarmPoolSize` 且向前兼容既有 `relay-config.json`（覆盖 Native / Direct / AIO / Docker Tier 1 `bp-relay`）；
   - **连接所有权单向唯一**：热连接借出即移交 `Relay.conns`，绝不双重登记；`SetRound()` 变更、`strict_lease` 到期、陈旧轮次 `registerConnection` 失败及 `Relay.Close()` 均在释放 `Relay.mu` 后调用 `transport.Reset()`/`Close()` 递增 `gen`、中止在途拨号并关闭空闲连接；
   - **收窄半死连接回退**：仅当连接来自预热池，且写 `CONNECT` 失败或读取首字节前即遇 `io.EOF` / `net.ErrClosed` / `ECONNRESET` / `EPIPE`（零有效协议响应字节、非超时、非协议拒绝）时透明现拨重试 1 次；协议级拒绝（HTTP 非 2xx / SOCKS reply `!= 0`）与超时严禁重试；
   - **分级超时**：`DialTimeout` 默认 `10s`；`handleClient` 本地 SOCKS 握手限 `5s`，进入 `connectTarget` 前延展为 `DialTimeout + 2s`，隧道建立后双端清零 deadline。
2. **统一可组合测速口径（`v3/internal/nodeweb/center_control.go`）**：
   - `probeProxy` 与 `ProxyProbeResult` 新增协议无关的 `DialMs`（纯节点→代理入口 TCP 建连耗时），保留 `LatencyMs` 为端到端代理握手 + 目标 `CONNECT` 总耗时；总预算调整为 `8s dial / 10s total`；
   - 修复 `socks5ProxyConnect` 失败假阳性，与 HTTP/HTTPS 统一返回 `OK: false`、错误原因及已测 `DialMs`/`LatencyMs`。
3. **并发安全多节点测速矩阵与边界收敛（`v3/internal/center/proxies.go` + `/proxies` UI）**：
   - `proxyMetadata` 新增 `ConfigVersion` 与按 `node_id` 索引的 `NodeProbes`，保留 `LatestProbe` 仅为兼容摘要字段（旧数据无 `NodeProbes` 时自动折叠补入）；
   - 编辑代理改动 `Protocol`/`Host`/`Port`/`Auth`/`Username`/`Password`/`UsernameSuffixMode`/`CAPEM` 任一项时，在 `proxyMetaMu` 锁内递增 `ConfigVersion` 并清空 `NodeProbes` 与 `LatestProbe`；仅改 `ExitCountry` 则保留矩阵并重算每条 `CountryMismatch`；
   - `recordProxyProbe` 在 `proxyMetaMu` 临界区内重新加载最新元数据，确认代理未删除且 `ConfigVersion` 未变后原子合并单节点结果；
   - 新增 `TestProxyAcrossOnlineNodes`（服务端实时按 `HasNodeTunnel` 筛选在线节点，总并发上限 `4`、请求超时 `20s`）；`BatchTestProxiesViaNode`（多代理批量巡检）限定单在线节点，显式拒绝 `AllOnlineNodesID` 与离线节点；
   - `/proxies` 控制台按现存节点过滤（屏蔽已删节点）并按「成功优先 + `LatencyMs` 升序 + 节点名」稳定排序展示节点延迟胶囊（tooltip 呈现纯 `DialMs`），单代理测通弹窗首项提供「全部在线节点（对比延迟）」。

## Alternatives considered

- **直接由 `bp-center` 经反向 mTLS 隧道转发慢节点的浏览器代理流量**：最强理由是复用既有中心通道、零新端口且无需改节点间拓扑；但浏览器并发页面资源与媒体流量极大，数据面绕中心会打满管理中心带宽并拖垮控制面与看屏，因此坚持数据面不经中心转发。
- **在 `bp-node` 内直接集成完整 VPN / 多协议科学上网客户端栈**：最强理由是可直连复杂跨境专线协议；但会显著膨胀纯 Go 静态二进制体积、引入复杂非标准协议维护与合规边界问题，因此保持 `localrelay` 聚焦标准通用代理传输，复杂线路交由后续路由层对接外部中转或集群跳板。
- **预热连接在 `CONNECT` 任意错误或超时时统一回退现拨重试**：最强理由是实现更短、对偶发网络抖动容错率更高；但 HTTP/SOCKS `CONNECT` 已送达对端后若遇超时或 403/407 拒绝再重试，可能对动态住宅代理触发重复计费或重复建连，因此严格收窄到零响应字节的早期空闲断连。
- **在同步表单的批量巡检条中支持「全部启用代理 × 全部在线节点」全矩阵同步执行**：最强理由是一次点击刷满整张表；但工作集随 `代理数 × 节点数` 乘积膨胀，容易击穿 30s HTTP 窗口并放大隧道负载，因此 Phase 1 仅对单代理开放同步全在线节点对比，多代理批量巡检保持单在线节点。

## Consequences

- **收益**：
  - 所有既有 `SOCKS5` / `HTTP` / `HTTPS` 代理与全部四种运行形态（Native / Direct / AIO / Docker Tier 1 `bp-relay`）在零拓扑变更下即获得预热池（4 RTT 压至 1 RTT）、TLS 会话复用与高延迟超时容忍；
  - `DialMs`（纯路径 RTT）与并发安全的 `NodeProbes` 矩阵为 Phase 2（`HTTP/2 CONNECT` 与 `ResolveRoute` 自动选路）和 Phase 3（集群快节点跳板）提供了直接可组合的数据基线；
  - `/proxies` 页面一眼可读各节点延迟排序，并彻底修复并发测速覆盖、边测边改脏写及 SOCKS5 假阳性问题。
- **代价与运维边界**：
  - 活跃实例默认维持最多 `3` 条 `15s` 空闲预热连接（空闲实例懒激活不建连）；若上游使用按 TCP 建连即扣费或单连强制换 IP 的特殊代理，需通过 `DisableWarmPool` 关闭预热；
  - 当页面瞬间并发远超预热池水位（如 30+ 新域名）或链路存在严重跨国丢包时，仍需后续 Phase 2 的 `HTTP/2 CONNECT` 多路复用与 Phase 3 的集群跳板进一步治理；
  - 全集群“多代理 × 多节点”自动定时巡检不在 Phase 1 同步表单内提供，避免无意消耗按量代理额度。
- **验证证据**：
  - `localrelay` / `bp-relay` / `nodeweb` / `center` 真实回环与 mTLS 测例全部经 `-race` 跑通（覆盖注入延迟预热提速、零字节空闲断连回退、403/SOCKS 拒绝/超时严禁重试、代际 `SetRound`/`strict_lease` 中止在途拨号、TLS 会话缓存、SOCKS5 `DialMs` 与拒绝失败修复、双在线节点并发测速、`ConfigVersion` 防过期覆写、旧数据折叠及 `/proxies` 渲染排序与全在线节点交互）；
  - 全量 `./scripts/ci-check.sh`（跨三端 `go vet`、全包单测、零 `else`/零 `any`、14 个跨平台二进制构建）与 `npm run verify-notes` 通过。
