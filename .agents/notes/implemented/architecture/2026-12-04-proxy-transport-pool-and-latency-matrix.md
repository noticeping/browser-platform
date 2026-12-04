# Agent Note: 高延迟节点代理传输池、HTTP/2 CONNECT 多路复用与自动选路（Phase 1 + Phase 2）

Status: implemented

## Problem

在 [v3.0 胶囊核心与彻底解耦架构](./2026-11-28-v3-decoupled-architecture.md) 交付的多节点代理数据面中，跨区或高 RTT 执行节点访问上游代理存在四处叠加瓶颈：

1. **逐连接串行握手放大 RTT 且缺乏多路复用**：`v3/internal/localrelay` 原实现对浏览器发起的每一条新 TCP 连接都从零建立上游连接，带账密 `SOCKS5` 需串行 4 RTT，`HTTPS` 代理未启用 TLS 会话缓存也不支持 HTTP/2 单连接复用；现代网页突发并发数十个域名时，新 TCP 慢启动与串行握手叠加导致明显卡顿，且 `handleClient` 10s deadline 与上游 `DialTimeout` 缺乏层级协调。
2. **测速口径混杂且存在假阳性**：`v3/internal/nodeweb` 的 `probeProxy` 将“节点→代理纯建连 RTT”与“代理握手 + 目标 CONNECT 耗时”混入同一 `LatencyMs` 字段，且 `socks5ProxyConnect` 失败时仍返回 `OK: true` 与握手前耗时，无法作为自动选路的可组合输入。
3. **单节点覆盖式测速与并发落盘竞态**：`bp-center` 原 `proxy_meta_json` 仅保存单条 `LatestProbe`，跨节点测速互相覆盖，且 `TestProxyViaNode` 在锁外读取旧元数据后再回写，存在并发测速丢失及“边测边改代理配置”后旧结果覆写新配置的竞态。
4. **多 POP / 中转入口难以免维护自动择优**：同一代理拥有多个地理接入点或外部中转入口时，原先只能复制多条重复代理且跨节点搬家后需手工切换；若将节点专属路由写入 `.bpbundle` 又会污染跨机胶囊可移植性。

## Decision

按「出口身份（`bp-center` 全局代理）× 节点路由（中心动态决策，绝不写入 `.bpbundle`）× 数据面传输（`v3/internal/localrelay`）」三层正交解耦演进，完整落地 Phase 1 与 Phase 2：

1. **代理传输接口、代际预热池与纯标准库 `HTTP/2 CONNECT`（`v3/internal/localrelay/transport.go` + `h2_transport.go` + `relay.go`）**：
   - `ModeDirect` 保持在 `Relay.connectTarget` 内直拨，非直连模式收敛到最小接口 `upstreamTransport`（`Probe` / `Connect` / `Reset` / `Close`）；
   - **纯标准库 HTTP/2 CONNECT 多路复用（零新增 `go.mod` 依赖）**：`ModeHTTPS` 默认在 TLS 配置提供 `NextProtos: []string{"h2", "http/1.1"}`；首次握手协商为 `"h2"` 时自动切换至 `h2ConnectClient`（基于 Go 1.26 标准库 `http.Transport` + `Protocols.SetHTTP2(true)`，以 `req.URL.Host = UpstreamAddr` 锚定单条持久连接、`req.Host = target` 作为 RFC 9113 `:authority` 伪头、`io.Pipe()` 封装 `h2TunnelConn`，并停用 HTTP/1.1 预热池）；通过 `DialContext` 追踪底层 TCP 连接而非包装 `DialTLSContext` 返回值，既让标准库拿到原生 `*tls.Conn` 识别 ALPN `"h2"`，又能在 `Reset()` / `strict_lease` 到期 / `Close()` 时立即切断全部底层连接与活跃流；非 `"h2"` 服务端自动锁定并平滑回退 HTTP/1.1 预热池；
   - **代际隔离按需预热池（HTTP/1.1 & SOCKS5）**：`pooledProxyTransport` 在 `poolMu` 内以 `gen`、`activeUsername`、`inFlight` 与可取消 `refillCtx` 管理空闲热连接与在途补池，所有网络 I/O 无锁执行；懒激活、默认上限 `3` / 最大并发补池 `2` / 空闲 TTL `15s`、`HTTPS` 实例级 `tls.NewLRUClientSessionCache(32)`；连接所有权单向唯一；仅对零有效响应字节的早期空闲断连回退重试 1 次，协议拒绝与超时严禁重试；`DialTimeout` 默认 `10s`，`handleClient` 本地握手限 `5s` 并在上游拨号前延展为 `DialTimeout + 2s`。
2. **统一可组合测速口径（`v3/internal/nodeweb/center_control.go`）**：
   - `probeProxy` 与 `ProxyProbeResult` 拆清纯建连 `DialMs`（协议无关 TCP RTT）与端到端 `LatencyMs`（含握手与目标 `CONNECT`），预算 `8s dial / 10s total`，并修复 `socks5ProxyConnect` 失败假阳性。
3. **多接入入口、`ResolveProxyRoute` 自动选路与启动无污染注入（`v3/internal/center/proxy_routing.go` + `proxies.go` + `managed.go` + `sessions.go` + `v3/internal/noderuntime`）**：
   - `StructuredProxy` 保留唯一出口身份与凭据，新增 `RouteMode`（`auto` / `direct_only`）、最多 `8` 条 `AlternateEndpoints` 及按 `[node_id][endpoint_id]` 组织的 `EndpointProbes`（向下兼容 `NodeProbes` 与 `LatestProbe`），所有连接/凭据/备用入口变更递增 `ConfigVersion` 并清空旧测速，`recordProxyEndpointProbe` 持 `proxyMetaMu` 锁校验版本后原子合入；
   - 纯函数 `ResolveProxyRoute(proxy, nodeID, jumps)` 优先按纯建连 `DialMs` 比较（缺失时统一回退 `LatencyMs`），内置「默认入口失败则容灾切最快可用候选；均可用时仅当候选 `<= 默认×75%` 且至少省 `>= 40ms` 才切换」的迟滞防震荡策略，并预留 `JumpRouteCandidate` 槽位供 Phase 3 集群快节点跳板零返工接入；
   - `noderuntime.UnlockMaterial` 与 `/_center/browsers/<id>/start` 新增可选临时字段 `runtime_proxy`，仅用于本次 `prepareSessionRelay`（覆盖 Native / Direct / AIO / Docker Tier 1 `bp-relay`），绝不写入 `node.db` 或封存进 `.bpbundle`；`StartManagedBrowser` 动态解析注入（命中默认入口时省略该字段以保持旧节点兼容）；`POST /api/v1/sessions` 指定 `global_proxy_id` 且未定 `node_id` 时优先选择健康且延迟显著更低（`>= 40ms`）的合格节点再按该节点展开最优入口；
   - `/proxies` 控制台按现存节点过滤排序展示自动选中入口及多入口延迟明细 tooltip，支持单代理「全部在线节点」多入口对比（并发 `4`、预算 `25s`）与备用入口增删编辑；`/browsers/<id>` 同步展示预计选路摘要。

## Alternatives considered

- **直接由 `bp-center` 经反向 mTLS 隧道转发慢节点的浏览器代理流量**：最强理由是复用既有中心通道、零新端口且无需改节点间拓扑；但浏览器并发页面资源与媒体流量极大，数据面绕中心会打满管理中心带宽并拖垮控制面与看屏，因此坚持数据面不经中心转发。
- **在 `v3/go.mod` 引入 `golang.org/x/net/http2` 实现 HTTP/2 CONNECT 客户端**：最强理由是可显式持有底层 `http2.ClientConn`；但 Go 1.26 标准库 `net/http` 已原生支持 `Protocols.SetHTTP2(true)` 与 RFC 9113 HTTP/2 `CONNECT` 隧道，使用标准库零外部依赖且二进制体积无明显膨胀。
- **在创建/搬家时把选中的节点专属入口直接写回 `node.db:browsers` 和 `.bpbundle`**：最强理由是无需新增启动时 `runtime_proxy` 协议字段；但会将具体节点的临时路由焊死进跨机胶囊，搬家或网络变化后容易残留失效中转入口，因此通过无污染的 `runtime_proxy` 在每次启动时按当前节点动态选路。
- **预热连接在 `CONNECT` 任意错误或超时时统一回退现拨重试**：最强理由是实现更短、对偶发网络抖动容错率更高；但请求已送达对端后遇超时或 403/407 拒绝再重试可能对动态代理触发重复计费或重复建连，因此严格收窄到零响应字节的早期空闲断连。
- **在同步表单的批量巡检条中支持「全部启用代理 × 全部在线节点」全矩阵同步执行**：最强理由是一次点击刷满整张表；但工作集随 `代理数 × 节点数` 乘积膨胀，容易击穿 30s HTTP 窗口并放大隧道负载，因此仅对单代理开放同步全在线节点对比，多代理批量巡检保持单在线节点。

## Consequences

- **收益**：
  - 零外部依赖获得 `HTTPS` ALPN 自动协商 `HTTP/2 CONNECT` 单连接多路复用与 `SOCKS5`/`HTTP`/`HTTPS` 代际预热池（覆盖 Native / Direct / AIO / Docker Tier 1 `bp-relay`）；
  - 多地区 POP 或外部 H2 中转入口可在同一代理下按节点自动择优、默认失败自动容灾，跨节点搬家自动切路线且零污染 `.bpbundle`；
  - 纯函数 `ResolveProxyRoute` 与 `DialMs` 矩阵已为 Phase 3 集群快节点原生跳板预留完整接口，无需重构数据模型与选路引擎。
- **代价与运维边界**：
  - 活跃 HTTP/1.1 或 SOCKS5 实例默认维持最多 `3` 条 `15s` 空闲预热连接（按 TCP 建连计费的特殊代理需配置 `DisableWarmPool` 关闭）；协商为 `h2` 的 `HTTPS` 代理自动停用 HTTP/1.1 预热池；
  - 备用接入入口单代理封顶 `8` 个，单代理全在线节点测通设 `25s` 总超时与并发 `4` 上限；
  - 对未配置备用 POP、且跨洲直连严重丢包/绕路的单入口代理（如 `bero → renet_tw`），仍需后续 Phase 3 集群快节点跳板补齐自动借道能力。
- **验证证据**：
  - 专项 `-race` 实测全部通过：真实 TLS+H2 `CONNECT` 代理验证多域名复用单条 TCP、Resin 动态后缀、`403 X-Resin-Error` 零重试、`SetRound`/`strict_lease` 即时断流与 HTTP/1.1 自动回退；真实 loopback SOCKS5/HTTP/HTTPS 预热池与零字节断连回退；`ResolveProxyRoute` 迟滞/容灾/跳板槽、`ConfigVersion` 防覆写、无污染 `runtime_proxy` 注入、临时会话低延迟亲和及 `/proxies` 与 `/browsers/<id>` 端到端页面渲染；
  - 全量 `./scripts/ci-check.sh`（跨三端 `go vet`、全部 26 个 Go 包单测、零 `else`/零 `any`、JS 语法检查、14 个跨平台静态构建）与 `npm run verify-notes` 全部通过。
