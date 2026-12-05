# Agent Note: 高延迟节点代理传输池、HTTP/2 CONNECT 多路复用、自动选路与集群跳板（Phase 1 + Phase 2 + Phase 3）

Status: implemented

## Problem

在 [v3.0 胶囊核心与彻底解耦架构](./2026-11-28-v3-decoupled-architecture.md) 交付的多节点代理数据面中，跨区或高 RTT 执行节点访问上游代理存在五处叠加瓶颈：

1. **逐连接串行握手放大 RTT 且缺乏多路复用**：`v3/internal/localrelay` 原实现对浏览器发起的每一条新 TCP 连接都从零建立上游连接，带账密 `SOCKS5` 需串行 4 RTT，`HTTPS` 代理未启用 TLS 会话缓存也不支持 HTTP/2 单连接复用；现代网页突发并发数十个域名时，新 TCP 慢启动与串行握手叠加导致明显卡顿，且 `handleClient` 10s deadline 与上游 `DialTimeout` 缺乏层级协调。
2. **测速口径混杂且存在假阳性**：`v3/internal/nodeweb` 的 `probeProxy` 将“节点→代理纯建连 RTT”与“代理握手 + 目标 CONNECT 耗时”混入同一 `LatencyMs` 字段，且 `socks5ProxyConnect` 失败时仍返回 `OK: true` 与握手前耗时，无法作为自动选路的可组合输入。
3. **单节点覆盖式测速与并发落盘竞态**：`bp-center` 原 `proxy_meta_json` 仅保存单条 `LatestProbe`，跨节点测速互相覆盖，且 `TestProxyViaNode` 在锁外读取旧元数据后再回写，存在并发测速丢失及“边测边改代理配置”后旧结果覆写新配置的竞态。
4. **多 POP / 中转入口难以免维护自动择优**：同一代理拥有多个地理接入点或外部中转入口时，原先只能复制多条重复代理且跨节点搬家后需手工切换；若将节点专属路由写入 `.bpbundle` 又会污染跨机胶囊可移植性。
5. **单入口高延迟代理缺乏集群内自动借道**：当上游代理仅提供单一入口且某个边缘节点直连严重绕路或丢包（如 `bero → renet_tw` 达 `1282 ms`，而集群内另一节点 `hostdzire` 至同一代理仅 `126 ms`、节点间 `177 ms`）时，仅靠备用入口列表仍无法消除跨洲高延迟，且不能为此给节点新增额外暴露端口或经管理中心绕行数据面。

## Decision

按「出口身份（`bp-center` 全局代理）× 节点路由（中心动态决策，绝不写入 `.bpbundle`）× 数据面传输（`v3/internal/localrelay` 与复用内置 TLS 端口的集群跳板）」三层正交解耦演进，完整落地 Phase 1、Phase 2 与 Phase 3：

1. **代理传输接口、代际预热池、纯标准库 `HTTP/2 CONNECT` 与最小 `UpstreamDialer`（`v3/internal/localrelay/transport.go` + `h2_transport.go` + `relay.go`）**：
   - `ModeDirect` 保持在 `Relay.connectTarget` 内直拨，非直连模式收敛到最小接口 `upstreamTransport`（`Probe` / `Connect` / `Reset` / `Close`），并对外暴露复用同一传输栈的最小 `UpstreamDialer`（拒绝 `ModeDirect`）供节点跳板复用；
   - **纯标准库 HTTP/2 CONNECT 多路复用（零新增 `go.mod` 依赖）**：`ModeHTTPS` 默认在 TLS 配置提供 `NextProtos: []string{"h2", "http/1.1"}`；首次握手协商为 `"h2"` 时自动切换至 `h2ConnectClient`（基于 Go 1.26 标准库 `http.Transport` + `Protocols.SetHTTP2(true)`，以 `req.URL.Host = UpstreamAddr` 锚定单条持久连接、`req.Host = target` 作为 RFC 9113 `:authority` 伪头、`io.Pipe()` 封装带 `CloseWrite()` 的 `h2TunnelConn`，并停用 HTTP/1.1 预热池）；通过 `DialContext` 追踪底层 TCP 连接而非包装 `DialTLSContext` 返回值，既让标准库拿到原生 `*tls.Conn` 识别 ALPN `"h2"`，又能在 `Reset()` / `strict_lease` 到期 / `Close()` 时立即切断全部底层连接与活跃流；非 `"h2"` 服务端自动锁定并平滑回退 HTTP/1.1 预热池；
   - **代际隔离按需预热池（HTTP/1.1 & SOCKS5）**：`pooledProxyTransport` 在 `poolMu` 内以 `gen`、`activeUsername`、`inFlight` 与可取消 `refillCtx` 管理空闲热连接与在途补池，所有网络 I/O 无锁执行；懒激活、默认上限 `3` / 最大并发补池 `2` / 空闲 TTL `15s`、`HTTPS` 实例级 `tls.NewLRUClientSessionCache(32)`；连接所有权单向唯一；仅对零有效响应字节的早期空闲断连回退重试 1 次，协议拒绝与超时严禁重试；`DialTimeout` 默认 `10s`，`handleClient` 本地握手限 `5s` 并在上游拨号前延展为 `DialTimeout + 2s`。
2. **统一可组合测速口径与节点间 TCP RTT 探测（`v3/internal/nodeweb/center_control.go` + `proxy_jump.go`）**：
   - `probeProxy` 与 `ProxyProbeResult` 拆清纯建连 `DialMs`（协议无关 TCP RTT）与端到端 `LatencyMs`（含握手与目标 `CONNECT`），预算 `8s dial / 10s total`，并修复 `socks5ProxyConnect` 失败假阳性；
   - 新增内部 mTLS 端点 `POST /_center/probe-tcp`（`5s` 超时），供中心按需测量在线节点到已就绪跳板节点内置 TLS 地址的纯 TCP `DialMs`。
3. **多接入入口、`ResolveProxyRoute` 自动选路与启动无污染注入（`v3/internal/center/proxy_routing.go` + `proxies.go` + `managed.go` + `sessions.go` + `v3/internal/noderuntime`）**：
   - `StructuredProxy` 保留唯一出口身份与凭据，新增 `RouteMode`（`auto` / `direct_only`）、最多 `8` 条 `AlternateEndpoints` 及按 `[node_id][endpoint_id]` 组织的 `EndpointProbes`（向下兼容 `NodeProbes` 与 `LatestProbe`），所有连接/凭据/备用入口变更递增 `ConfigVersion` 并清空旧测速，`recordProxyEndpointProbe` 持 `proxyMetaMu` 锁校验版本后原子合入；
   - 纯函数 `ResolveProxyRoute(proxy, nodeID, jumps)` 优先按纯建连 `DialMs` 比较（缺失时统一回退 `LatencyMs`），内置「默认入口失败则容灾切最快可用候选；均可用时仅当候选 `<= 默认×75%` 且至少省 `>= 40ms` 才切换」的迟滞防震荡策略，对备用入口与集群跳板候选 `JumpRouteCandidate`（代价为 `NodeToJumpMs + JumpToProxyMs`）统一排序；
   - `noderuntime.UnlockMaterial` 与 `/_center/browsers/<id>/start` 新增可选临时字段 `runtime_proxy`，仅用于本次 `prepareSessionRelay`（覆盖 Native / Direct / AIO / Docker Tier 1 `bp-relay`），绝不写入 `node.db` 或封存进 `.bpbundle`；`StartManagedBrowser` 动态解析注入（命中默认入口时省略该字段以保持旧节点兼容）；`POST /api/v1/sessions` 指定 `global_proxy_id` 且未定 `node_id` 时优先选择健康且延迟显著更低（`>= 40ms`）的合格节点再按该节点展开最优入口（含集群跳板）。
4. **集群快节点隐身 HTTP/2 `CONNECT` 跳板、纯内存授权与重连自愈（`v3/internal/nodeweb/proxy_jump.go` + `v3/internal/center/jump_routing.go`）**：
   - **零新端口与隐身安全边界**：跳板服务端直接复用 `bp-node --tls-listen` 已有 HTTPS 端口（同时支持 HTTP/2 `CONNECT` 与 HTTP/1.1 `CONNECT` 回退），仅对 `r.TLS != nil`、节点显式开启 `allow_proxy_jump` 且携带 `Proxy-Authorization` 的请求响应代理逻辑；未开启、非 TLS 或缺少鉴权头一律返回 `404`（不暴露代理特征），鉴权失败返回 `407`；单节点默认硬上限 `256` 条并发隧道流，并支持 `jp<24hex>` 授权 ID 的 Resin `"dot"` 动态后缀透传（仅将后缀转发给上游代理）；仅允许 `managed_builtin`（`TLSListenAddr != ""` 且 `TLSCertState == "ready"`）或直连 `https://` 节点成为跳板，显式拒绝 Caddy 反代节点；
   - **严格单跳防环与按需内存授权**：`jumpCandidatesForNode` 计算跳板端上游延迟时强制传入 `jumps = nil`，从根源保证最多 1 跳、零成环；同时支持在代理元数据 `node_jump_overrides` 中按 `from_node_id -> jump_node_id` 手工指定单节点强制跳板（`reason = "pinned_jump"`，不递增 `ConfigVersion`、保留测速缓存、`direct_only` 作为总闸优先压制、目标跳板离线或关闭时自动平滑降级直连）；跳板授权（`PUT /_center/jump/grants`，默认 `24h` TTL，上限 `48h`）仅驻留于跳板节点内存（绝不落盘 `node.db`），启动/创建会话命中最优或指定跳板时中心按需幂等下发并注入 `runtime_proxy`（下发失败立即平滑降级至非跳板最优路由，绝不阻断浏览器启动），停机、删除、跨节点搬家、失联复活或临时会话结束时即时 `DELETE /_center/jump/grants/<id>` 切断活跃隧道；
   - **跳板重连自愈、定期续期与控制台观测**：节点间 RTT 矩阵持久化于 `center.db:node_jump_probes_json`（`10m` 缓存窗口、并发 `4`、单次刷新预算 `12s`），并在单代理「全部在线节点」测通、开启跳板保存配置或点击 `/nodes`「刷新节点间跳板延迟」（`POST /nodes/jump-probes`）时更新；跳板节点重启或网络抖动重建反向 `mTLS` 隧道时，`handleNodeTunnel` 触发去抖（`2s`）的 `scheduleJumpGrantResync`，核验归属浏览器/会话仍存活后自动幂等重下发内存授权，`centerStateBackupLoop` 同步按 `12h` 阈值定期续期；`/nodes` 展示 `跳板就绪`/`跳板待就绪` 徽章与 `allow_proxy_jump` 开关，`/proxies` 与 `/browsers/<id>` 直观呈现跳板路径与合成延迟。

## Alternatives considered

- **直接由 `bp-center` 经反向 mTLS 隧道转发慢节点的浏览器代理流量**：最强理由是复用既有中心通道、零新端口且无需改节点间拓扑；但浏览器并发页面资源与媒体流量极大，数据面绕中心会打满管理中心带宽并拖垮控制面与看屏，因此坚持数据面节点直连或节点间跳板中转、不经中心转发。
- **在 `v3/go.mod` 引入 `golang.org/x/net/http2` 实现 HTTP/2 CONNECT 客户端**：最强理由是可显式持有底层 `http2.ClientConn`；但 Go 1.26 标准库 `net/http` 已原生支持 `Protocols.SetHTTP2(true)` 与 RFC 9113 HTTP/2 `CONNECT` 隧道，使用标准库零外部依赖且二进制体积无明显膨胀。
- **在创建/搬家时把选中的节点专属入口或跳板地址直接写回 `node.db:browsers` 和 `.bpbundle`**：最强理由是无需新增启动时 `runtime_proxy` 协议字段；但会将具体节点的临时路由或短生命周期跳板凭据焊死进跨机胶囊，搬家或授权吊销后直接失效，因此通过无污染的 `runtime_proxy` 在每次启动时按当前节点动态选路。
- **预热连接在 `CONNECT` 任意错误或超时时统一回退现拨重试**：最强理由是实现更短、对偶发网络抖动容错率更高；但请求已送达对端后遇超时或 403/407 拒绝再重试可能对动态代理触发重复计费或重复建连，因此严格收窄到零响应字节的早期空闲断连。
- **在同步表单的批量巡检条中无上限支持「全部启用代理 × 全部在线节点」全矩阵同步执行**：最强理由是一次点击刷满任意规模集群；但工作集随 `代理数 × 节点数` 乘积膨胀，容易击穿 30s HTTP 窗口并放大隧道负载，因此顶部批量巡检条支持多选在线节点但硬性限制单次最多 `24` 项（`代理 × 节点`，并发 `4`、预算 `25s`），同时将单代理多节点测通合并入「编辑 → 路由与跳板」子 Tab 并支持草稿规则下的临时 60s 短命跳板真实穿透端到端延时对比。
- **为集群跳板新增独立代理端口、走 Caddy 反代或将跳板授权持久化进 `node.db`**：最强理由是端口职责分离、兼容 Caddy 节点且跳板重启免中心重推；但新增公网端口会破坏现有部署矩阵与防火墙配置，Caddy 标准反代不向 HTTP 后端透传 `CONNECT` 隧道，而将含上游代理账密的临时跳板授权落盘 `node.db` 会违背「上游代理池单一收口于 `center.db`、边缘节点零额外落盘凭据」边界，因此坚持复用内置 `--tls-listen`、拒绝 Caddy、仅驻内存并由中心隧道重连自动自愈重推。
- **用透明 TCP 转发（节点仅透传原始字节到上游代理）替代节点终结 HTTP/2 `CONNECT` + 复用 `UpstreamDialer`**：最强理由是跳板不解包上游代理协议；但慢节点仍需跨高 RTT 链路与上游代理逐连接串行完成 SOCKS5/HTTP 握手且无法享受 HTTP/2 单连接多路复用，同时无法在跳板侧按授权动态拼接上游凭据与复用近端预热池，因此由跳板终结节点间 HTTP/2 `CONNECT` 并在近端复用 `localrelay.UpstreamDialer` 拨号上游代理。

## Consequences

- **收益**：
  - 零外部依赖获得 `HTTPS` ALPN 自动协商 `HTTP/2 CONNECT` 单连接多路复用与 `SOCKS5`/`HTTP`/`HTTPS` 代际预热池（覆盖 Native / Direct / AIO / Docker Tier 1 `bp-relay`）；
  - 多地区 POP、外部 H2 中转入口与集群内高带宽快节点跳板在同一代理与统一 `ResolveProxyRoute` 引擎下按节点自动择优、默认失败自动容灾，跨节点搬家自动重选路线且零污染 `.bpbundle`；
  - 集群跳板零新增端口、对外 `404` 隐身、零落盘凭据、单跳无环、支持 Resin 粘性后缀与重启隧道自动自愈，实测可将跨区慢节点至单入口上游代理的建连延迟从秒级拉低至百毫秒级。
- **代价与运维边界**：
  - 活跃 HTTP/1.1 或 SOCKS5 实例默认维持最多 `3` 条 `15s` 空闲预热连接（按 TCP 建连计费的特殊代理需配置 `DisableWarmPool` 关闭）；协商为 `h2` 的 `HTTPS` 代理（含跳板链路）自动停用 HTTP/1.1 预热池；
  - 备用接入入口单代理封顶 `8` 个，单代理全在线节点测通设 `25s` 总超时与并发 `4` 上限；节点间跳板 RTT 刷新设 `10m` 缓存、`12s` 总预算与并发 `4` 上限；
  - 成为跳板节点需节点已启用内置自动 HTTPS（`--tls-listen` 且证书 `ready`）或直连 `https://` 监听，不适用于 Caddy 443 反代模式；跳板重启瞬间的在途请求会随连接断开由浏览器重试，重连后中心 `2s` 内自动补发内存授权恢复新流；单跳板节点默认上限 `256` 条并发隧道流。
- **验证证据**：
  - Phase 1/2 专项 `-race` 实测全部通过：真实 TLS+H2 `CONNECT` 代理验证多域名复用单条 TCP、Resin 动态后缀、`403 X-Resin-Error` 零重试、`SetRound`/`strict_lease` 即时断流与 HTTP/1.1 自动回退；真实 loopback SOCKS5/HTTP/HTTPS 预热池与零字节断连回退；`ResolveProxyRoute` 迟滞/容灾/跳板槽、`ConfigVersion` 防覆写、无污染 `runtime_proxy` 注入、临时会话低延迟亲和；
  - Phase 3 专项 `-race` 实测全部通过：`TestProxyJumpHTTP2ConnectStealthSuffixAndRevocation`（真实 TLS+HTTP/2 `CONNECT`、未开启/无鉴权 `404` 隐身、错密 `407`、Resin `"dot"` 后缀透传、256 并发流控、停用/吊销瞬时断流与 `POST /_center/probe-tcp`）与 `TestProxyJumpEndToEndProbeRoutingGrantSelfHealAndRevocation`（真实双节点 mTLS + HTTPS/H2 完整闭环：节点间 RTT 探测、自动选中快节点跳板、无污染 `runtime_proxy` 启动与真实穿透、跳板隧道断开重连自动重下发自愈、停机/关开关即时吊销、`/nodes` + `/proxies` + `/browsers/<id>` + `POST /nodes/jump-probes` 页面渲染）；
  - 全量 `./scripts/ci-check.sh`（跨三端 `go vet`、全部 26 个 Go 包单测、零 `else`/零 `any`、JS 语法检查、14 个跨平台静态构建）与 `npm run verify-notes` 全部通过。
