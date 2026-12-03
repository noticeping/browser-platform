# Agent Note: v3 临时自动化会话五轴解耦架构与运行时边界

Status: implemented

## Problem

外部并发脚本（如 `puppeteer-core`、Playwright 自动化任务）需要高并发、结构化 DOM 读写与即用即毁的隔离浏览器实例，而既有持久化受管浏览器（`.bpbundle v1`、账号轮转、`/mcp` 视觉键鼠操控）面向长期养号与人机协同场景，存在四类架构冲突：

1. **状态与风险耦合**：若直接在持久浏览器上开放 CDP，脚本会污染已登录账号 Cookie、触发胶囊封存竞争，且主力养号节点可能被高并发脚本耗尽内存。
2. **显示与生命周期强绑定**：后台批量脚本不需要 `Xvnc`/`Selkies` 渲染开销，也不应被持久化 `node.db` 或 `center.db` 记录并带入重连/灾备流程。
3. **跨层资源泄漏风险**：浏览器与显示进程均会派生子进程，Docker 临时容器若混用持久浏览器标签会误入 `Reattach` 接管逻辑；节点崩溃或客户端静默断开会残留孤儿进程、容器、私有网络与临时目录。
4. **控制面安全边界**：直接暴露浏览器调试 TCP 端口或允许 OAuth 令牌建会话、或令牌吊销不即时中断活跃 WebSocket，都会扩大攻击面。

## Decision

系统按「浏览器内核 × 控制协议 × 显示驱动 × 代理/指纹 × 执行形态」五轴解耦实现临时自动化会话，对外接口与协议保持演进中性，内部实现严格保持扁平单路径：

1. **内核与控制通道（`v3/internal/engines` + `v3/internal/noderuntime` + `v3/cmd/bp-worker`）**：
   - `Chromix` 通过 `LaunchInput.Headless` 支持 `--headless=new --disable-gpu`，通过 `LaunchInput.ControlProtocol="cdp"` 启用 `--remote-debugging-port=0 --remote-debugging-address=127.0.0.1` 并生成 `DevToolsActivePort`；`Camoufox` 在当前版本显式拒绝 `Headless` 与 `ControlProtocol="cdp"`。
   - `ParseDevToolsActivePort` 严格校验回环端口范围与 `/devtools/browser/<guid>` 路径前缀以防 SSRF。
   - Docker Tier 1 下 `bp-worker` 经 `BP_CONTROL_SOCKET=/run/bp-display/control.sock` 建立 `0600` 私有 Unix Socket，将流双向桥接至容器内回环 CDP 端口，宿主机零暴露调试 TCP 端口；`bp-node` 仅在宿主机内直连该 Socket（原生模式直连 `127.0.0.1:<port>`）。
2. **先杀后删的跨形态隔离与崩溃回收（`noderuntime/{proc_*,native,docker,sessions}.go`）**：
   - 原生模式为临时浏览器与显示进程各自建立 Unix 进程组，原子写入 `runtime/proc.json`（PGID/PID/创建时间），清理与节点启动扫残均执行「先杀进程组（`SIGTERM` → 等待 → `SIGKILL`），再删目录」；非 Unix 平台保持空操作。
   - Docker Tier 1 临时 `worker` / `relay` 容器仅打 `io.bp.v3.ephemeral_session` 标签且绝不携带持久浏览器 `io.bp.v3.browser_id` 标签，`Reattach` 自动跳过；`CleanupEphemeral` 按标签收敛容器并按会话 ID 去重删除内部隔离网络。
   - 节点侧 `SessionManager` 纯内存管理临时会话（不落 `node.db`），原子预占并发配额并在满额遇 `sessionStopping` 退场会话时最多等待 3 秒释放（避免下游 CDP `Browser.close` 后 200ms 内立即重建撞 `429` 且绝不超物理上限）；时限采用默认 `30m`、初始最长 `2h`、`/extend` 滑动续期窗口 `now + 2h` 且绝对生命周期硬顶 `24h`（配合 `60s` 断线宽限重连）；原生临时进程自发退出时同样补扫进程组；启动共享 `launch.go` 中的代理/Resin relay 与显示驱动准备逻辑，`Capabilities()` 仅对外声明实际支持的 `protocols` 与 `display_modes`（`headless` + 可选 `xvnc`）。
3. **中心零落库网关、配额保护与全链路安全（`v3/internal/sqlstore` + `v3/internal/center/sessions.go`）**：
   - 节点侧 `max_ephemeral_sessions` 保存在中心节点设置中，**全部存量与新入网节点默认值为 `0`**（显式保护主力养号节点，管理员按需在 `/nodes` 开启 `1..64`）；`/settings?tab=policies` 另提供 `automation_sessions_enabled` 协议全局总开关（停用即全量强杀活跃会话并返回 `503 protocol_disabled`，保留节点配额便于一键恢复）。
   - 中心提供协议中性对外接口 `/api/v1/sessions`（`POST`/`GET`/`DELETE`/`/extend` 与 `WSS .../connect`），返回 `ws_url`（同时附带 `cdp_ws_url` 别名）与仅 `xvnc` 模式返回的裸看屏 `view_url`（`/sessions/<sid>/view/`，**零双悬浮窗注入**；`headless` 省略 `view_url` 且访问返回 `404`），并统一返回结构化 `{"code","message"}` 错误；调度命中 `quota_exceeded` 时经已建反向 mTLS 通道实时核对满载节点（当存在 `ActiveClients==0` 退场中会话时短时轮询最多 `1.2s`），消除下游 `await browser.close()` 后零间隔重建的假 `429`。
   - `sqlstore` 为手动 `bpai1.*` 令牌新增 `allow_automation_sessions` 位（默认 `0`），并与受管浏览器范围（含新增 `scope_mode="none"` 硬拒 `/mcp` 403 且禁填密）完全正交，显式拒绝 `bpoa1.*` OAuth 令牌（`403`）；令牌吊销、删除或取消权限时立即通过 `RevokeAutomationSessionsForToken` 掐断活跃 WebSocket 与远端会话（离线节点跳过 15s 隧道等待）。
   - 中心不将临时会话写入 `center.db`；节点心跳上报 `automation_capabilities` 与活跃会话摘要，中心重启后自动重建只读观测与管理员强杀索引（在 `/` 活跃状态条标注 `恢复追踪`）。

## Alternatives considered

- **提前抽象内部协议适配器注册表（`ProtocolAdapter` Registry）**：可以在新增 `bidi` 或其他协议时通过注册表动态分发，降低单点分支数；但当前仅落地 `cdp` 单一协议，提前引入多态注册表与工厂只会增加空壳抽象和阅读跳转成本。我们保留对外 Wire 契约（`/api/v1/sessions`、`protocol` 字段、`ws_url`、`control.sock`、`LaunchInput.ControlProtocol`）的协议中性，待第二个真实协议接入时再抽取内部抽象。
- **直接复用持久化浏览器实例并开放 CDP 开关**：实现路径更短，无需新增 `SessionManager`；但会导致脚本操作与长期养号 Cookie/本地胶囊封存/人机协同状态互相污染，且难以实现毫秒级即用即毁与 `headless` 零显示进程运行。
- **将临时会话持久化写入 `center.db` / `node.db`**：便于中心重启后继续允许原客户端重新取回 `connect_secret`；但临时会话本质上是短命易失资源，落库会带来中心重启孤儿记录清洗复杂性并污染中心灾备快照。改由节点心跳上报摘要重建观测与强杀索引，既保证可运维又保持数据库零膨胀。
- **直接暴露浏览器调试 TCP 端口给外部客户端**：可省去中心/节点双段 WebSocket 代理与 Docker `control.sock` 桥接；但会破坏集群「边缘节点零公网端口、统一经反向 mTLS 收敛」的安全拓扑，且增加端口冲突与未授权访问风险。

## Consequences

- **收益**：
  - 并发自动化脚本可通过标准 `puppeteer-core` / Playwright 经唯一中心入口同时驱动多个 `headless` 与 `xvnc` 临时 `Chromix` 会话，完全复用加密代理池、Resin 粘性账号与指纹模板，且与受管养号浏览器零共享目录与零数据库交叉。
  - 主力养号节点因默认 `max_ephemeral_sessions=0` 获得零误调度保护；节点崩溃、TTL 到期或令牌吊销均可彻底回收进程组/容器/网络与临时目录，无孤儿残留。
  - 控制台只在存在活跃临时会话时展示 `/` 顶部状态条，空闲零噪音。
- **代价与边界**：
  - 中心重启后心跳重建的 `恢复追踪` 会话不再持有原内存 `connect_secret`，仅支持管理员观测、裸看屏与强杀（已断连的外部脚本需重新建会话）。
  - Unix 进程组强杀依赖类 Unix 平台，Windows 仅依赖普通进程终止；`Camoufox` 暂未支持临时 `headless` / `cdp` 会话（需待 BiDi 演进）。
  - 所有临时会话控制流经中心反向 mTLS 隧道转发，高并发吞吐受中心与节点间带宽及节点 `max_ephemeral_sessions` 配额约束。
- **验证证据**：
  - 三端静态门禁：`GOOS=linux/darwin/windows go vet ./...` 与 `./scripts/ci-check.sh` 全部通过。
  - 单元测试：覆盖 `engines`、`noderuntime`（PGID 清理、Docker 标签隔离、`control.sock` 桥接、`SessionManager` 并发配额/宽限/TTL）、`nodeweb`、`sqlstore`、`center`（调度、错误码、WS 代理、令牌联动、心跳恢复、UI 渲染）。
  - 隔离真实端到端实测：使用真实编译的 `bp-center`、`bp-node`、`bp-display`（`Xvnc` + `Openbox`）、真实 `Chromix 157.0.8103.78` 与 `puppeteer-core`，并发运行 `headless` + `xvnc` 双会话，验证 `403/422/429/503` 契约、三态正交令牌（`none` 档 `/mcp` 403）、配额为 `1` 时 `await browser.close()` 后零间隔重建（`334ms` 实测成功）、滑动 `/extend` 窗口封顶、总开关停用即强杀与恢复、并行 DOM 读取/点击/PNG 截图、UI 状态条与裸看屏零悬浮窗注入、断线宽限重连、显式删除、令牌吊销即时断连以及清理后零残留目录与零孤儿进程。
