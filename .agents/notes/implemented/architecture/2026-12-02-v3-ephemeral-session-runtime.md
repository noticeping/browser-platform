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
   - `ChromixPlugin` 与 `CamoufoxPlugin` 通过可选 `AutomationPlugin.ControlProtocols()` 声明 `cdp` / `bidi`，`DefaultAutomationPlugins()` 是引擎与协议解析的唯一事实源。`Chromix` 仍以 `--headless=new --disable-gpu` 启动无头模式，并在 CDP 模式生成 `DevToolsActivePort`；`Camoufox` 在无头模式添加 `--headless`，BiDi 模式写入 `remote.active-protocols: 1`、添加 `--remote-debugging-port=0` 并生成 `WebDriverBiDiServer.json`。持久化 Camoufox 的默认参数与环境不包含这些临时自动化设置。
   - `ParseDevToolsActivePort` 严格校验 CDP 回环端口范围与 `/devtools/browser/<guid>` 路径前缀；`ParseWebDriverBiDiServer` 严格校验 JSON、端口范围，并将主机限定为 `127.0.0.1` 或 `localhost`。控制端点统一通过固定回环 IP 拨号，`localhost` 在 IPv4 失败时直拨 IPv6 回环，升级请求重写路径与 Host 并清除 Origin、凭据和转发头。
   - Docker Tier 1 下 `bp-worker` 按声明协议解析端点，在 `BP_CONTROL_SOCKET=/run/bp-display/control.sock` 建立 `0600` 私有 Unix Socket，将流双向桥接至容器内回环端口，宿主机零暴露调试 TCP 端口。端点文件缺失或处于半写状态时按 `25ms` 轮询，最长等待 `15s`。Native 与 Docker worker 的 `headless` 浏览器进程均不继承宿主机 `DISPLAY`；`bp-node` 仅在宿主机内直连该 Socket（原生模式直连 `127.0.0.1:<port>`）。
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

- **为控制协议再建动态适配器注册表**：注册表可以在继续增加协议时动态分派，并把每种端点解析器封装在独立适配器中；当前引擎能力只有两个静态插件，`AutomationPlugin` 列表已能提供唯一的引擎/协议解析来源，而 L2 的 CDP 与 BiDi 文件格式只需直接分派。再建注册表会增加工厂与间接层，因此保留简单接口和显式协议分支。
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
  - Unix 进程组强杀依赖类 Unix 平台，Windows 仅依赖普通进程终止；Camoufox 的 BiDi 能力已接入 L1/L2 与 Docker worker，临时会话运行时、节点代理与中心调度仍由后续切片接通。
  - 所有临时会话控制流经中心反向 mTLS 隧道转发，高并发吞吐受中心与节点间带宽及节点 `max_ephemeral_sessions` 配额约束。
- **验证证据**：
  - 三端静态门禁：`GOOS=linux/darwin/windows go vet ./...` 与 `./scripts/ci-check.sh` 全部通过。
  - 单元测试：覆盖 `engines`、`noderuntime`（PGID 清理、Docker 标签隔离、`control.sock` 桥接、`SessionManager` 并发配额/宽限/TTL）、`nodeweb`、`sqlstore`、`center`（调度、错误码、WS 代理、令牌联动、心跳恢复、UI 渲染）。
  - 隔离真实端到端实测：使用真实编译的 `bp-center`、`bp-node`、`bp-display`（`Xvnc` + `Openbox`）、真实 `Chromix 157.0.8103.78` 与 `puppeteer-core`，并发运行 `headless` + `xvnc` 双会话，验证 `403/422/429/503` 契约、三态正交令牌（`none` 档 `/mcp` 403）、配额为 `1` 时 `await browser.close()` 后零间隔重建（`334ms` 实测成功）、滑动 `/extend` 窗口封顶、总开关停用即强杀与恢复、并行 DOM 读取/点击/PNG 截图、UI 状态条与裸看屏零悬浮窗注入、断线宽限重连、显式删除、令牌吊销即时断连以及清理后零残留目录与零孤儿进程。
