# Agent Note: v3 临时自动化会话五轴解耦架构与运行时边界

Status: implemented

## Problem

外部并发脚本（如 `puppeteer-core`、Playwright 自动化任务）需要高并发、结构化 DOM 读写、多内核反检测选择（`Chromix + CDP` 与 `Camoufox + WebDriver BiDi`）及即用即毁的隔离浏览器实例，而既有持久化受管浏览器（`.bpbundle v1`、账号轮转、`/mcp` 视觉键鼠操控）面向长期养号与人机协同场景，存在四类架构冲突：

1. **状态与风险耦合**：若直接在持久浏览器上开放远程调试协议，脚本会污染已登录账号 Cookie、触发胶囊封存竞争，且主力养号节点可能被高并发脚本耗尽内存。
2. **显示与生命周期强绑定**：后台批量脚本不需要 `Xvnc`/`Selkies` 渲染开销，也不应被持久化 `node.db` 或 `center.db` 记录并带入重连/灾备流程。
3. **跨层资源泄漏与协议耦合风险**：浏览器与显示进程均会派生子进程，Docker 临时容器若混用持久浏览器标签会误入 `Reattach` 接管逻辑；将 CDP 与 Chromix 路径/Host/解析硬编码在运行时与调度层会导致接入 `Camoufox + WebDriver BiDi` 时出现跨层散弹修改。
4. **控制面安全边界**：直接暴露浏览器调试 TCP 端口、允许 OAuth 令牌建会话、或令牌吊销不即时中断活跃 WebSocket，都会扩大攻击面。

## Decision

系统按「浏览器内核 × 控制协议 × 显示驱动 × 代理/指纹 × 执行形态」五轴解耦，并按 L1–L4 四层清晰分层实现临时自动化会话，对外接口与协议保持演进中性，内部实现严格保持扁平单路径：

1. **L1 引擎能力单一事实源（`v3/internal/engines/{automation,engines}.go`）**：
   - `ChromixPlugin` 与 `CamoufoxPlugin` 通过可选 `AutomationPlugin.ControlProtocols()` 声明支持的协议（`cdp` / `bidi`），`DefaultAutomationPlugins()` 与 `ResolveAutomationTarget(engine, protocol)` 是引擎/协议解析的唯一事实源（`("", "") -> chromix+cdp`，`("camoufox", "") -> camoufox+bidi`，`("", "bidi") -> camoufox+bidi`，跨组合冲突直接返回 `400 invalid_request`）。
   - `Chromix` 在无头模式注入 `--headless=new --disable-gpu`，CDP 模式生成 `DevToolsActivePort`；`Camoufox` 在无头模式追加 `--headless`，BiDi 模式在 `CAMOU_PREFS` 写入 `remote.active-protocols: 1`、追加 `--remote-debugging-port=0` 并生成 `WebDriverBiDiServer.json`（完整保留 `navigator.webdriver === false` 与 C++ 级指纹伪装；持久化 Camoufox 的参数与环境字节不变）。
2. **L2 协议端点解析、零 DNS 双栈回环拨号与升级改写（`v3/internal/noderuntime/control_endpoint.go` + `v3/cmd/bp-worker`）**：
   - `ParseControlEndpoint(protocol, raw)` 按协议分派：`ParseDevToolsActivePort` 严格校验回环端口与 `/devtools/browser/<guid>` 路径；`ParseWebDriverBiDiServer` 严格校验端口范围并将 `ws_host` 限定为 `"127.0.0.1"` 或 `"localhost"`（保留未知字段前向兼容、路径固定 `/session`）。
   - `ControlEndpoint.DialLoopback(ctx)` 直接按固定回环 IP 拨号（`localhost` 先 `127.0.0.1` 失败再直拨 `[::1]`，全程零 DNS 解析），`RewriteUpgrade(outbound)` 统一重写路径、`Host: <host>:<port>` 并剥离 `Origin`/`Cookie`/`Authorization` 及转发头。
   - Docker Tier 1 下 `bp-worker` 协议无关地解析控制端点（缺失或半写 JSON 按 `25ms` 轮询最长 `15s`），在 `BP_CONTROL_SOCKET=/run/bp-display/control.sock` 建立 `0600` 私有 Unix Socket 双向桥接至容器内回环端口，宿主机零暴露调试 TCP 端口；Native 与 Docker worker 的 `headless` 浏览器进程均显式移除继承的 `DISPLAY`。
3. **L3 先杀后删的协议无关运行时与崩溃回收（`noderuntime/{proc_*,native,docker,sessions}.go` + `nodeweb/sessions.go`）**：
   - 原生模式为临时浏览器与显示进程各自建立 Unix 进程组，原子写入 `runtime/proc.json`，清理与节点启动扫残均执行「先杀进程组（`SIGTERM` → 等待 → `SIGKILL`），再删目录」；Docker Tier 1 临时 `worker`/`relay` 容器仅打 `io.bp.v3.ephemeral_session` 标签且不携带 `io.bp.v3.browser_id`，`Reattach` 自动跳过，`CleanupEphemeral` 按标签清理容器与内部隔离网络。
   - 受管浏览器的回环自动化统一由无状态 `ProtocolTarget` 提供。每个动作建立短 WebSocket 并在动作结束后关闭；CDP 先附加优先选出的顶层页面，BiDi 每次短连接执行 `session.new`、选择顶层 browsing context 并在结束前发送 `session.end`。客户端帧使用随机掩码，处理扩展长度、分片及 Ping/Pong。FP5 通过 CDP `Target.createTarget` 或 BiDi 后台 `browsingContext.create` 建立隐藏标签，在原协议会话内关闭该标签，保持前台 URL 与焦点不变。管理器优先发协议关闭并等待进程退出，控制端点不可用或协议关闭失败时回退到进程句柄；直接桌面与临时浏览器进程设置有限 `Cmd.WaitDelay`，避免退出时继承日志管道的子进程阻塞进程组回收。
   - `SessionManager` 纯内存管理临时会话（不落 `node.db`），从 `engines.DefaultAutomationPlugins()` 初始化插件表，`Capabilities()` 通过 `AutomationPlugin` 接口动态生成 `engine_protocols`（与已安装引擎列表 `installed_engines` 正交）和 `display_modes`；并发配额在满额遇 `sessionStopping` 退场会话时最多等待 `3s` 释放，时限采用默认 `30m`、初始最长 `2h`、`/extend` 滑动续期窗口 `now + 2h` 且绝对生命周期硬顶 `24h`（配合 `60s` 断线宽限重连）。
4. **L4 中心零落库网关、`engine_protocols` 调度与全链路安全（`v3/internal/sqlstore` + `v3/internal/center/sessions.go`）**：
   - 节点 `max_ephemeral_sessions` 默认 `0`（显式保护主力养号节点，管理员在 `/nodes` 开启 `1..64`）；`/settings?tab=policies` 提供 `automation_sessions_enabled` 协议总开关（停用即全量强杀活跃会话并返回 `503 protocol_disabled`，保留节点配额便于一键恢复）。
   - `/api/v1/sessions`（`POST`/`GET`/`DELETE`/`/extend` 与 `WSS .../connect`）仅返回唯一规范字段 `ws_url` 及仅 `xvnc` 模式返回的裸看屏 `view_url`（`/sessions/<sid>/view/`，零双悬浮窗注入；`headless` 省略 `view_url` 且访问返回 `404`）；节点调度按心跳 `engine_protocols[engine]` 与 `installed_engines` 正交校验（严格区分 `no_eligible_node` 与 `engine_not_installed`），命中 `quota_exceeded` 时经反向 mTLS 实时核对满载节点（存在 `ActiveClients==0` 退场中会话时短时轮询最多 `1.2s`），消除下游 `await browser.close()` 后零间隔重建的假 `429`。
   - `sqlstore` 为手动 `bpai1.*` 令牌提供与受管范围（含 `scope_mode="none"` 硬拒 `/mcp` 403 且禁填密）完全正交的 `allow_automation_sessions` 位及单令牌并发上限 `max_automation_sessions`（`0` 不限，`1–64`，中心以 `autoTokenInflight` 原子预占防并发 TOCTOU 超发并复用空闲退场核对，超限返回 `429 token_quota_exceeded`），显式拒绝 `bpoa1.*` OAuth 令牌（`403`）；吊销、删除或取消权限时立即通过 `RevokeAutomationSessionsForToken` 掐断活跃 WebSocket 与远端会话。
   - 新增只读探测接口 `GET /api/v1/sessions/capabilities`（纯内存汇总在线且 `max_ephemeral_sessions > 0` 节点的引擎交集、配额、资源护栏阈值 `guardrails`、节点可用内存/磁盘与当前令牌剩余额度，触碰资源护栏节点 `available_sessions` 自动归零，绝不泄露 `max_ephemeral_sessions = 0` 的主力养号节点）；复用全局 `BrowserDefaults`（`MinFreeMemMiB` 默认 `512`、`MinFreeDiskMiB` 默认 `2048`）在中心调度（自动与指定 `node_id` 硬过滤）与节点 `SessionManager.Create`（启动前 `osutil.HostStats` 实时复核，补齐 60s 心跳窗口突发并发盲区）双层防 OOM，不足一律返回 `503 insufficient_resources`；活跃会话状态仍零落库并由心跳重建只读观测与强杀索引（`/` 标注 `恢复追踪`），而中心 `session_audits` 表采用「1 会话 1 记录」持久化审计（均使用中心权威时钟 `s.now().Unix()` 避免跨节点时钟偏移，失败直插、成功创建时插行并于结束/心跳对账时幂等收口 `end_reason`，每 200 条按主键索引自动裁剪保留近 `10,000` 条，零心跳增重、零凭据落盘），供控制台 `/audit/sessions` 查询与统计。

## Alternatives considered

- **保留旧版扁平 `protocols` 心跳字段与 `cdp_ws_url` 响应兼容层**：在滚动灰度升级期间保留双字段可容忍旧版节点与旧客户端过渡；但系统处于开发测试期且无线上旧外部客户端依赖，保留扁平回退会引入 `engine_protocols` 缺失分支和双字段响应噪音，反而违背简洁架构约束，因此直接移除旧字段，统一收敛到 `engine_protocols` 与单一 `ws_url`。
- **为控制协议再建动态适配器注册表**：注册表可以在继续增加协议时动态分派并把端点解析器封装在独立工厂中；但当前只有两个静态内核插件，`AutomationPlugin` 接口已提供唯一的引擎/协议解析事实源，L2 的 CDP 与 BiDi 解析直接分派最扁平清晰，避免提前过度抽象。
- **为每个浏览器维持常驻协议连接与重连状态机**：常驻连接可减少高频连续动作的握手开销；但 MCP 动作相互独立，且 BiDi 连接有显式会话生命周期，短连接能让每个操作自行收尾并避免增加并发连接与重连状态，因此按动作连接并关闭。
- **直接复用持久化浏览器实例并开放远程调试开关**：实现路径更短，无需新增 `SessionManager`；但会导致脚本操作与长期养号 Cookie/本地胶囊封存/人机协同状态互相污染，且难以实现毫秒级即用即毁与 `headless` 零显示进程运行。
- **将临时会话持久化写入 `center.db` / `node.db`**：便于中心重启后继续允许原客户端重新取回 `connect_secret`；但临时会话本质上是短命易失资源，落库会带来中心重启孤儿记录清洗复杂性并污染中心灾备快照。

## Consequences

- **收益**：
  - 外部脚本可通过标准 `puppeteer-core` / Playwright 经唯一中心入口同时驱动 `Chromix (cdp)` 与 `Camoufox (bidi)` 的 `headless` / `xvnc` 临时会话，完整复用加密代理池、Resin 粘性账号与指纹模板，且与受管养号浏览器零共享目录与零数据库交叉。
  - L1–L4 四层正交分层后，新增第三种内核或协议仅需实现 `AutomationPlugin` 并在 L2 补对应端点解析，L3/L4 运行时与调度代码无需改动。
  - 主力养号节点因默认 `max_ephemeral_sessions=0` 获得零误调度保护；节点崩溃、TTL 到期或令牌吊销均可彻底回收进程组/容器/网络与临时目录，无孤儿残留。
- **代价与边界**：
  - 中心与节点需同步更新至支持 `engine_protocols` 与单字段 `ws_url` 的版本（无旧 `protocols` / `cdp_ws_url` 向下兼容）。
  - 中心重启后心跳重建的 `恢复追踪` 会话不再持有原内存 `connect_secret`，仅支持管理员观测、裸看屏与强杀。
  - MCP 协议动作会重复执行 WebSocket 握手；BiDi 操作在零 `MOZ_REMOTE_ALLOW_SYSTEM_ACCESS` 父进程特权下运行（`stabilityState` 直接识别 `about:*` 内置页）。静默 FP5 标签只在探针期间存在，协议关闭失败仍由受管进程回收兜底。
  - 类 Unix 平台使用独立进程组排空与强杀，Windows 原生进程通过 `CREATE_SUSPENDED` 绑定 `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` `JobObject` 实现进程树排空与终止（详见 [v3.1 免容器 Mac / Windows 原生桌面运行时](./2026-12-03-v3-1-native-desktop-runtime.md)）；高并发控制流吞吐受中心与节点间 mTLS 带宽及节点 `max_ephemeral_sessions` 配额约束。
- **验证证据**：
  - 三端静态门禁：`GOOS=linux/darwin/windows go vet ./...`、`./scripts/ci-check.sh` 与 `npm run verify-notes` 全部通过。
  - 单元测试：覆盖 `engines`（`AutomationPlugin`、`ResolveAutomationTarget`、Camoufox headless/BiDi 与持久化字节不变）、`noderuntime`（`ParseControlEndpoint`、`DialLoopback`、`RewriteUpgrade`、PGID 清理、Docker 标签隔离、Chromix/Camoufox 完整生命周期）、`cmd/bp-worker`（BiDi 桥接与半写 JSON 重试）、`nodeweb`、`sqlstore` 与 `center`（`EngineProtocols` 调度、`400`/`422`/`429`/`503` 错误码、mTLS 隧道 BiDi WS 代理、令牌联动、心跳恢复、UI 渲染）。
  - `ProtocolTarget` 单测覆盖大帧、协议请求映射、URL 边界、协议停机回退与静默探针分派；在预装内核存在的 Linux 环境中，真实 `Chromix 157` 与 `Camoufox 159` 门禁逐项验证 webdriver、DOM 输入、截图、FP5 隐藏标签回收和浏览器进程退出。
  - 隔离真实双内核 Native 端到端实测：使用真实编译的 `bp-center`、`bp-node`、`bp-display`（`Xvnc` + `Openbox`）、真实 `Chromix 157.0.8103.78` 与 `Camoufox 159.0-beta.43` 及 `puppeteer-core`（同时使用 `protocol: 'cdp'` 与 `protocol: 'webDriverBiDi'`），四并发运行 `chromix+headless`、`chromix+xvnc`、`camoufox+headless`、`camoufox+xvnc`，实测通过 `scope_mode=none` `/mcp` 403 隔离、`camoufox+cdp` 400 校验、响应仅含 `ws_url` 无 `cdp_ws_url`、四路并行 DOM 读写/点击/PNG 截图、双 Camoufox 会话 `navigator.webdriver === false` 与 `America/Los_Angeles` 时区伪装、管理台 `/` 状态条与裸看屏 200/404、Camoufox 断线宽限重连（`pages=2`）、配额为 `1` 时 `await camoufoxBrowser.close()` 后零等待立即重建（`848ms` 完成退出+重建+BiDi 连接校验）以及销毁后零残留目录与零孤儿进程。
  - 隔离真实 Docker Tier 1 `bp-worker` BiDi 桥接与生产容器实测：在真实 Docker Engine 下验证非 Root 容器 `headless` 移除 `DISPLAY`、半写 `WebDriverBiDiServer.json` 重试与跨命名空间 `control.sock` 桥接；并在 `hostdzire` 节点使用生产镜像 `ghcr.io/noticeping/bp-worker:v3-xvnc` + 真实 `Camoufox 159.0-beta.43` 实测通过 `headless`（`2592ms` / `408.7 MiB` / `webdriver=False`）与 `xvnc`（`3557ms` / `502.6 MiB` / `view.sock 200` / `webdriver=False`）双模式及 `browser.close` 零残留退出。
  - 隔离治理与可观测性真实 E2E：真实 `bp-center` + `bp-node` + `Camoufox 159` + `puppeteer-core` 实测通过 `GET /api/v1/sessions/capabilities`、单令牌上限 `=1` 双并发请求原子竞争（精确 `201 + 429 token_quota_exceeded`）、`await browser.close()` 后 `671ms` 零等待重建以及 `/audit/sessions` 完整三态审计与 KPI 渲染。
  - 隔离 Playwright 兼容与资源硬护栏真机 E2E：`playwright-core 1.65.2` + `puppeteer-core 26.0.0` 对真实 `Chromix 157` 与 `Camoufox 159` 实测确认 `chromium.connectOverCDP` 在 `headless` / `xvnc` 下全通过（且验证 Playwright `browser.close()` 仅断开客户端连接、需显式 `DELETE` 释放配额），实证 Playwright `firefox.connect` 不支持外部标准 WebDriver BiDi 端点而 `puppeteer-core` `webDriverBiDi` 完全通过；动态调高 `min_free_mem_mib=65536` 即刻触发 `capabilities` 归零、`POST` 返回 `503 insufficient_resources` 并记入 `/audit/sessions`，恢复 `512` 即刻恢复创建。
