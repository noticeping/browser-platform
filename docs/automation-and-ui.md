# 统一控制台信息架构、双模式看屏鉴权与 MCP 自动化

## 一、统一中心控制台与 `uikit` 视觉规范

系统收敛为「`bp-center` 唯一 Web 控制台 + `bp-node` 无头执行节点」架构；管理界面基于 `v3/internal/uikit` 设计令牌（`ocean` / `claude` / `emerald` / `twilight` 四套色板 × 浅色/深色模式、服务端零闪烁注入、`⌘K` 快速跳转及桌面/窄屏自适应）：

1. **多节点管理中心（`bp-center`，唯一管理入口）**：
   - **工作空间**：`浏览器管理`（`/`，有活跃临时自动化会话时在顶部展示紧凑观测状态条，空闲自动隐藏，支持 `xvnc` 裸看屏与 CSRF 强杀；主目录展示受管实例节点归属、运行态（`direct` 本机弹窗实例显示 `桌面运行中` 与 `[协同控制]` / `[桌面打开]` 入口）、人机协同徽章、引擎/会话模式、地区/OS/分辨率（跨 `os_persona` 显示 `⚠` 提示）、代理（含基于中心内存真实授权 `activeJumpGrants` 区分的 `实走跳板 ↗ <节点>` / 停机态 `预计跳板 ↗ <节点>` 胶囊，且支持按跳板名筛选）与内存磁盘占用；支持多选批量启停/清缓存/调标签/换网、`?clone=<id>` 克隆与 `⋯` 悬浮菜单；详情页 `/browsers/<id>` 设有「实例概览」（网络栏内嵌可视化三段跳板链路卡片 `归属节点 → 跳板节点 → 上游代理`，运行中实走跳板时高亮显示 `实走跳板 · HTTP/2 复用` 与省时明细）「编辑配置」「已登录账号」「指纹与自检」「人机协同」「运行策略」「快照与回滚」「跨机搬家与灾备」8 个标签页，并在新建/编辑/搬家/灾备及概览中对比节点底层 `GOOS` 与 `os_persona` 给出非阻断风控差异提示） · `节点管理`（`/nodes`，查看实时 `mTLS` 通道、节点版本与部署形态徽章（含 `macOS 原生桌面` / `Windows 原生桌面`）、代理跳板就绪徽章（`跳板就绪` / `跳板待就绪`）、宿主机内存/磁盘/IP/证书到期、实际可用显示驱动（`xvnc` / `selkies` / `direct`）、临时自动化会话并发配额与实时活跃数（编辑弹窗可设 `max_ephemeral_sessions` 0–64，默认 0 保护主力养号节点，并可勾选 `allow_proxy_jump` 开启集群代理跳板，更多菜单支持一键「刷新节点间跳板延迟」`POST /nodes/jump-probes`）、版本检查与全平台在线升级弹窗（DooD 节点直接展示各 `bp-relay`/`bp-worker` 底座镜像实际版本号、提交号及实时同步状态，列表按优先级区分 `底座同步中` / `底座同步失败` / `底座待同步` 徽章并支持一键刷新后自动重载）、引擎管理 `/nodes/<id>/engines` 含六平台在线一键安装与手动登记双子 Tab、节点直连配置及独立接入向导 `/nodes/enroll`：覆盖 Linux `Docker DooD` / `AIO` / `Linux Native` 以及 **macOS 原生桌面**（`--detach` + 可下载 `io.bp.node.plist` `launchd` Aqua 用户代理）与 **Windows 原生桌面**（PowerShell `--detach` 免黑框启动 + 限定 `Interactive` 仅用户登录时运行的计划任务脚本下载，显式拦截无桌面 Session 0 服务）共 5 种形态卡片）；
   - **配置与安全**：`指纹模板`（`/fingerprints`，自定义全局模板、自定义地区、自定义屏幕 3 标签） · `指纹健康总览`（`/fingerprints/health`，跨节点引擎版本对齐、GeoIP 地区漂移与批量 FP5 体检） · `网络代理`（`/proxies`，结构化 `AES-256-GCM` 代理池、Resin 粘性账号模式、新建/编辑弹窗拆分为「连接与凭据」与「路由与跳板」双子 Tab，支持自动/强制默认选路策略、按源节点到目标跳板的指定跳板规则列表（仅存中心路由层不写入胶囊，目标跳板离线或 `direct_only` 时平滑降级）、同出口最多 8 个备用接入入口、统一的多节点测通与跳板延时对比（编辑弹窗「路由与跳板」内直接多选在线节点按草稿规则实测直连与临时 60s 跳板真实穿透端到端延时并展示差值，关窗自动刷新列表；行「测通」按钮一键直达该 Tab，取消独立重复测通弹窗）、顶部多选在线节点批量巡检条（单次上限 24 项 `代理 × 节点`）、按现存节点排序展示自动/指定跳板路径及纯建连 `DialMs`/端到端 `LatencyMs` 对比矩阵、纯 Go 离线 GeoIP MMDB 核验与引用浏览器展示；实例详情 `/browsers/<id>` 同步展示当前节点的预计/实走跳板链路卡片） · `令牌管理`（`/tokens`，统一管理手动 `bpai1.*` 令牌与 OAuth 2.0 PKCE `bpoa1.*` 授权，支持全部/单实例/多选/标签/**不授权受管浏览器 `none`** 5 种作用域，与手动令牌专属 `allow_automation_sessions` 权限及可选单令牌并发上限 `max_automation_sessions`（`0` 不限，`1–64`）正交组合实现「仅已有浏览器 / 仅临时会话 / 两者兼有」三态隔离，同时支持到期日与 `allow_credential_fill` 填密权限开关） · `MCP 调用审计`（`/audit/mcp`，KPI 统计、P95 耗时与失败过滤） · `临时会话审计`（`/audit/sessions`，按 1 会话 1 记录追踪 `/api/v1/sessions` 创建成功率、运行中/已结束统计、平均时长、内核分布、退出原因与错误码筛选，自动保留近 10,000 条）；
   - **运维与管理**：`环境迁移`（`/migrations`） · `操作记录`（`/commands`） · `管理员设置`（`/settings`，分设「浏览器策略（默认行为 / 缓存与存储预警 / 节点护栏与心跳 / 临时自动化会话协议总开关）」「凭据服务（服务连接 / 授权条目 / 解析审计）」「安全与审计（登录会话与 2FA / CA 与安全审计）」「备份与灾备（存储目标 / 浏览器备份 / 中心灾备 / 浏览器恢复，支持中心本地金库、外部 R2·S3·本地归档与文件上传三来源恢复，Cloudflare R2 接入步骤见 [docs/operations.md](operations.md#32-cloudflare-r2-接入步骤推荐异地备份)）」「直连 DNS（权威 DNS 配置与 Cloudflare 委派引导 / 节点解析清单）」「密码与主口令（管理员密码 / 恢复主口令）」「界面外观」「系统与更新（中心版本与升级 / 集群节点版本）」8 个标签；在 `<= 760px` 移动端窄屏下自动启用横向可滑胶囊标签栏、底部抽屉弹窗与 `/nodes` 节点卡片布局，消除表格横向挤压）。
2. **无头执行节点（`bp-node`）**：
   - 不提供独立 Web 管理面板、登录口令与外部 `/mcp`；其 HTTP 监听端口（默认 `127.0.0.1:17980`，可设 `--listen ""` 关闭）与可选内置 HTTPS 端口（`--tls-listen`，默认关闭）仅暴露 `/view/center-handoff` 与 `/view/<browser_id>/*` 两条看屏路由；内置 HTTPS 端口在显式开启 `allow_proxy_jump` 后额外接受带有效内存授权 `Proxy-Authorization` 的 HTTP/2 `CONNECT` 集群跳板隧道，其余未鉴权路径与探测一律返回 `404`。单机部署与异地盲恢复均通过同机或新装 `bp-center` 控制台统一完成。

---

## 二、三正交显示驱动、看屏与本机桌面协同控制

1. **三正交显示驱动（`xvnc` / `selkies` / `direct`）**：
   - **`xvnc`（`bp-display`，Linux 容器/原生）**：`Xvnc`（`-rfbport -1` 仅监听私有 Unix Socket）+ `Openbox` 无边框最大化轻量桌面 + `vncconfig -nowin` + 实例隔离 `xsettingsd`（实时响应共享 UI 缩放 `100%–300%` DPI 广播）+ 内置 `noVNC` WebSocket 桥接（互斥单帧写入、20s 服务端 Ping 心跳保活、前端退避自动重连与实例级 `display.log`），提供默认收缩的 46px 钢灰纵向图标轨与弹出式子面板（组合键、无缝 `Ctrl/Cmd+C/V` UTF-8 文本与 PNG 图片双向剪贴板、原生中文 IME 输入法桥接、VNC 画质/Zlib 压缩/动态分辨率与全屏自动校准、全屏与重连）；
   - **`selkies`（`bp-selkies`，Linux 容器/原生）**：轻量进程监督桥接器，按实例独立拉起 `Xvfb`（含 `COMPOSITE/DAMAGE/GLX/RANDR/MIT-SHM/XFIXES/XTEST` 扩展）+ `Openbox` + 隔离 `PulseAudio`（独立 `output`/`input` null sink）+ **正版上游 `selkies 2.2.1`**（内置 `pixelflux` 与官方 Web Dashboard），直接通过 `--unix-socket` 绑定实例 `view.sock` 提供 WebCodecs H.264/H.265/VP8/VP9/AV1/JPEG 视频流、音频、剪贴板与文件传输；
   - **`direct`（`DirectDriver`，macOS / Windows 原生桌面默认，Linux 可设 `BP_DIRECT_DISPLAY=1`）**：免容器直接在节点当前已登录图形桌面弹出原生浏览器窗口（零远程视频流编码开销），运行期间自动豁免“无人看屏空闲自停”；支持单实例可选 **「纯净人工模式（`disable_control_port`）」**（新建弹窗选中 `direct` 节点时同步提供，并可在实例「运行策略」随时来回开关、下次启动生效：开启后彻底不传 `--remote-debugging-port`，实现零本地调试端口且保留同系统 `.bpbundle` 完整封存/恢复与代理防漏，同时清晰拦截 MCP 自动化与后台静默 FP5 自检）；访问中心 `/view/<id>/` 时直接由中心渲染轻量的**本机桌面运行状态与人机协同控制页**（仅复用中心现有人机协同切换与 `account_round` 轮次控制，并引导前往 `/browsers/<id>?tab=accounts` 复制凭据，不新增任何宿主机剪贴板或凭据暴露面）；
   - Linux `xvnc`/`selkies` 实例挂载独立 `0700` 运行目录与 `0600` `view.sock`；三种驱动与运行形态完全正交，节点心跳动态上报 `display_drivers`，中心创建/编辑弹窗按所选节点自动过滤引擎与显示驱动，跨节点迁移（如 Linux `xvnc` 迁往 macOS `direct` 或反向迁回）自动校验目标引擎并自动适配目标节点可用显示驱动。
2. **双看屏路径 + 统一双悬浮窗注入（`v3/internal/viewwidget`）**：
   - **默认中心转发（`/view/<id>/`）**：`bp-center` 校验管理员会话与同源 `Origin`，经反向 `mTLS` 通道直通节点看屏，根 HTML 剥离 `If-None-Match`/`If-Modified-Since` 并强制 `Cache-Control: no-store`，确保切换显示驱动后立即加载新前端且每次注入统一双悬浮窗；登出或停机/迁移即时掐断活跃连接。
   - **可选节点直连（`/view/center-handoff`，单端口单域名复用 + 免重启热同步 + 滑动续期无缝重签）**：单台节点仅需 1 个本地监听端口（默认 `127.0.0.1:17980`）与 1 个前置 HTTPS 域名，按路径 `/view/<browser_id>/*` 复用给该节点全部运行实例；管理员在中心保存或清空节点 `direct_origin` 时，中心立即经反向 `mTLS` 推送 `POST /_center/direct-origin`（离线节点由心跳补齐，同时心跳同步中心公网来源 `center_origin`），节点原子热更新 `displayauth.AllowedOrigin`、`Cookie.Secure` 并持久化至 `node.db:kv_settings`，**全程无需重启 `bp-node` 也不中断运行中浏览器**；打开看屏时中心 CA `Ed25519` 私钥签发一次性 45s 票据（表单隐藏域 POST 提交，内嵌 12 小时作用域限定 `bpcred1.*` 凭据令牌与 `center_origin`），节点验签换取按 `/view/<browser_id>/` 路径隔离的 12 小时滑动续期 `bp_viewer` Cookie（支持同节点多实例并发直连互不覆盖，活跃 HTTP/WS/`_bp/*` 请求节流自动续期，停机或吊销即时切断），同样注入完全一致的双悬浮窗；若离开超过 12 小时或节点升级重启导致 `bp_viewer` 失效，浏览器刷新直连顶层 HTML 页面自动 `303` 回跳 `<center_origin>/view/<browser_id>/?direct=1`，在中心管理员会话有效且实例仍在运行时自动无感重签票据回到直连画面（已停止实例仅跳转 `/browsers/<browser_id>`，不在 `GET` 上自动启动；非 HTML / API / WebSocket 保持 `401`）。
   - **双悬浮窗（Shadow DOM 隔离，VNC 与 Selkies 像素级一致）**：① 右上角可拖拽、默认最小化为纯图标胶囊的「人机协同 / 轮次控制悬浮条」（展开为单行紧凑形态，AI 请求接管时自动展开，按需显隐接管/交回 AI/中止 AI 与只读观察护盾，`account_round` 快捷切轮/收轮）；② 右下角可拖拽纯图标圆形「账号凭据 / 2FA 快捷悬浮按钮」（点开卡片后一键复制绑定账号、实时解析 Vaultwarden 密码与动态 TOTP，节点零明文落盘）。

---

## 三、统一中心 `/mcp`（26 工具）、OAuth 2.0 PKCE 与 `cred-broker`

1. **标准 Streamable HTTP `/mcp`（中心 4 编排工具 + 转发节点 22 执行工具 = 26 工具）**：
   - **唯一对外入口**：`https://<center-domain>/mcp`，同时支持手动 `bpai1.*` 令牌与标准 OAuth 2.0 PKCE S256（`/.well-known/oauth-protected-resource/mcp` + `/.well-known/oauth-authorization-server` + `/oauth/authorize` + `/oauth/token`）签发的 `bpoa1.*` 访问令牌；节点不暴露外部 `/mcp`，仅经反向 `mTLS` 隧道内部端点 `/_center/mcp`（校验每隧道随机 `tunnelToken`）执行中心鉴权通过后的工具调用；
   - **完整工具集**：覆盖实例生命周期（`browser_list/start/stop/status`）、代理轮次（`proxy_round_switch`）、页面与交互操控（`screenshot/click/double_click/move/drag/type_text/press_key/scroll/navigate/wait_stable/clipboard_get/clipboard_set/batch_actions`：Linux `xvnc`/`selkies` 走 X11 视觉键鼠，`direct` 原生桌面走节点 `127.0.0.1` 回环 `cdpTarget`/`bidiTarget` 后台无感协议操控且不抢占物理键鼠；其中 `direct` 模式下不访问宿主机系统剪贴板，`clipboard_get/set` 显式返回不支持错误）、人机协同交接（`request_human_handoff/wait_for_human/end_operation`，人工接管态自动阻断 AI 操控并抑制空闲自停）及中心编排工具（`open_account_round/close_account_round/list_browser_accounts/fill_credential`）；
   - **防 DNS Rebinding 与安全审计**：强制校验有效 `Bearer` 令牌与规范化 `Host` 白名单，所有工具调用耗时与成败记入 `/audit/mcp`，并在节点侧通过 `node.db:automation_leases` 保持实例级操作互斥（令牌吊销即时生效）。
2. **`cred-broker.service` 实时集成与零明文 AI 填表**：
   - `bp-center` 通过本机 Unix Socket（`/run/cred-broker/broker.sock`）直连 `cred-broker.service` 同步与解析 Vaultwarden 凭据，边缘 `bp-node` 永不保存 Vaultwarden 主密钥或服务 Token；
   - AI 调用 `fill_credential` 必须持有显式开启 `allow_credential_fill` 的令牌且目标条目已绑定至该浏览器或其 `account_pool_folder`；中心解析密文后经 `mTLS` 隧道直发节点 `/_center/browsers/<id>/type-secret` 键入目标焦点并清零内存，**仅向 AI 返回 `"credential filled"`，严禁返回任何密码或 2FA 明文**。

---

## 四、临时自动化会话 API（`/api/v1/sessions`，Browserbase 风格并发隔离）

面向外部高并发自动化脚本（`puppeteer-core` / Playwright）提供与持久化养号资产彻底解耦的按需浏览器会话池（支持 `Chromix + cdp` 与 `Camoufox + bidi`，对外接口保持协议中性）：

1. **鉴权、协议总开关与安全边界**：
   - 仅接受在 `/tokens` 显式开启 `allow_automation_sessions` 的手动 `bpai1.*` Bearer 令牌，**显式拒绝 `bpoa1.*` OAuth 令牌（`403 forbidden`）**；按令牌隔离会话所有权。将令牌作用域设为 `none`（不授权受管浏览器）时，访问 `/mcp` 一律硬拒 `403` 且强制禁用填密权限，实现外部脚本与持久化养号浏览器 100% 权限硬隔离（亦支持 `all`/`single`/`browsers`/`tags` + `allow_automation_sessions` 同时操作两者）。
   - 吊销、删除令牌或关闭其 `allow_automation_sessions` 开关时，中心立即掐断该令牌名下全部活跃 WebSocket 连接并通知节点销毁对应会话；支持在 `/tokens` 为单个手动令牌配置全集群最大并发上限（`max_automation_sessions`，`0` 不限、`1–64`，并发创建原子预占防超发，超限返回 `429 token_quota_exceeded`）；在 `/settings?tab=policies` 点击「停用协议并强杀活跃会话」可全局关闭 `/api/v1/sessions`（返回 `503 protocol_disabled`）并立即强杀全集群活跃临时会话，同时保留各节点配额以便一键恢复。
   - 全部 API 错误返回结构化 JSON `{"code","message"}`（`unauthorized` / `forbidden` / `invalid_request` / `session_not_found` / `no_eligible_node` / `engine_not_installed` / `quota_exceeded` / `token_quota_exceeded` / `insufficient_resources` / `protocol_disabled` / `node_unavailable`）。
2. **协议中性会话生命周期、资源硬护栏与能力探测接口**：
   - `GET /api/v1/sessions/capabilities`：返回协议启用状态、默认参数（默认 `chromix+cdp`、`xvnc`、`ttl_seconds=1800`、`max_initial_ttl_seconds=7200`、`max_lifetime_seconds=86400`、`disconnect_grace_seconds=60`）、全局资源护栏阈值 `guardrails`（复用 `/settings?tab=policies` 中的 `min_free_mem_mib` 默认 `512` 与 `min_free_disk_mib` 默认 `2048`，设 `0` 关闭）、当前令牌并发占用与剩余额度，以及当前在线且 `max_ephemeral_sessions > 0` 的可调度节点（含 `free_mem_mib` / `free_disk_mib`；触碰资源底线时其 `available_sessions` 自动归 `0`）与汇总引擎配额（不暴露内网 IP 与未开启配额的主力养号节点）。
   - **中心 + 节点双层防 OOM 护栏**：中心调度（自动与指定 `node_id`）按心跳内存/磁盘硬过滤低于护栏的节点，节点 `SessionManager.Create` 在拉起浏览器进程/容器前还会再以 `osutil.HostStats` 实时复核当前宿主机剩余内存与磁盘（消除 60s 心跳窗口内突发并发脏读），不足一律返回 **`503 insufficient_resources`** 并写入 `/audit/sessions` 审计。
   - `POST /api/v1/sessions`：支持按 `(engine, protocol)` 自动补全目标组合（均省略默认 `chromix + cdp`，仅传 `engine:"camoufox"` 或 `protocol:"bidi"` 自动补齐 `camoufox + bidi`，跨组合冲突如 `camoufox + cdp` 直接返回 `400 invalid_request`）；按需指定或自动调度节点（基于心跳 `engine_protocols[engine]` 与 `installed_engines` 正交校验，仅从在线、已安装对应引擎、支持目标引擎协议、已开 `max_ephemeral_sessions > 0` 且配额未满的节点中选择；指定 `global_proxy_id` 且未指定 `node_id` 时优先倾向该代理测速健康且延迟显著更低（`>= 40ms`）的节点，同档再按活跃数最少、剩余内存最高择优，并在选定节点后经 `ResolveProxyRoute` 自动展开该节点最优接入入口；支持 `display_mode`: `xvnc` / `headless`、指纹 `os_persona`/`region_id`/`display_id`、全局代理 `global_proxy_id` + Resin `proxy_account` 或自定义 `proxy_url`、初始 `ttl_seconds` 默认 `1800` 范围 `60..7200` 与 `disconnect_grace_seconds` 默认 `60`），返回 `session_id`、唯一规范连接字段 `ws_url` 及仅在 `xvnc` 模式返回的 `view_url`（`headless` 省略 `view_url`）。
   - `GET /api/v1/sessions` / `GET /api/v1/sessions/<sid>` / `POST /api/v1/sessions/<sid>/extend`（请求体 `{"extend_seconds": ...}`，采用 **`now + 2h` 滑动续期窗口** 与 **自创建起 `24h` 绝对生命周期硬上限**，既支持长任务平滑续租又防止启动囤时与僵尸泄漏） / `DELETE /api/v1/sessions/<sid>`（返回 `204` 并同步释放配额、进程组/容器与临时目录）。
   - `GET wss://<center>/api/v1/sessions/<sid>/connect?token=<connect_secret>`（亦支持 `Authorization: Bearer bpai1.*`）：双向透传控制协议 WebSocket 帧（CDP 或 WebDriver BiDi），节点侧剥离 `Origin`/`Cookie`/`Authorization` 并按协议改写请求路径与 `Host`（Chromix 为 `DevToolsActivePort` 路径与 `127.0.0.1:<port>`，Camoufox 为 `WebDriverBiDiServer.json` 的 `/session` 与 `<ws_host>:<port>`），仅转发至实例私有 `control.sock`（Docker Tier 1）或回环端口（Native；`localhost` 自动按 `127.0.0.1` → `[::1]` 零 DNS 双栈拨号）；客户端仅断开 WS（如 `browser.disconnect()`）进入宽限窗口可重连，而通过控制协议关闭浏览器（如 CDP `Browser.close` 或 BiDi `browser.close` / `await browser.close()`）会触发浏览器退出与节点立即销毁（配合节点等待退场释放与中心满载 mTLS 实时核对，满配额下关闭后可直接零等待发起下一次 `POST /api/v1/sessions`）。
3. **裸看屏观察与零落库重启收敛**：
   - 管理员在控制台 `/` 活跃会话状态条点击「看屏」进入 `/sessions/<sid>/view/`（仅 `xvnc` 可用，`headless` 返回 `404`），纯画面直出且**不注入双悬浮窗**；点击「强杀」（`POST /sessions/<sid>/stop`）即刻终止会话。
   - 活跃临时会话状态不写入 `center.db` / `node.db`；中心重启后通过节点心跳自动重建只读观测与强杀索引（在 `/` 标注 `恢复追踪`）；中心 `session_audits` 表按「1 会话 1 记录」持久化生命周期审计（支持 `/audit/sessions` 查看 KPI、内核/错误码分布与退出原因，零心跳增重、零凭据落盘并自动保留最近 `10,000` 条）。
4. **客户端兼容性矩阵与精简接入示例**：

   | 客户端库 | `Chromix (cdp)` | `Camoufox (bidi)` | 注意事项 |
   | :--- | :--- | :--- | :--- |
   | **Node.js `puppeteer-core`** | 支持（`protocol: 'cdp'`） | **支持（`protocol: 'webDriverBiDi'`）** | `browser.close()` 会终止远端浏览器并立即可重建；`browser.disconnect()` 进入宽限可重连 |
   | **Node.js `playwright-core`** | **支持（`chromium.connectOverCDP`）** | 暂不支持（Playwright `firefox.connect` 仅认其私有协议，不接外部标准 BiDi 端点） | `browser.close()` 仅断开 CDP 客户端连接、不会结束远端 Chrome，**务必在 `finally` 中调用 `DELETE /api/v1/sessions/<id>` 释放配额** |
   | **Python（`playwright` / 标准 WebSocket）** | 支持（`chromium.connect_over_cdp`） | 可通过标准 WebDriver BiDi WebSocket JSON-RPC 直连 `ws_url` | 同上，任务结束显式调用 `DELETE /api/v1/sessions/<id>` |

   **Node.js（`puppeteer-core`，同时适配 `chromix + cdp` 与 `camoufox + bidi`）**：
   ```js
   import puppeteer from "puppeteer-core";

   const BASE = "https://<center-domain>";
   const headers = { Authorization: `Bearer ${process.env.BP_TOKEN}`, "Content-Type": "application/json" };

   // 1. 可选：先探测可用引擎、配额与资源护栏
   const caps = await fetch(`${BASE}/api/v1/sessions/capabilities`, { headers }).then((r) => r.json());

   // 2. 创建临时会话（engine="camoufox" 自动选 bidi；省略或 "chromix" 自动选 cdp）
   const sess = await fetch(`${BASE}/api/v1/sessions`, {
     method: "POST",
     headers,
     body: JSON.stringify({ engine: "camoufox", display_mode: "headless", region_id: "region-us-west" }),
   }).then((r) => r.json());

   try {
     const browser = await puppeteer.connect({
       browserWSEndpoint: sess.ws_url,
       protocol: sess.protocol === "bidi" ? "webDriverBiDi" : "cdp",
     });
     const page = await browser.newPage();
     await page.goto("https://example.com", { waitUntil: "domcontentloaded" });
     await browser.close();
   } finally {
     await fetch(`${BASE}/api/v1/sessions/${sess.session_id}`, { method: "DELETE", headers });
   }
   ```

   **Node.js（`playwright-core`，`Chromix + CDP`）**：
   ```js
   import { chromium } from "playwright-core";

   const sess = await fetch(`${BASE}/api/v1/sessions`, {
     method: "POST",
     headers,
     body: JSON.stringify({ engine: "chromix", display_mode: "headless" }),
   }).then((r) => r.json());

   try {
     const browser = await chromium.connectOverCDP(sess.ws_url);
     const page = await (browser.contexts()[0] || await browser.newContext()).newPage();
     await page.goto("https://example.com");
     await browser.close(); // 仅断开客户端连接，须在 finally 中 DELETE 释放配额
   } finally {
     await fetch(`${BASE}/api/v1/sessions/${sess.session_id}`, { method: "DELETE", headers });
   }
   ```

   **Python（探测 + 创建 + 清理闭环，可接 `playwright.sync_api` 的 `connect_over_cdp` 或标准 BiDi WebSocket）**：
   ```python
   import os, requests

   BASE = "https://<center-domain>"
   HEADERS = {"Authorization": f"Bearer {os.environ['BP_TOKEN']}"}
   sess = requests.post(
       f"{BASE}/api/v1/sessions",
       headers=HEADERS,
       json={"engine": "chromix", "display_mode": "headless"},
       timeout=30,
   ).json()
   try:
       # Chromix(cdp): playwright.chromium.connect_over_cdp(sess["ws_url"])
       # Camoufox(bidi): 用任意 WebSocket 客户端直连 sess["ws_url"] 发标准 WebDriver BiDi JSON-RPC
       ws_url = sess["ws_url"]
   finally:
       requests.delete(f"{BASE}/api/v1/sessions/{sess['session_id']}", headers=HEADERS, timeout=15)
   ```
