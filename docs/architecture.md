# 系统架构与核心协议规格

## 一、设计原则与组件边界

系统（`v3.1`）以**流式加密浏览器胶囊（`.bpbundle v1`）**为唯一核心资产，采用纯 Go（`CGO_ENABLED=0`）将中心控制与跨平台（Linux / macOS / Windows）执行节点彻底解耦：

1. **浏览器胶囊（`.bpbundle v1`）**：自包含单个浏览器的身份（`br-<32hex>`）、展开后的完整冻结指纹与引擎参数、代理连接快照、运行策略、标签备注、除缓存外的 `profile/` 目录，以及可选跨平台逻辑会话层 `session/{cookies,local_storage}.json`；不携带任何特定节点、中心或显示驱动的硬绑定印记（同操作系统激活完整保留 `profile/engine-data`，跨操作系统激活自动清空异构 `engine-data` 并注入逻辑 `session/` 会话，盲导入与跨节点搬家均按目标节点实际可用显示驱动自动适配）。
2. **无头执行节点（`bp-node`，支持 `linux-{amd64,arm64}`、`darwin-{arm64,amd64}`、`windows-amd64`）**：持有本地 `node.db`（SQLite WAL）、`localrelay`（内置正交 `upstreamTransport` 传输层：对 `HTTPS` 上游零外部依赖基于 Go 标准库 `net/http` 自动 ALPN 协商 `HTTP/2 CONNECT` 单连接多路复用，不支持 `h2` 时平滑回退 HTTP/1.1 预热池；非直连代理支持按需懒激活的代际隔离预热握手池（默认上限 3 条 / 15s 空闲回收 / 零字节空闲断连透明回退 1 次 / 协议拒绝与超时不重试）、`HTTPS` 实例级 TLS 会话缓存与分级超时，在切轮次或 `strict_lease` 到期时同步中止在途拨号并关闭底层连接，支持启动时临时 `runtime_proxy` 覆盖而不污染 `node.db` 或 `.bpbundle`，覆盖 Native / Direct / AIO / Docker Tier 1 `bp-relay`，同时暴露最小 `UpstreamDialer` 供节点跳板复用）、隐身集群代理跳板（`nodeweb/proxy_jump.go`：复用已有 `--tls-listen` 内置 HTTPS 端口与 HTTP/2 + HTTP/1.1 `CONNECT`，仅在 TLS 连接且显式开启 `allow_proxy_jump` 并携带 `Proxy-Authorization` 时生效，未开启或无鉴权一律返回 `404` 隐身；纯内存 `jp<24hex>` 授权映射、Resin `"dot"` 粘性后缀透传、单节点 256 并发流上限、停机/关开关瞬时断流）、看屏网关与 22 项底层执行能力（Linux `xvnc`/`selkies` 采用 X11 视觉键鼠，macOS/Windows `direct` 原生桌面采用 `127.0.0.1` 回环 `cdpTarget`/`bidiTarget` 后台无感协议控制），支持 `--detach` 免黑框守护启动，不提供独立 Web 管理面板、管理员密码或外部 `/mcp` 接口；默认仅回环监听 `127.0.0.1:17980`（仅处理 `/view/center-handoff` 与 `/view/<id>/*`，其余路径一律 `404`，亦支持 `--listen=""` 关闭入站监听），入网后主动向中心维持双向 `mTLS` 心跳与反向连接池（`offline_autonomous` 实例在中心短时维护时仍可持续本地运行）。
3. **统一管理中心（`bp-center`，同样支持 Linux / macOS / Windows 三端原生运行）**：持有 `center.db`（SQLite WAL），作为系统唯一的 Web 管理控制台、统一 `/mcp` 入口与临时自动化会话网关（`/api/v1/sessions`），经反向 `mTLS` 通道向归属节点下发新建/启停/改配/批量运维/命名快照回滚/多账号轮转/FP5 实时指纹体检/直连域名与跳板配置热同步、删除指令与按需临时自动化会话调度；对 `xvnc`/`selkies` 实例默认转发远程看屏流并统一注入双悬浮窗，对 `direct` 原生桌面实例直接在 `/view/<id>/` 渲染中心人机协同与轮次控制页，同时提供跨 `os_persona` 非阻断风控差异提示、`owner_epoch` 单写防双开裁决、四步受控跨节点在线搬家、失联节点异地复活、全局 OAuth 2.0 PKCE + `/mcp` 路由、结构化加密代理池（Resin 粘性 + 离线 GeoIP MMDB + 拆分纯建连 `DialMs` 与端到端 `LatencyMs` 的并发安全多节点/多入口测速矩阵及 `ConfigVersion` 防覆写 + 节点间 TCP RTT 矩阵 `node_jump_probes_json` + 纯函数 `ResolveProxyRoute` 自动选路引擎：优先按 `DialMs` 以 `<=75% & >=40ms` 迟滞择优备用入口或经已就绪集群跳板节点严格单跳中转、默认失败自动容灾，并于启动实例和创建临时会话时按需下发 24h 内存跳板授权经 `runtime_proxy` 无污染动态注入，跳板异常自动降级直连、停机/删除/搬家/关会话即时吊销、跳板重连自动重下发与定期续期）及实时 `cred-broker.service` 凭据解析。
4. **异地归档（`BackupSink`）**：支持节点本地 `capsules/`、中心金库与标准 S3 兼容对象存储（AWS S3 / Cloudflare R2 / MinIO），消除中心与节点同机部署时的单盘损毁风险。
5. **受管直连 DNS 与可选内置 HTTPS（`v3/internal/nodedns` + `v3/internal/nodetls`）**：纯 Go 标准库权威 DNS 引擎通过正交的 `Provider` / `Publisher` 接口与 `bp-center` 解耦（当前默认内嵌于 `bp-center` 并通过 `--dns-listen` 显式开启，未来可零返工切换为独立统一中心 DNS）；仅对已注册节点发布公网 `A/AAAA`（严格拒绝私网与回环地址）与单节点限权 `_acme-challenge TXT`（经 `POST /api/v3/nodes/<id>/acme-dns01` 双向 mTLS 校验节点身份），支持按节点并存「手动域名 / 受管 DNS + 节点 Caddy 443 反代 / 受管 DNS + `bp-node --tls-listen` 内置 DNS-01 自动 HTTPS」；其中内置自动 HTTPS 或直连 HTTPS 节点可零新端口一键开启集群代理跳板服务。

> **单点配置归属与最小化下发**：12 国区域与 6 档显示内置模板由代码包 `v3/internal/fptemplates` 提供；自定义模板、加密代理池与 MCP 令牌全部单一收口在 `center.db` 中维护（`node.db` 不再持有本地模板/代理/令牌池表）。中心选用全局代理创建或编辑某实例时，仅将该实例展开后的连接串经 `mTLS` 发往其归属节点（节点离线时以主密钥加密存于 `desired_config_cipher` 待心跳补发），节点上报仅带脱敏代理摘要；导入外部 `.bpbundle` 原样直跑，零目录污染。

---

## 二、`.bpbundle v1` 二进制与密码学契约

### 1. 公开最小头 + 加密内层清单
- **流布局**：`Magic("BPBNDL01", 8B) || PublicHeaderLen(uint32 BE, <= 64 KiB) || CanonicalPublicHeaderJSON || (ChunkLen uint32 BE || CiphertextChunk)...`（末块后禁止尾随数据）。
- **`PublicHeaderJSON`（明文最小路由头）**：包含 `format_version=1`、`browser_id`、`owner_epoch`、`state_seq`、`enc_key_id`、`sig_key_id`、节点公钥封装槽、可选中心公钥封装槽（`center_slot`）、口令灾备槽及 `Ed25519` 签名（针对规范化无签名字段 JSON 字节计算）。
- **加密内层 `manifest.json`（密文流第 1 个 tar 条目）**：存放浏览器名称、标签、备注、账号引用、代理完整连接串、Chromix/Camoufox 冻结种子与配置、`origin_platform` 及 `os_persona`，确保云存储端零业务元数据暴露。

### 2. 多槽密钥封装（每次打包独立随机 32B `DEK` + 12B `stream_base_nonce`）
- **公钥单向封存槽（`pub_slot` + 入网后的 `center_slot`）**：临时 `X25519` 密钥对经 `HKDF-SHA256(shared, salt=ephem_pk||recipient_pk, info="bpbundle-v1-x25519-kek")` 派生 32B 包装密钥，以独立 12B Nonce 的 `AES-256-GCM` 包裹 `DEK`。`noderuntime` 封存线程仅持接收公钥（内存零常驻解密私钥）；中心在受控搬家与异地复活时通过 `UnwrapCenterDEK` 解出单次内存 `DEK` 经 `mTLS` 交付目标节点，不落盘、不写日志。
- **主口令灾备槽**：以 `Argon2id(v=0x13, t=3, m=65536 KiB, p=4, salt=16B)` 派生密钥包裹接收私钥 `recipient_sk`（AAD=`"bpbundle-v1-privkey-wrap"||enc_key_id`）。日常流式读写内存恒定 `< 16 MiB`；离线单文件盲恢复时瞬时使用 `64 MiB` Argon2id 内存。

### 3. 分块 AEAD 与 `os.Root` 防穿越提取
- `tar + zstd`（解压窗口 `<= 8 MiB`）按 `<= 4 MiB` 明文切块，块 `i` Nonce 为 `stream_base_nonce XOR (0x00000000 || uint64_be(i))`，AAD 绑定 `SHA256(CanonicalPublicHeaderJSON) || uint64_be(i) || byte(is_final)`（必须以唯一 `is_final=1` 块收尾）。
- 提取使用 Go 标准库 `os.Root` 解入同盘 `0700` 暂存目录，强制限制总解压 `<= 2 GiB`、文件数 `<= 50,000`、路径长 `<= 1024B`，拒绝重复路径及一切符号链接/硬链接/设备节点，末块校验通过后原子切换目录。

### 4. 中心全量加密归档（`.bpcenter`，`v3/internal/centerbackup`）
- 与浏览器胶囊同源采用零信任混合加密：`Magic("BPCNTR01", 8B) || HeaderLen(uint32 BE, <= 64 KiB) || CanonicalHeaderJSON || Ciphertext`；打包前通过 SQLite `VACUUM INTO` 生成在线一致性 `center.db` 快照，连同 `ca.json`、`secret.key`、`vault_key.json` 共 4 个固定白名单文件做单帧 `zstd` + `AES-256-GCM` 加密（AAD 绑定无签名头 `SHA-256`）。
- 后台定时热备仅使用中心 `vaultKey` 公钥封装当次随机 `DEK`，头部附带已存盘的 `Argon2id` 恢复主口令 `PassSlot` 与中心 CA `Ed25519` 自签名（全程无需在磁盘保存明文恢复主口令）；新机恢复时验证签名并用恢复主口令解包 `vaultKey` 私钥与 `DEK`，再经 `os.OpenRoot` 原子写入 `0600` 目标文件并支持失败自动回滚。

---

## 三、反向 `mTLS` 控制通道、封存代次与双档租约

1. **节点主动反向 `mTLS` 连接池（免节点公网端口与域名）**：
   - 已入网节点向中心 `POST /api/v3/nodes/<id>/tunnel` 维持待命 `TLS 1.3` 双向认证连接（空闲 `20s` 单字节 `0x00` 保活，中心发送 `0x01` 即刻认领并触发节点补齐待命连接）；
   - 认领后的连接交由节点内部仅限隧道访问的 `/_center/*` `http.Server` 处理，原生承载 HTTP/1.1 Keep-Alive 远控指令（新建、启停、在线单写改配、`POST /_center/direct-origin` 直连域名热同步、删除、搬家封存与目标解包）、全局 `/mcp` 转发（`/_center/mcp` 仅验内部 `tunnelToken`）、临时自动化会话控制与控制面 WebSocket（CDP / WebDriver BiDi）转发（`/_center/sessions/*`）及默认中心转发看屏 WebSocket 流；心跳响应同步携带 `direct_origin` 以确保离线节点重连自动收敛。
   - **临时自动化会话零落库、五轴解耦与四层分层模型**：面向外部高并发脚本（`puppeteer-core` / Playwright）的临时会话严格解耦为「内核 × 控制协议 × 显示驱动 × 代理/指纹 × 执行形态」五轴，并按四层清晰分层（`L1` 引擎能力接口 `AutomationPlugin.ControlProtocols()` 与唯一目标解析源 → `L2` 协议端点解析/零 DNS 双栈回环拨号/升级改写 → `L3` 协议无关 `SessionManager` 与 `bp-worker` 桥接 → `L4` 中心网关与 `engine_protocols` 调度），支持 `Chromix + cdp` 与 `Camoufox + bidi`（`headless` + `xvnc`，Native + Docker Tier 1），不写入 `center.db` / `node.db` 且与持久 `.bpbundle` 资产物理目录完全隔离（节点侧仅存 `<dir>/ephemeral/<sid>/`，退出或重启采用先杀 Unix 进程组 / 独立标签容器再删目录策略）。节点按心跳上报 `automation_capabilities`（`engine_protocols`、`display_modes` 与活跃会话摘要），中心重启后自动重建只读观测与强杀索引；节点 `max_ephemeral_sessions` 默认 `0`，需管理员在 `/nodes` 显式开启配额后才参与调度。
2. **零竞态秒停封存（消除 Stop→立即 Start 读写冲突）**：
   - 浏览器优雅退出且进程/锁归零瞬间，在 `node.db` 原子预留 `next_state_seq = state_seq + 1` 并进入短暂 `sealing_local`（仅本地 SSD 流式写不可变密文包 `capsules/seq-N.bpbundle`）；
   - 本地密文 `fsync` 落盘并写入 Outbox 后（`ephemeral_cache` 档在此刻清净 `profile/`），状态立即转为 `stopped` 可再次秒开；中心与 S3 上传由后台协程从只读 `capsules/` 密文包异步完成。
   - **命名 `.bpbundle` 快照与单调回滚**：复用不可变 `.bpbundle v1` 胶囊，每实例支持最多固定 5 个命名里程碑快照（落库 `node.db:pinned_snapshots`）；回滚时在停机态原子解包目标快照并立即封存新递增序号 `Seq #N+1`，确保云归档与多节点单调序列永不回退。
   - **普通持久与多账号轮转双模式（`persistent` / `account_round`）**：`account_round` 模式每次开启新轮次自动创建干净临时目录 `round-profile` 并派生确定性轮次指纹与 Resin 粘性出口后缀，关闭轮次后立即清除临时目录，绝不污染基线胶囊。
3. **四步受控在线搬家**：搬家前中心先校验目标节点已安装对应浏览器引擎；随后通知源节点停机封存上传并围栏旧实例 → `preparing -> source_stopped_and_sealed -> source_fenced -> target_activated(中心单事务递增 owner_epoch 为唯一线性化点)` → 目标节点经 `mTLS` 拉取最新胶囊并用单次 `DEK` 自动解包就绪（若目标节点启用的显示驱动与源节点不同，激活时自动适配为目标节点可用驱动并同步更新期望配置）。
4. **失联分区双档策略（`lease_policy`）**：
   - `strict_lease`：每 `30s` 续租，`TTL = 180s`；数据面 `Relay` 直接维护单调时钟截止点，到期 1 秒内主动断开全部已建立代理 TCP 连接并拒新流，随后停机自锁；中心满 `210s` 后放行异地复活（Tier 1 下提供内核级零双出网保证）。
   - `offline_autonomous`：断网继续本地运行；中心「⚡ 异地接管复活」须管理员确认源机已下线；旧节点重连见更高 `epoch` 立即停机转 `fenced`。

---

## 四、跨平台原生桌面运行时与逻辑会话同步契约

1. **三端本地安全与遥测底座（`v3/internal/osutil`）**：
   - 宿主机磁盘/内存与实例进程内存采集原生覆盖 Linux（`/proc` + `Statfs`）、macOS（`sysctl hw.memsize` + `vm_stat` + `ps`）与 Windows（`GlobalMemoryStatusEx` + `GetDiskFreeSpaceExW` + `K32GetProcessMemoryInfo`）；
   - 本地磁盘类型校验覆盖 Linux `statfs`、macOS `f_fstypename` 与 Windows `GetDriveTypeW`（拦截 `DRIVE_REMOTE` 网络映射盘）；Windows `--dir` 自动以 `SetNamedSecurityInfoW` 收紧为当前登录用户 `SID` 独占 NTFS DACL（阻断继承），且删除引擎或重置目录前自动递归清除 Windows `FILE_ATTRIBUTE_READONLY`。
2. **`DirectDriver` 本机桌面弹窗与进程树零竞态排空（`v3/internal/noderuntime`）**：
   - macOS 与 Windows 原生节点默认启用 `direct` 显示驱动（Linux 可通过 `BP_DIRECT_DISPLAY=1` 开启），在当前已登录图形桌面直接弹出浏览器窗口，运行期间自动豁免“无人看屏空闲自停”；
   - Unix（Linux / macOS）通过独立进程组（`Setpgid`）管控并排空子进程；Windows 通过 `CREATE_SUSPENDED` 原子创建浏览器进程、先绑定 `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` 的 `JobObject` 再 `ResumeThread`，停机先投递 `WM_CLOSE` 并等待 `QueryInformationJobObject` 确认 Job 内全部渲染/网络子进程退出释放 SQLite 锁后才启动 `.bpbundle` 封存（超时由 `TerminateJobObject` 兜底）；用户在桌面直接点击窗口关闭按钮（`❌`）时，`WaitExit()` 自动捕获退出并执行同一套排空与封存流水线。
3. **回环控制协议范围与 `session/` 跨 OS 迁移硬隔离**：
   - **回环协议严格限域**：仅在 `direct` 原生桌面模式与 `/api/v1/sessions` 临时会话下启用 `127.0.0.1:0` 随机回环控制端点（`Chromix -> cdp` 经 `DevToolsActivePort`，`Camoufox -> bidi` 经 `WebDriverBiDiServer.json`，且均保持 `navigator.webdriver === false` 与零特权 `MOZ_REMOTE_ALLOW_SYSTEM_ACCESS` 暴露）；**Linux `xvnc`/`selkies` 持久浏览器保持零调试端口**；
   - **双轨会话提取与跨 OS 干净注入**：仅 `persistent` 实例在受控停机前通过回环协议导出全量 Cookie（含 `HttpOnly`、CHIPS `PartitionKey`）与已打开 HTTP(S) 标签页 `localStorage`，在用户直接关窗或零端口停机时回退至只读离线 SQLite 提取（`Camoufox` `cookies.sqlite` / `Chromix` `Cookies` Linux `peanuts`、macOS `--use-mock-keychain` 与 Windows 当前用户 `CryptUnprotectData`）；同 OS（`manifest.OriginPlatform == hostOS`）保留完整 `profile/engine-data`，跨 OS（`manifest.OriginPlatform != hostOS`）清空异构 `engine-data` 防止 DPAPI/Keychain 死锁并在首次启动时注入逻辑会话（支持 `ephemeral_cache` 激活重封与命名快照回滚无损传递）；
   - **`account_round` 零污染硬隔离**：多账号轮转实例（无论初始空基线 `baselineSeq == 0` 还是非零基线）严禁导出、缓存或向基线 `.bpbundle` 写入任何 `session/` 文件，收轮即彻底销毁 `round-profile`。
