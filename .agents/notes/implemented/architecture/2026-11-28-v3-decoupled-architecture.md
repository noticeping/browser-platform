# Agent Note: Browser Platform v3.0 胶囊核心与彻底解耦架构

Status: implemented

## Problem

`v2.x` 架构强耦合于 Linux Root、Docker 与约 6.9 万行历史 `SealSkin` Python 生命周期包装层：浏览器身份绑死 `cluster_id + node_id + 本地镜像摘要`，节点无法脱离中心独立提供完整管理体验，跨机迁移需走 11 步重量级流程，且中心与主力节点同机部署存在单盘损毁丢失备份的隐患。用户决定构建全新不兼容的 Clean-Slate `v3.0`，以浏览器自身为核心资产，彻底解耦节点运行器与可选管理中心，并在首版聚焦纯 Linux 生产底座的同时预留好 `v3.1` 免自编译 C++ 的 Mac/Win 原生扩展接缝。

协作与文档规范遵循 [Leader 与本地 Codex 协作分工](../process/2026-11-24-leader-codex-collaboration.md) 及 [v3.0 零堆积三件套文档工作流](../process/2026-11-28-v3-evergreen-docs-workflow.md)。

## Decision

在独立模块 `v3/` 下以纯 Go（`go 1.25+`，`CGO_ENABLED=0`，零 `else` / 零 `any`）交付彻底解耦的双守护进程架构（`bp-node` 与 `bp-center`）：

1. **流式浏览器胶囊（`.bpbundle v1`，`v3/internal/capsule`）**：
   - 采用 `Magic("BPBNDL01") + 最小公开路由头(规范化 JSON + Ed25519 签名) + 4 MiB 分块 AES-256-GCM 密文流`，业务敏感元数据（名称、备注、标签、代理凭据、Chromix/Camoufox 冻结指纹配置与 Resin 轮次状态）全部置入密文流首项 `manifest.json`，S3 云端零业务元数据明文暴露；
   - 双槽封装每包随机 32B `DEK`：节点公钥槽（`X25519 + HKDF-SHA256`）供本机重启解封，中心公钥槽使用 enrollment 下发的 `center_vault_pub_hex` 供中心自动解包与跨节点激活；口令灾备槽（`Argon2id 64 MiB` 包裹节点接收私钥）保障中心与源节点整盘损毁时仅凭单文件 `.bpbundle + 恢复口令` 盲恢复；
   - 独立节点新建浏览器写入的 `manifest.policy` 只含显示模式、缓存与租约策略；导入忽略旧策略中的 `display_driver` 并按本机可用驱动解析，中心搬家每次下发已解析驱动，目标节点再按实际可用驱动适配；
   - 解包使用 Go 标准库 `os.OpenRoot` 防符号链接穿越，并强制校验默认 `2 GiB` / `50,000` 文件硬限额与末块防截断标记。
2. **零竞态秒停封存与异步归档（`v3/internal/noderuntime` + `v3/internal/backupsink`）**：
   - 浏览器优雅关窗确认进程与实例锁归零后，在 `node.db`（纯 Go `modernc.org/sqlite` WAL，启动经本地文件系统检查拦截 NFS/SMB 网络盘）原子预留 `next_state_seq`，经短暂 `sealing_local` 将不可变密文写入本地 `capsules/` 后立即转为 `stopped`（消除停机后立刻重开读写 `profile/` 的并发竞态，且零网络等待）；
   - 中心金库同步与 S3/R2（AWS SigV4 流式 `Put`/`Get`）归档由后台 `uploadLoop` 读取不可变密文文件异步执行，支持中心经反向 `mTLS` 在线热更新节点 `BackupSink`。
3. **单写者归属（`owner_epoch`）与双档分区租约（`v3/internal/sqlstore` + `v3/internal/center` + `v3/internal/localrelay`）**：
   - 受控在线搬家执行四阶段状态机，以 `bp-center` 单事务递增 `owner_epoch` 为唯一线性化点；
   - 断网保护提供按实例可选的 `strict_lease`（数据面 `localrelay` 按单调时钟到期 1 秒内主动切断全部存量 TCP 隧道并拒新流，中心在超过 `210s` 即 `180s TTL + 30s 安全边际` 后放行异地复活）与 `offline_autonomous`（自治优先，强行异地接管须人工确认源机已下线）；旧节点重连观测到更高 `owner_epoch` 时立即断流停机并置为 `fenced`，若上报更高 `state_seq` 则进入争议裁决队列。
4. **作用域严格隔离、反向 `mTLS` 统一管控与双模式看屏门禁（`v3/internal/uikit` + `v3/internal/center` + `v3/internal/nodeweb` + `v3/internal/displayauth` + `v3/internal/mcpserver` + `v3/internal/credbroker`）**：
   - 自定义指纹模板库与加密代理池按 `center.db` / `node.db` 严格隔离，不做节点↔中心双向池同步；中心新建或改配实例时仅按单实例展开配置经 `mTLS` 下发归属节点（节点离线时以 `AES-256-GCM` 密文存于 `desired_config_cipher` 待心跳补发），节点上报仅含脱敏代理摘要，跨机导入 `.bpbundle` 原样直跑且零污染本机预设库；
   - 已入网 `bp-node` 主动向 `bp-center`（`/api/v3/nodes/<id>/tunnel`）维持待命反向 `mTLS` 连接池（`0x00` 保活、`0x01` 认领后交由内部 `http.Server` 承载 Keep-Alive RPC、全局 `/mcp` 转发与看屏 WebSocket 流），使 NAT 内网无公网端口或无独立域名的边缘节点也能由中心一站式完成新建、启停、改配与受控在线搬家；
   - `bp-center` 采用职责正交的 10 栏信息架构（`浏览器管理 / 节点管理 / 指纹模板 / 指纹健康总览 / 网络代理 / 令牌管理 / MCP 调用审计 / 环境迁移 / 操作记录 / 管理员设置`）并将节点接入向导独立为 `/nodes/enroll`；看屏层由 `bp-display`（`Xvnc`）与 `bp-selkies`（驱动上游 `selkies 2.2.1` 的进程监督桥接器）双正交驱动；上游 Selkies 经 Unix Socket 提供官方 WebSocket 前端，中心转发与节点直连的根 HTML 响应均剥离条件缓存头并设为 `no-store`，保证 `viewwidget` 每次注入「人机协同/轮次悬浮条」与「账号凭据/2FA 悬浮框」；
   - `/mcp` 提供节点 22 工具 + 中心 4 编排工具（共 26 工具，支持手动 `bpai1.*` 与 OAuth 2.0 PKCE S256 `bpoa1.*` 令牌、`all/single/browsers/tags` 四种作用域、到期日与 `allow_credential_fill` 权限开关，全部调用落库 `/audit/mcp`）；节点内置 Linux X11 `AutomationTarget`、人机协同状态机（`request_human_handoff` 置 `Owner="human"` 暂停 AI 视觉输入与空闲自停，直至人工点击交回 AI 或中止）与回环 FP5 实时 JS 指纹体检（Tier 2 由 `localrelay` 单次放行回环探针，Tier 1 由 worker 自动化 Unix Socket 承载 X11 RPC，FP5 服务同时监听 display 与 control 目录中的私有 Unix Socket，并通过临时 TCP bridge 和 relay 单目标 Unix 路由覆盖两个容器网络命名空间，零外网暴露）；中心经本机 Unix Socket 直连 `cred-broker.service`，`fill_credential` 仅将密文直发节点 `/_center/browsers/<id>/type-secret` 键入并向 AI 返回 `"credential filled"`。
5. **全功能对齐、三轴正交解耦与 `3 × 2 = 6` 标准部署矩阵（P1–P3 + Tier 1 Docker & 正版 Selkies）**：
   - 自定义地区与自定义屏幕预设 CRUD 落库 `center.db` 并融入全局模板与实例表单；结构化加密代理池支持 Resin 动态粘性后缀（`username_suffix_mode: "dot"`）、多节点实测巡检与零依赖纯 Go MMDB 离线 GeoIP 核验；
   - 浏览器支持 `persistent` / `account_round` 双会话模式（轮转模式在独立临时目录 `round-profile` 运行、收轮即焚不污染基线胶囊）、最多 5 个命名 `.bpbundle` 固定快照与严格单调 `Seq #N+1` 回滚、保 Cookie 清缓存、空闲自动停止与缓存限额覆盖、批量启停/清缓存/标签/换网与克隆创建；
   - 运行形态（`native` / `aio` / `docker`）× 显示驱动（`xvnc` / 正版上游 `selkies 2.2.1`）× 外置浏览器引擎（`<dir>/engines/`）在代码与 `view.sock` 契约层严格正交解耦：`DockerBackend` 使用纯标准库 Unix Socket Docker Engine 客户端驱动双归属 `bp-relay`（`bridge` + `internal: true` 隔离网段）与按显示驱动选择的 `bp-worker`（仅接隔离网段、只读挂载 `/engines`、共享包含 `view.sock` 与 `automation.sock` 的 `/run/bp-display`、绝不挂载 `docker.sock` 与含代理凭据的 `controlDir`），并在 `bp-node` 启动时通过 `PrepullImages` 异步检查并预拉本机缺失的 `bp-relay`/`bp-worker` 镜像、创建容器遇 `404` 时以按镜像去重的单飞 `pullImage` 自动补拉后重试；同时与 `NativeBackend` 统一动态上报 `display_drivers`；`bp-display` 在查找 `Xvnc`/`vncconfig` 缺失时自动回退至 `Xtigervnc`/`tigervncconfig`；中心 `callNodeState` 在节点返回 `4xx/5xx` 时透传最多 200 字符的错误正文摘要；部署产物与中心 `/nodes/enroll` 向导收敛为干净的 `3 × 2 = 6` 标准组合（`v3/Dockerfile.{node,relay,worker,node-aio}` + `scripts/install-node.sh`），跨节点迁移前自动校验目标引擎并自动适配目标节点的显示驱动；极端无 root 且未装 X11 的 Debian/Ubuntu 裸机运行时方案见 [Debian/Ubuntu 零 Root 纯用户态 `sysroot` 节点运行时](./2026-12-02-nonroot-userspace-sysroot.md)；
   - **v3.1 免返工 6 处正交接缝**保持完整：全量 `v3/` 包通过 `GOOS=linux/darwin/windows` 交叉 `go vet`；引擎四元组主键；`.bpbundle v1` 可选 `session/` 槽；`AutomationTarget` 接口；`WaitExit` 关窗事件流；`DisplayDriver.Capabilities()`。
6. **中心运维与安全状态**：
   - 节点心跳携带 GOOS/GOARCH、已安装引擎版本、运行实例数、宿主机内存磁盘用量及实际配置显示驱动；中心将来源 IP 与节点证书到期时间合并到节点能力记录；
   - 中心通过既有反向 mTLS 通道查询和登记节点引擎、同步备份与恢复口令并触发立即报告；可导入胶囊后由目标节点经该通道恢复，中心接收的不可变密文异步镜像至本地或 S3；
   - 管理员 TOTP、一次性恢复码、15 分钟失败计数、可配置登录时长和安全审计落入中心 SQLite；TOTP 密钥加密保存，验证码按时间步拒绝重放，审计及命令表各保留最新 2000 条。

## Alternatives considered

- **首版直接承诺 Windows / macOS 原生编译运行 `Chromix FP3`**：最强理由是一步到位提供桌面原生弹窗体验；但现用 `Chromix FP3` 含约 5.2 万个 C++ 编译目标与 Linux 专属补丁，自建维护 Win/Mac C++ 编译机成本极高，且原生 Chromium 调用 Windows DPAPI / macOS Keychain 会锁死跨机 Cookie，因此确定先走路线 A 纯 Linux 生产底座（Mac/Win 个人用户用容器同构运行 `bp-node-aio`），`v3.1` 再走路线 B 对接官方四端预编译 `Camoufox` 与社区预编译包。
- **兼容 `v2.9.0` 数据格式并提供双写回退**：最强理由是旧实例可原地无感升级回滚；但兼容旧复合 ID、旧 `SealSkin` 账本与旧 Token 密文会把历史包袱重新带入新架构，当前处于开发演进期，因此将 `v2.9.0` 归档于 Git 标签 `v2.9.0-archive` 并采用干净绿地 `v3.0`。
- **节点↔中心双向同步自定义模板库与代理池**：最强理由是单机新建的预设在所有机器立即可见；但会导致个人节点上的私人代理账密横向广播泄露到不可信边缘 VPS 并引发重名冲突，而浏览器实例已固化展开参数，因此改为严格作用域隔离、导入胶囊原样直跑。
- **进程退出立即标 `stopped` 同时后台直接读活动 `profile/` 打包，或阻塞等待远端 S3 回执后再停机**：前者在用户 1 秒内立即重开浏览器时会与 SQLite 写入并发冲突损坏胶囊；后者会把关机卡在慢速公网 I/O 上。采用“进程归零 → 毫秒级纯本地流式封存不可变 `.bpbundle` → 转 `stopped` → 后台异步读密文上传 S3”兼顾零竞态与零网络阻塞。
- **只给胶囊写入单一节点或单一中心接收槽**：单一槽可使公开头更小，但单节点槽令中心无法在不持有节点私钥时完成受控搬家，单中心槽又令节点失去离线重启解封能力。每个胶囊签名覆盖节点与中心两个独立 `X25519` 接收槽，节点本机只使用节点槽，中心迁移只使用中心槽。
- **要求中心主动回拨各节点公网 HTTP/HTTPS 端口，或要求日常多节点用户分别登录各节点面板看屏**：中心主动拨号无需维护反向待命连接池，纯节点面板看屏无需中心转发画面流；但前者强制每台边缘节点具备公网入站端口、子域名与独立证书（无法接入 NAT/家宽节点），后者在接入 N 台节点时迫使用户记忆 N 个后台地址与密码。采用「节点主动 `mTLS` 反向连接池 + 默认中心转发看屏 + 可选节点 `Ed25519` 单次票据直连」同时兼顾零域名开箱即用、单入口体验与跨洲直连低延迟。
- **自行维护 MJPEG 页面与视频/输入 WebSocket 协议**：最强理由是单一 Go 二进制无需安装 Python、GStreamer 与 PulseAudio，部署依赖少；但自研协议和前端会复制上游已有的显示、控制及 Dashboard 能力，且与正式 Selkies 客户端不兼容。`bp-selkies` 因此监督系统组件 `Xvfb`、`openbox`、可选隔离 PulseAudio 与上游 `selkies 2.2.1`，通过 Unix Socket 暴露官方 WebSocket 前端，并保持与 `bp-display`（`Xvnc`）正交。可执行文件优先来自 `BP_SELKIES_BIN`、PATH 或已知安装路径。
- **让 Docker relay 直接访问 worker 的回环 FP5 端口**：最强理由是复用现有单次 TCP 探针放行且无需新增 Unix 端点。`127.0.0.1` 按容器网络命名空间隔离，relay 的回环地址无法到达 worker。FP5 服务因此同时监听显示卷与 relay control 卷中的私有 Unix Socket，worker 经短时 TCP bridge 接入，relay 仅对记录在 `fp5-probe.addr` 的单个回环目标解析到 control Unix Socket。
- **为各运行形态提供 `:both` 双驱动混合镜像，或在 Docker 模式把 `bp-worker` 拆分为浏览器与显示两个共享 IPC 容器**：最强理由是单镜像开箱覆盖全部驱动或进一步隔离显示进程；但每个浏览器运行时仅启用单一驱动，维护 `:both` 镜像会让构建与验证矩阵从 6 膨胀到 9 且失去 `xvnc` 轻量化价值，而在外置只读 `/engines` 后 `bp-worker` 本身已是纯显示底座，强拆为双容器只会把单实例容器数从 2 扩到 3 而无体积收益。因此代码与协议层保持三轴正交，部署产物收敛为 `3 × 2 = 6` 标准组合，单机高玩仍可通过正交环境变量同机并存。
- **把人机协同悬浮条与凭据悬浮框硬编码复制进 `noVNC` 与 `Selkies` 两套前端，或把 Vaultwarden 服务 Token 下放给边缘节点**：硬编码进各显示驱动可少一层代理 HTML 改写，但会导致中心转发与节点直连、Xvnc 与 Selkies 维护四套副本；把 Vaultwarden Token 下放节点可省一次跨源请求，但会破坏“节点零明文凭据”安全边界。采用 `v3/internal/viewwidget` 在 HTML 代理层统一注入双悬浮窗，且直连看屏由中心在 `Ed25519` 票据内附带 30 分钟单实例 `bpcred1.*` 令牌经 CORS 回源中心解析，既消除重复实现又严守零凭据下放红线。

## Consequences

- **安全与运维结果**：反向 mTLS 通道承载节点引擎、备份、恢复口令及主动上报控制；公网节点监听强制双向 TLS 且仅开放节点 API；心跳遥测、客户端 IP 与证书到期信息记录于中心。仅来自回环代理时中心信任转发头，并从 `X-Forwarded-For` 右侧选取首个合法 IP；密码/TOTP 登录和节点注册失败按客户端 IP 计数，过期失败桶清理后总量保持在 4096 个以内。审计和命令历史由有界 SQLite 表保存，过期会话在服务端拒绝。
- **收益与实测验证**：
  - 后续演进中已移除节点侧独立管理面板、外部 `/mcp` 与 `node.db` 本地冗余池表，并落地直连域名免重启热同步与 `--listen ""` 纯零端口模式，详见 [无头执行节点收敛与直连域名免重启热同步](../simplification/2026-11-30-headless-node-direct-origin-sync.md)；
  - `bp-node` 与 `bp-center` 编译为无 CGO 外部依赖的单文件静态二进制（同时直接交叉产出 `linux/{amd64,arm64}`、`darwin/{arm64,amd64}`、`windows/amd64` 共 10 个核心产物及 Linux 显示桥接组件）；
  - 全套 14 个 Go 包单测、双进程隔离联调及最新双内核真机 X11 渲染验证全部跑通（`./scripts/ci-check.sh`），实测驱动官方预编译 `Chromix v157.0.8103.78` 与 `Camoufox v159.0-beta.43` 经 `localrelay` 远程 DNS 准确生效跨系统指纹、默认亮色外观与停机胶囊封存，并在中心与源节点整盘 `rmtree` 清空后仅凭 Loopback S3 上的 `.bpbundle + 恢复主口令` 在全新节点完整恢复实例配置与 `profile/` 数据。
- **代价与运维边界**：
  - 仓库主线物理移除 `v2.x` 遗留目录（`adapter/`、`infra/`、`relay/`、`museai/` 及旧发布迁移脚本），与 `v2.9.0` 数据目录、复合 ID 及 API 不兼容；历史代码、内核校验哈希与过程文档全部通过 `git show v2.9.0-archive:<path>` 查阅，生产割接需采用独立端口灰度并行或全新导入；
  - `native` Selkies 驱动依赖系统安装的 `Xvfb`、`openbox` 与上游 `selkies 2.2.1`，可选启动独立 PulseAudio 实例；`bp-selkies` 仅监督这些进程并暴露上游 Unix Socket 服务；
  - Tier 2 免容器 `native` 后端无独立内核网络命名空间与 `nftables`，仅对遵守代理参数的正常浏览器提供应用层代理路由，高风控防漏生产环境须选用 Tier 1 Rootful Docker 后端；
  - 纯 Go `modernc.org/sqlite` WAL 模式要求 `--dir` 位于本地磁盘文件系统，不支持 NFS/SMB/CIFS 网络挂载盘（启动时由 `osutil.RejectNetworkFS` 拦截）；基于上述 6 处预留接缝落地的免容器 Mac/Windows 原生桌面弹窗、回环 `ProtocolTarget` 与跨 OS 逻辑 `session/` 同步详见 [v3.1 免容器 Mac / Windows 原生桌面运行时与逻辑会话同步](./2026-12-03-v3-1-native-desktop-runtime.md)。
  - 节点完成中心 enrollment 后将中心公钥写入后续新胶囊的独立接收槽；尚未入网的本地胶囊仍可由节点槽与恢复口令使用，但无法由中心自动解包。
