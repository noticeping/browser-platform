# 部署矩阵、异地备份与日常运维

## 一、单目录免路径污染规则（`--dir`）与后台守护启动（`--detach`）

`bp-center` 与 `bp-node`（均提供 `linux-{amd64,arm64}`、`darwin-{arm64,amd64}`、`windows-amd64` 五架构静态二进制）只接收单一数据根目录 `--dir <本地磁盘可写路径>`，并均支持 `--detach` 免黑框后台守护模式（自动将标准输出/错误写入 `<dir>/daemon.log`）：
- 数据库（`center.db` / `node.db`）、加密胶囊库（`capsules/`）、解压内核（`engines/`）、本机静态加密主密钥（`0600`；Windows 自动施加当前登录用户 `SID` 专属 NTFS DACL 并阻断权限继承）全部收敛于 `--dir` 下；
- 启动时强制校验 `--dir` 位于本地文件系统（Linux `statfs` ext4/xfs/btrfs/tmpfs、macOS APFS/HFS+、Windows 本地盘），显式拒绝 NFS/SMB/CIFS 与 Windows `DRIVE_REMOTE` 网络映射盘以保障 SQLite WAL 锁语义安全；使用 `VACUUM INTO` 执行在线一致性热备。

---

## 二、节点部署矩阵（Linux `3 × 2` + macOS / Windows 免容器原生桌面）与域名策略

`bp-node` 在代码与协议层严格解耦「节点运行形态（`native`/`aio`/`docker`）× 显示驱动（`xvnc`/`selkies`/`direct`）× 外置浏览器引擎（`<dir>/engines/`）」：Linux 标准容器与服务器交付覆盖 **6 种 `xvnc`/`selkies` 组合**，个人与团队 macOS / Windows 桌面机器直接以单文件 `bp-node` 启用 **`direct` 本机桌面弹窗形态**（既可接入远端 Linux `bp-center`，也可在单台 Mac/Windows 上同时运行 `bp-center` + `bp-node`）：

| 节点运行形态 | `xvnc`（极简轻量 · TigerVNC/noVNC） | `selkies`（正版 Selkies 2.2.1 · WebCodecs + 隔离音频） | `direct`（免容器本机桌面弹窗 + 回环后台 MCP） | 隔离等级 |
| --- | --- | --- | --- | --- |
| **`native`（Linux）** | `scripts/install-node.sh --display xvnc` + `BP_XVNC_LAUNCHER` | `scripts/install-node.sh --display selkies` + `BP_SELKIES_LAUNCHER` | 可选 `BP_DIRECT_DISPLAY=1`（本机 X11 桌面） | Tier 2 |
| **`native`（macOS / Windows）** | — | — | `bp-node(.exe) serve --detach` 默认自动启用 | Tier 2 |
| **`aio`**（单容器多实例） | `v3/Dockerfile.node-aio --target xvnc`（`bp-node-aio:v3-xvnc`） | `v3/Dockerfile.node-aio --target selkies`（`bp-node-aio:v3-selkies`） | — | Tier 2 |
| **`docker`**（DooD 兄弟容器） | `bp-node:v3` + `bp-relay:v3` + `bp-worker:v3-xvnc` | `bp-node:v3` + `bp-relay:v3` + `bp-worker:v3-selkies` | — | **Tier 1** |

> 各部署形态当前正式版本的实测程序包 / 镜像体积，以及「管理中心 / 纯跳板节点 / 算力节点」最低与推荐硬件配置详见 [packages-and-sizing.md](packages-and-sizing.md)；中心 `/nodes/enroll` 接入向导也会按所选形态与显示驱动实时展示对应下载体积。

1. **宿主机单二进制直跑（`native`）**：支持 root `systemd` 服务，也完整支持 **无 root / 仅特定可写目录权限** 部署。
   - **有 root 权限**：运行 `sudo ./scripts/install-node.sh --display xvnc|selkies --bin-dir <安装目录>/bin`（单机需并存体验时可选 `--display both`）安装系统依赖；其中正版 `selkies 2.2.1` 官方 `.deb` 经 SHA-256 校验安装至隔离目录 `/opt/selkies`，不污染宿主机 Python 环境；管理中心向导支持分别指定程序安装目录与数据目录，并直接生成可复制/下载的系统级 `bp-node.service`。
   - **无 root / 仅自有目录权限（纯用户态 `sysroot`）**：`bp-node`（内置 `time/tzdata`）、`bp-display`/`bp-selkies` 及浏览器引擎（默认带 `--no-sandbox`）均无需 root，可将二进制、用户态 `sysroot`、数据目录 `--dir`、日志及临时目录全部收敛在单一可写本地盘目录（如 `$HOME/bp-node`，不支持 NFS/SMB），并以 `systemctl --user`（向导可直接生成下载调用 `bp-node-user` 的用户级 `bp-node.service`）、`tmux` 或 `nohup` 常驻。在无 X11/GTK 预装的 Debian 12/13 或 Ubuntu 24.04 裸机上，直接运行 `install-node.sh --user --prefix "$BP_ROOT" --display xvnc|selkies|both` 即可免 `sudo` 构建纯用户态 `sysroot`（复用宿主机只读 `/var/lib/dpkg/status` 避免冲突 `libc6`，仅对 `Xvnc`/`Xvfb` 套薄层 `proot` + 子进程清理 `trap` 解决 `/usr/bin/xkbcomp` 硬编码，浏览器内核与 Selkies 编码器均 100% 原生直跑；`bp-node` 与 `bp-selkies` 均已兼容 Linux 抽象 X11 套接字 `@/tmp/.X11-unix/X<N>` 与 `$BP_SYSROOT` 中文字体注入）。若宿主机已由管理员预装系统依赖，也可直接跳过 `--user` 用 `bp-node` 启动；非 Debian/Ubuntu（如 Alpine musl / RHEL）或禁用 `ptrace` 的受限容器应选用 `aio` 单容器（Docker / Rootless Podman）。
   - 若本机运行 `cred-broker.service`（Vaultwarden 凭据代理），可在 `bp-center.service.d/cred-broker.conf` 中赋予 `SupplementaryGroups=cred-broker` 并放行 `/run/cred-broker` 读写路径，中心启动后自动免配接入 `/run/cred-broker/broker.sock`。
   - 若需离线代理出口国家核验，将 DB-IP / MaxMind `.mmdb` 放置于 `<center-dir>/geoip/country.mmdb` 或通过 `BP_GEOIP_MMDB` 指定路径即可零外部依赖启用。
2. **Docker 兄弟容器（DooD，`v3/Dockerfile.node` + `v3/Dockerfile.relay` + `v3/Dockerfile.worker`）**：
   - `bp-node:v3` 仅含纯 Go 静态二进制，挂载 `/var/run/docker.sock` 并配置 `BP_HOST_DATA_DIR`（宿主机真实数据目录）、`BP_DOCKER_RELAY_IMAGE=bp-relay:v3` 与 `BP_DOCKER_WORKER_IMAGE_XVNC` / `BP_DOCKER_WORKER_IMAGE_SELKIES`；节点心跳会经本地 `docker.sock` 零外网开销上报各底座镜像的 OCI 版本标签与提交号（`org.opencontainers.image.version`/`revision`），启动时在后台异步检查：缺失时自动拉取，且当正式版 `bp-node` 检测到远端仓库（如 `ghcr.io/...`）底座镜像版本严格落后于当前节点版本时自动静默补拉一次并刷新心跳（版本已对齐或本地自建裸镜像零外网请求），创建容器若遇 `404` 亦会通过按镜像去重的单飞逻辑自动拉取后重试；管理中心「接入新节点向导」同步提供 `docker run` 命令与可直接下载的 `compose.yaml` 双 Tab 生成。
   - 每个实例创建专属 `internal: true` 隔离网段：双归属 `bp-relay` 同时接入 `bridge` 与内部网段（别名 `profile-relay:1080`），`bp-worker` 仅接入内部网段（禁特权、`CapDrop: NET_ADMIN/NET_RAW`、`no-new-privileges:true`、只读挂载 `/engines`、共享 `/run/bp-display/view.sock` 与临时会话私有 `0600` `/run/bp-display/control.sock`、绝不挂载 `docker.sock` 与含代理凭据的 `controlDir`），提供 **Tier 1 内核级网络防漏**及 `bp-node` 升级热认领能力；临时自动化会话容器单独使用 `io.bp.v3.ephemeral_session` 标签（绝不混入持久浏览器 `Reattach` 列表），节点启动与会话销毁时均自动回收残留容器与内部网络。
   - **临时自动化会话节点配额护栏**：所有既有与新入网节点的 `max_ephemeral_sessions` 默认均为 **`0`**，确保主力养号宿主机不被外部并发脚本误调度；需要在指定节点启用 `/api/v1/sessions` 时，在中心 **节点管理 → 配置** 中显式调大并发上限（`1–64`，专用节点建议从 `4` 起步），并在 **令牌管理** 中为外部脚本签发开启「临时自动化会话」的 `bpai1.*` 令牌。原生模式下临时会话均运行在独立 Unix 进程组中（记录于 `<dir>/ephemeral/<sid>/runtime/proc.json`），销毁与节点重启恢复均先杀进程组再删目录，杜绝孤儿浏览器（Chromix / Camoufox）与 Xvnc 残留。
3. **macOS 与 Windows 免容器原生桌面部署（`/nodes/enroll` 一键生成）**：
   - **macOS（`darwin-arm64` / `darwin-amd64`）**：在已登录图形桌面用户（Aqua Session）下解压 `bp-node-darwin-<arch>.tar.gz`（执行 `xattr -dr com.apple.quarantine`），可通过 `bp-node serve --detach` 快速启动，或下载中心向导生成的 `~/Library/LaunchAgents/io.bp.node.plist`（限定 `LimitLoadToSessionType=Aqua`）开机登录自启；注册后在 `/nodes/<id>/engines` 一键安装 `Chromix.app` / `Camoufox.app`。
   - **Windows（`windows-amd64`）**：在已登录交互式桌面用户下通过 PowerShell 解压 `bp-node-windows-amd64.tar.gz`，执行 `bp-node.exe serve --detach`（`DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP` 免黑框守护）或使用向导生成的 `Register-ScheduledTask`（限定 `LogonType Interactive` 仅在用户登录时运行）；**严禁注册为无交互桌面的 Session 0 Windows 系统服务**。
4. **Docker All-in-One 单容器（`v3/Dockerfile.node-aio`）**：免挂 `docker.sock`（建议 `--shm-size=1g`），按需选用 `v3-xvnc` 或 `v3-selkies`，适用于受限容器云、NAS 及偏好容器隔离的桌面环境（OrbStack / Docker Desktop / WSL2）。
5. **单机与多机统一拓扑及看屏路径（默认中心转发 + 免重启节点直连 + 本机协同页）**：
   - 无论单机还是多机集群，均按统一架构分别运行 `bp-center`（唯一控制台）与 `bp-node`（无头执行节点）；单机部署（Docker / 原生 Root / 原生非 Root）直接在同机运行两者并经回环端口接入（如 `127.0.0.1:29900`）。
   - 全集群默认仅需为 `bp-center` 配置唯一 HTTPS 域名，边缘节点无需域名与公网 Web 端口即可经主动 `mTLS (:29900)` 反向通道由中心统一转发看屏；`bp-node serve` 默认仅绑定本机回环 `127.0.0.1:17980`（仅处理 `/view/center-handoff` 与 `/view/<id>/*`，单节点单端口单域名复用给全部浏览器实例），也支持 `--listen ""` 彻底关闭入站监听。
   - 若跨洲远端节点需更低桌面延迟，在宿主机配置 HTTPS 反代指向 `127.0.0.1:17980` 并在中心「节点管理 → 配置」保存该直连域名即可：中心经反向 `mTLS` 实时推送 `DirectOrigin` 并由心跳兜底收敛，**无需重启 `bp-node` 也不中断运行中浏览器**（清空域名即立即热回退至中心转发）。
6. **自建受管节点直连 DNS 与双模式 HTTPS（替代第三方 `sslip.io`）**：
   - **一次性子域委派**：主域继续留在 Cloudflare（原有网站/邮箱/代理零影响），仅添加 `A`（如 `ns1.example.com` → 中心公网 IP，灰云 DNS only）与 `NS`（如 `n.example.com` → `ns1.example.com`）两条记录；`bp-center` 追加 `--dns-listen :53`（systemd 加 `AmbientCapabilities=CAP_NET_BIND_SERVICE`）并放行公网 `UDP/TCP 53`，在 **管理员设置 → 直连 DNS** 开启委派区即可。
   - **单节点三模式并存（`/nodes → 配置`）**：
     - `手动直连域名 / 仅中心转发`：沿用自定义域名或纯中心转发；
     - `受管 DNS + 节点 Caddy 反代 (443)`：中心自动分配默认 `n-<节点ID前8位>.<zone>`（支持可选自定义前缀，同机回环/NAT 节点可填公网 IP 覆写），直接复制弹窗给出的 3 行 Caddyfile 片段即可共享 443；
     - `受管 DNS + 节点内置自动 HTTPS (DNS-01)`：节点显式增加 `--tls-listen :28443` 并放行该 TCP 端口（零冲突保留现有 `17980` 与节点 Caddy；**接入新节点向导 `/nodes/enroll`** 支持在 Docker / AIO / Native 全形态下直接勾选一键生成对应端口映射与 `--tls-listen` 参数）；`bp-node` 经 mTLS 限权接口 `POST /api/v3/nodes/<id>/acme-dns01` 自动申请并热加载 Let's Encrypt 证书，私钥 `0600` 存于 `<dir>/acme/` 永不外泄，到期前 30 天自动热续期；证书就绪后可在 `/nodes → 配置` 勾选「允许作为集群代理跳板节点」，零新增端口为其他高延迟节点自动提供 HTTP/2 `CONNECT` 加速中转（不支持在 Caddy 443 反代后启用）。

---

## 三、备份与灾备使用指南（Cloudflare R2 / S3 / 本地目录）与日常运维

### 3.1 四子页分工与备份行为（`/settings?tab=backup`）

管理中心「**管理员设置 → 备份与灾备**」将存储配置、浏览器备份、中心灾备与胶囊恢复彻底解耦为 4 个独立子页：

| 子页 | 职责与行为 |
| --- | --- |
| **存储目标**（`subtab=storage`） | 统一配置共享写入目标（关闭 / S3 兼容对象存储 / 宿主机本地挂载归档目录），表单按目标类型动态展示所需字段；中心加密保存 S3 Secret Key。 |
| **浏览器备份**（`subtab=browser`） | 管理中心本地金库保留份数（`1–30`，默认 `5`，保存后立即裁剪；节点每次停机封存均**强制同步**至只读目录 `<--dir>/capsules`）以及外部存储自动备份开关与单实例保留份数（`0–30`，默认启用且保留 `5` 份；`0` 表示不自动清理）。启用外部存储时节点上传且中心兜底镜像至 `<前缀>/br-<ID>/seq-*.bpbundle` 并按实例自动裁剪；关闭开关仅停止外部上传，不影响中心本地金库与中心灾备。 |
| **中心灾备**（`subtab=center`） | 独立控制中心全量加密热备（`.bpcenter`，复用同一存储目标的 `<前缀>/_center/` 命名空间）。默认关闭，开启前强制要求管理员显式设置恢复主口令；打包 `center.db`（`VACUUM INTO`）+ `ca.json` + `secret.key` + `vault_key.json`（公钥封装 + `Argon2id` 主口令槽 + CA `Ed25519` 签名，服务器不落盘明文口令），支持 `1 / 6 / 12 / 24` 小时周期与 `1–30` 份自动裁剪、手动立即执行、离线下载加密包以及自动生成 `bp-center restore` 恢复命令。 |
| **浏览器恢复**（`subtab=import`） | 统一三来源恢复单个浏览器环境：① **中心本地金库**（毫秒加载、可找回已删除实例并清理废弃旧胶囊）；② **外部存储目标（R2 / S3 / 本地归档）**（按需点击扫描并直接流式拉取恢复，免手动去 Cloudflare 下载）；③ **上传本地 `.bpbundle` 文件**（离线留底或跨集群盲恢复）。内置 3 条安全护栏：运行中实例拒绝覆盖、跨节点恢复自动递增 `OwnerEpoch` 围栏旧节点、恢复旧序号自动保持 `StateSeq` 单调不撞号；节点失联 Failover 复活在中心本地缺文件时亦会自动从外部存储兜底拉取。 |

> **选择「宿主机本地挂载归档目录」时的归属说明**：中心与各执行节点会分别写入**各自宿主机**的该目录（浏览器胶囊不会经中心中转）。跨机部署若希望集中落盘，需在所有机器挂载同一 NFS / SMB 共享目录；多机异地灾备推荐直接使用 **Cloudflare R2 / S3**。

### 3.2 Cloudflare R2 接入步骤（推荐异地备份）

Cloudflare R2 永久免费套餐包含 **10 GB/月存储、100 万次 A 类请求（上传/列举）、1,000 万次 B 类请求（下载）及免费公网下行流量**（需在 Cloudflare 绑定付款方式激活，额度内账单为 `$0`）。配合系统内置的单实例与中心保留份数自动裁剪，个人及小团队常规集群可长期稳定运行在免费额度内。

1. **前置条件：设置并备份「恢复主口令」**
   - 进入管理中心 **管理员设置 → 密码与主口令 → 恢复主口令**，设置至少 12 位恢复主口令，勾选 **同步更新全部在线节点** 并保存；
   - 务必将该口令保存在密码管理器或离线安全位置（丢失将无法解密 `.bpcenter` / `.bpbundle`）。
2. **在 Cloudflare Dashboard 创建私有桶与最小权限 Token**
   - 进入 **R2 Object Storage → Create bucket** 创建私有桶（如 `bp-capsules`，不要开启 Public Access）；
   - 在桶的 **Settings** 页面复制 **S3 API Endpoint**，格式为 `https://<AccountID>.r2.cloudflarestorage.com`（⚠️ **末尾不要拼接 `/<bucket>`**，本系统默认走 path-style 会自动拼接桶名）；
   - 桶默认自带的生命周期规则 **`Default Multipart Abort Rule`（7 天后中止未完成的分片上传）保持启用即可**，它只清理异常中断的分片残片，绝不会删除已上传成功的备份，也不影响本系统的单次完整 `PUT` 上传；
   - 进入 **R2 → Manage R2 API Tokens → Create API token**：权限选 **Object Read & Write**，作用域仅勾选刚才新建的桶（最小权限），创建后复制 **Access Key ID** 与 **Secret Access Key**。
3. **在管理中心保存存储目标**
   - 打开 **管理员设置 → 备份与灾备 → 存储目标**，按以下填写：
     - **备份目标类型**：`S3 兼容对象存储（AWS S3 / Cloudflare R2 / MinIO）`
     - **S3 Endpoint URL**：`https://<AccountID>.r2.cloudflarestorage.com`
     - **Region**：`auto`
     - **Bucket**：刚创建的桶名（如 `bp-capsules`）
     - **Access Key ID / Secret Access Key**：第 2 步生成的凭据
     - **对象路径前缀（可选）**：如 `prod/`（用于区分环境）
   - 点击 **保存存储目标配置**（系统自动按当前「浏览器备份」开关同步给全部在线节点）。
4. **启用备份并验证连通性**
   - **浏览器备份**：切到「**浏览器备份**」子页，确认已勾选 **启用浏览器胶囊自动备份** 并设定合适的 **单个浏览器保留份数**（默认 `5` 份，按需选 `1–30` 或 `0`），点击 **保存并同步到在线节点**；
   - **中心灾备**：切到「**中心灾备**」子页，勾选 **启用中心定时加密热备**（建议每 `6` 小时、保留 `7` 份）保存策略，然后点击右上角 **立即执行热备**；
   - 看到「最新快照序号」变为 `#1` 且无报错即验证成功；建议将页面底部的 **`bp-center restore` 一键恢复命令**（连同 R2 凭据与恢复主口令）离线留底。

### 3.3 新机恢复、mTLS 双阶段换证与分层在线升级

1. **新机一键恢复与换中心两条合规路径**：
   - **路径 A（整机灾备无缝还原）**：在新机执行 `bp-center restore`（支持 `--file`、`--local-dir` 或 `--s3-*`，支持环境变量 `BP_S3_SECRET_KEY` / `BP_RECOVERY_PASSPHRASE` 避免密码进入命令行历史；省略 `--seq` 时自动拉取最新快照，非空目录默认拒绝覆盖须加 `--force`），原子还原 `center.db`、`ca.json`、`secret.key`、`vault_key.json` 四个 `0600` 文件；启动 `bp-center serve` 后原管理员密码立即可用且全部存量节点免重注册自动恢复 mTLS 连接。
   - **路径 B（全新中心换根）**：新中心生成全新 CA，在各节点执行 `bp-node enroll --replace-center --token <token>` 显式换根后自动上报本地浏览器与最新胶囊。
2. **mTLS 注册与双阶段安全换证**：
   - 节点首次接入使用中心签发的一次性 Enrollment Token 获取客户端证书并固定中心 CA Pin；未注册启动的 `bp-node serve` 每 2 秒轮询本地 SQLite 的 `enrollment_json`，执行 `bp-node enroll` 后自动同步中心金库公钥并建立 mTLS 反向通道与心跳，无需重启进程；
   - 证书在线续期采用**双阶段确认**：中心签发新证书后，必须收到节点落盘激活回执才吊销旧证书序号，消除网络抖动导致的断联死锁。
3. **版本注入、遥测与全平台分层在线升级（`v3/internal/buildinfo` + `v3/internal/selfupdate`）**：
   - 发版构建（`.github/workflows/release.yml` 与 5 个 Dockerfile）统一通过 `-ldflags` 向全部 10 个跨平台发布产物（`bp-center` 与 `bp-node` × `linux-{amd64,arm64}`、`darwin-{arm64,amd64}`、`windows-amd64`）注入真实 `VERSION` 与短 `Commit`（Release `.tar.gz` 使用 `--owner=0 --group=0` 规范化属主），并在收尾阶段自动产出 `release-sizes.json` 包体清单与中文结构化 Release Notes（含基于真实 Diff 自动判定的升级影响提示、分类变更与包体速览）写入当次 GitHub Release；`bp-center --version`、`bp-node --version`、控制台左侧栏与节点心跳均展示真实版本；中心 `/settings?tab=system` 在检查更新后直接展示目标最新版本的更新说明（发现新版默认展开、已最新默认折叠，附全部历史版本直链）；
   - 运行时实测进程部署形态（`native` / `aio` / `docker`）与二进制目录实际可写性：Linux / macOS / Windows 原生可写部署均支持在中心 `/settings?tab=system` 或 `/nodes` 发起一键升级（下载对应 `<goos>-<goarch>.tar.gz` → 强制校验 `SHA256SUMS.txt` 与对应平台 ELF / Mach-O / PE 二进制魔数 → Linux/macOS 同盘原子替换并经 `execve` 原地平滑重启；Windows 先将运行中 `.exe` 重命名为 `.old` 再落位新 `.exe`，关闭监听与 SQLite 锁后以脱离模式拉起新进程退出）；原生只读加固部署与 Docker / AIO 容器不进行进程内覆写，界面自动按节点真实平台（Linux bash / macOS bash / Windows PowerShell）生成一键复制升级命令（DooD 节点额外支持一键经 `docker.sock` 刷新 `bp-relay` / `bp-worker` 底座镜像）。

### 3.4 线上排障与诊断日志

- **控制台直接可见根因**：节点控制面（启停、改配、删除、搬家封存、胶囊激活、FP5 自检、快照与轮次操作）失败时会经统一脱敏摘要器（折叠换行、屏蔽 URL 账密、`bpai1`/`bpoa1`/`bpenroll1`/`Bearer` 令牌与口令字段）回传简明错误原因，中心全部隧道调用统一透传该错误体至页面提示与 `/commands`「结果 / 诊断」列。
- **宿主机与容器日志定位**：
  - `bp-node` / `bp-center` 将控制面失败及后台同步/隧道/外部备份失败按每分钟限速输出至 `stderr`（通过 `journalctl -u bp-node`、`journalctl -u bp-center` 或 `docker logs <节点容器>` 直接查看）；
  - **Native / AIO 运行时**：每个实例在 `<dir>/runtime/<browserID>/` 下保留 2 MiB 轮转的 `display/display.log`（显示驱动日志）与 `browser.log`（浏览器进程 `stderr`）；显示驱动提前退出或 socket 超时会自动摘录 `display.log` 尾行进报错；
  - **Docker DooD 运行时**：启动等待显示 socket 超时在清理容器前自动通过 Docker Engine API 摘录 `worker` / `relay` 容器末尾 15 行脱敏日志拼入报错。
