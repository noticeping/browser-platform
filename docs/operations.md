# 部署矩阵、异地备份与日常运维

## 一、单目录免路径污染规则（`--dir`）

`bp-center` 与 `bp-node` 均只接收单一数据根目录 `--dir <本地磁盘可写路径>`：
- 数据库（`center.db` / `node.db`）、加密胶囊库（`capsules/`）、解压内核（`engines/`）、本机静态加密主密钥（`0600`）全部收敛于 `--dir` 下；
- 启动时通过 `statfs` 强制校验 `--dir` 位于本地文件系统（ext4/xfs/btrfs/apfs/tmpfs 等），显式拒绝 NFS/SMB/CIFS 网络挂载盘以保障 SQLite WAL 锁语义安全；使用 `VACUUM INTO` 执行在线一致性热备。

---

## 二、节点部署三形态 × 双显示驱动正交矩阵（`3 × 2 = 6`）与域名策略

`bp-node` 在代码与协议层严格解耦「节点运行形态（`native`/`aio`/`docker`）× 显示驱动（`xvnc`/`selkies`）× 外置浏览器引擎（`<dir>/engines/`）」，标准部署交付收敛为 **6 种清晰组合（不构建冗余 `:both` 混合镜像）**，同时运行时环境变量保持正交以支持单机高玩按需并存：

| 节点运行形态 | `xvnc`（极简轻量 · TigerVNC/noVNC） | `selkies`（正版 Selkies 2.2.1 · WebCodecs + 隔离音频） | 隔离等级 |
| --- | --- | --- | --- |
| **`native`**（宿主机直跑） | `scripts/install-node.sh --display xvnc` + `BP_XVNC_LAUNCHER` | `scripts/install-node.sh --display selkies` + `BP_SELKIES_LAUNCHER` | Tier 2 |
| **`aio`**（单容器多实例） | `v3/Dockerfile.node-aio --target xvnc`（`bp-node-aio:v3-xvnc`） | `v3/Dockerfile.node-aio --target selkies`（`bp-node-aio:v3-selkies`） | Tier 2 |
| **`docker`**（DooD 兄弟容器） | `bp-node:v3` + `bp-relay:v3` + `bp-worker:v3-xvnc` | `bp-node:v3` + `bp-relay:v3` + `bp-worker:v3-selkies` | **Tier 1** |

1. **宿主机单二进制直跑（`native`）**：支持 root `systemd` 服务，也完整支持 **无 root / 仅特定可写目录权限** 部署。
   - **有 root 权限**：运行 `sudo ./scripts/install-node.sh --display xvnc|selkies --bin-dir <安装目录>/bin`（单机需并存体验时可选 `--display both`）安装系统依赖；其中正版 `selkies 2.2.1` 官方 `.deb` 经 SHA-256 校验安装至隔离目录 `/opt/selkies`，不污染宿主机 Python 环境；管理中心向导支持分别指定程序安装目录与数据目录，并直接生成可复制/下载的系统级 `bp-node.service`。
   - **无 root / 仅自有目录权限**：`bp-node`、`bp-display`/`bp-selkies` 及浏览器引擎（默认带 `--no-sandbox`）均无需 root，可将二进制、数据目录 `--dir`、日志及临时目录全部收敛在单一可写本地盘目录（如 `$HOME/bp-node`，不支持 NFS/SMB），并以 `systemctl --user`（向导可直接生成下载用户级 `bp-node.service`）、`tmux` 或 `nohup` 常驻。该模式要求宿主机已由管理员安装显示运行时与浏览器共享库（如 `install-node.sh` 安装的 `Xvnc`/`openbox`/`/usr/share/novnc` 或 `/opt/selkies`，且 `/tmp/.X11-unix` 可写）；`bp-display` 在缺少 `Xvnc`/`vncconfig` 软链时会自动回退调用 `Xtigervnc`/`tigervncconfig`。若目标机器既无 root 权限也未预装 X11/共享库，应直接选用 `aio` 单容器（Docker / Rootless Podman）。
   - 若本机运行 `cred-broker.service`（Vaultwarden 凭据代理），可在 `bp-center.service.d/cred-broker.conf` 中赋予 `SupplementaryGroups=cred-broker` 并放行 `/run/cred-broker` 读写路径，中心启动后自动免配接入 `/run/cred-broker/broker.sock`。
   - 若需离线代理出口国家核验，将 DB-IP / MaxMind `.mmdb` 放置于 `<center-dir>/geoip/country.mmdb` 或通过 `BP_GEOIP_MMDB` 指定路径即可零外部依赖启用。
2. **Docker 兄弟容器（DooD，`v3/Dockerfile.node` + `v3/Dockerfile.relay` + `v3/Dockerfile.worker`）**：
   - `bp-node:v3` 仅含纯 Go 静态二进制，挂载 `/var/run/docker.sock` 并配置 `BP_HOST_DATA_DIR`（宿主机真实数据目录）、`BP_DOCKER_RELAY_IMAGE=bp-relay:v3` 与 `BP_DOCKER_WORKER_IMAGE_XVNC` / `BP_DOCKER_WORKER_IMAGE_SELKIES`；节点启动时会自动检查并在后台预拉本机缺失的 `bp-relay`/`bp-worker` 镜像，创建容器若遇 `404` 亦会通过按镜像去重的单飞逻辑自动拉取后重试；管理中心「接入新节点向导」同步提供 `docker run` 命令与可直接下载的 `compose.yaml` 双 Tab 生成。
   - 每个实例创建专属 `internal: true` 隔离网段：双归属 `bp-relay` 同时接入 `bridge` 与内部网段（别名 `profile-relay:1080`），`bp-worker` 仅接入内部网段（禁特权、`CapDrop: NET_ADMIN/NET_RAW`、`no-new-privileges:true`、只读挂载 `/engines`、共享 `/run/bp-display/view.sock`、绝不挂载 `docker.sock` 与含代理凭据的 `controlDir`），提供 **Tier 1 内核级网络防漏**及 `bp-node` 升级热认领能力。
3. **Docker All-in-One 单容器（`v3/Dockerfile.node-aio`）**：免挂 `docker.sock`（建议 `--shm-size=1g`），按需选用 `v3-xvnc` 或 `v3-selkies`，适用于受限容器云、NAS 及个人 Mac / Windows（OrbStack / Docker Desktop / WSL2）一键启动。
4. **单机与多机统一拓扑及看屏路径（默认中心转发 + 免重启节点直连）**：
   - 无论单机还是多机集群，均按统一架构分别运行 `bp-center`（唯一控制台）与 `bp-node`（无头执行节点）；单机部署（Docker / 原生 Root / 原生非 Root）直接在同机运行两者并经回环端口接入（如 `127.0.0.1:29900`）。
   - 全集群默认仅需为 `bp-center` 配置唯一 HTTPS 域名，边缘节点无需域名与公网 Web 端口即可经主动 `mTLS (:29900)` 反向通道由中心统一转发看屏；`bp-node serve` 默认仅绑定本机回环 `127.0.0.1:17980`（仅处理 `/view/center-handoff` 与 `/view/<id>/*`，单节点单端口单域名复用给全部浏览器实例），也支持 `--listen ""` 彻底关闭入站监听。
   - 若跨洲远端节点需更低桌面延迟，在宿主机配置 HTTPS 反代指向 `127.0.0.1:17980` 并在中心「节点管理 → 配置」保存该直连域名即可：中心经反向 `mTLS` 实时推送 `DirectOrigin` 并由心跳兜底收敛，**无需重启 `bp-node` 也不中断运行中浏览器**（清空域名即立即热回退至中心转发）。

---

## 三、S3 / R2 异地备份与 mTLS 双阶段换证

1. **S3 兼容异地云桶（`BackupSink`）与中心全量加密灾备**：
   - **浏览器胶囊异地归档**：配置 AWS S3 / Cloudflare R2 / MinIO 桶后，每次封存生成的 `.bpbundle` 除存本地与中心外，自动幂等分段上传至云桶（对象内仅含最小路由头与密文流）。当节点整盘损毁时，在新机器凭云桶 `.bpbundle` + 主口令/恢复码即可完整盲恢复。
   - **中心全量加密热备与一键恢复（`v3/internal/centerbackup` + `bp-center restore`）**：复用同一套 S3/R2/本地归档配置（独立命名空间 `_center`），将 `center.db`（`VACUUM INTO` 在线热备快照）、`ca.json`、`secret.key`、`vault_key.json` 打包为单一零信任加密 `.bpcenter` 归档（复用中心 `vaultKey` 公钥封装 + `Argon2id` 恢复主口令 `PassSlot` + CA `Ed25519` 签名）。后台支持按 `1 / 6 / 12 / 24` 小时自动热备并按 `1–30` 份滚动裁剪，亦支持手动触发上传与离线下载 `.bpcenter`（开启或导出前强制要求管理员显式配置恢复主口令，杜绝使用未保存随机口令导致无法解密）；新机执行 `bp-center restore`（支持 `--file`、`--local-dir` 或 `--s3-*`，省略 `--seq` 时通过 `ListSeqs` 自动拉取最新快照，非空目录默认拒绝覆盖须显式加 `--force`）即可原子还原全部 4 个 `0600` 文件。
2. **mTLS 注册与双阶段安全换证**：
   - 节点首次接入使用中心签发的一次性 Enrollment Token 获取客户端证书并固定中心 CA Pin；未注册启动的 `bp-node serve` 每 2 秒轮询本地 SQLite 的 `enrollment_json`，执行 `bp-node enroll` 后自动同步中心金库公钥并建立 mTLS 反向通道与心跳，无需重启进程；
   - 证书在线续期采用**双阶段确认**：中心签发新证书后，必须收到节点落盘激活回执才吊销旧证书序号，消除网络抖动导致的断联死锁；
   - **换新中心两条合规路径**：① 在新机执行 `bp-center restore` 从 S3/R2 或离线 `.bpcenter` 加密包一键还原 `center.db`、`ca.json`、`secret.key`、`vault_key.json` 后启动 `bp-center serve`，原管理员密码立即可用且全部存量节点免重注册自动恢复 mTLS 连接；② 全新中心生成新 CA，在节点执行 `bp-node enroll --replace-center --token <token>` 显式换根后自动上报全量本地浏览器与最新胶囊。
3. **版本注入、遥测与分层在线升级（`v3/internal/buildinfo` + `v3/internal/selfupdate`）**：
   - 发版构建（`.github/workflows/release.yml` 与 5 个 Dockerfile）统一通过 `-ldflags` 向全部二进制注入真实 `VERSION` 与短 `Commit`；`bp-center --version`、`bp-node --version`、控制台页脚与节点心跳均展示真实版本；
   - 运行时实测进程部署形态（`native` / `aio` / `docker`）与二进制目录实际可写性：原生可写部署支持在中心 `/settings?tab=system` 或 `/nodes` 发起一键升级（下载 `.tar.gz` → 强制校验 `SHA256SUMS.txt` 与 ELF 文件头 → 同盘原子替换 → 优雅停服并经 `execve` 原地平滑重启，兼容 `systemd` / `systemd --user` / `nohup`）；原生只读加固部署与 Docker / AIO 容器不进行进程内覆写，界面自动给出精准的一键复制宿主机/镜像升级命令（DooD 节点额外支持一键经 `docker.sock` 刷新 `bp-relay` / `bp-worker` 底座镜像）。
