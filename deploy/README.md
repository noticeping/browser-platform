# Browser Platform 部署指南

本目录提供开箱即用的 Docker Compose 模板与全形态部署说明。

`bp-center` 是唯一的 Web 管理控制台与统一 `/mcp` 入口；`bp-node` 是无头执行节点（不提供独立管理面板，默认仅在回环地址 `127.0.0.1:17980` 提供看屏通道，也支持 `--listen ""` 完全关闭入站监听）。无论单机还是多机集群，均按统一架构部署 `bp-center` 与 `bp-node`（单机场景直接在同机运行两者并通过回环地址接入即可）。

## 文件清单

| 文件 | 用途 | 默认隔离等级 |
| :--- | :--- | :--- |
| [compose.center.yaml](compose.center.yaml) | 部署统一管理中心 `bp-center` | — |
| [compose.node-dood.yaml](compose.node-dood.yaml) | 部署 Docker 兄弟容器节点（DooD） | **Tier 1 · 内核级防漏** |
| [compose.node-aio.yaml](compose.node-aio.yaml) | 部署无头单容器一体包节点（免 `docker.sock`） | Tier 2 · 应用层代理沙箱 |

> **前提条件**：数据目录（`--dir` / 挂载到 `/data` 的宿主机目录）必须位于**本地磁盘文件系统**（ext4 / xfs / btrfs / apfs 等），启动时会自动拒绝 NFS / SMB / CIFS 网络盘以保障 SQLite WAL 安全。

---

## 一、部署统一管理中心（`bp-center`）

全集群默认仅需为管理中心配置 **1 个 HTTPS 域名**（例如 `https://center.example.com`；纯本机体验也可直接使用 `http://127.0.0.1:17990`），并开放节点反向建链用的 TCP **`29900`** 端口；所有边缘节点均可无域名、无公网入站端口直接接入。

### 方式 1：Docker Compose（推荐）

`bp-center` 镜像基于 `distroless:nonroot`（容器内 UID `65532`），首次启动前先创建并授权数据目录：

```bash
curl -fsSLO https://raw.githubusercontent.com/noticeping/browser-platform/main/deploy/compose.center.yaml
mkdir -p ./bp-center-data && sudo chown 65532:65532 ./bp-center-data

BP_CENTER_ORIGIN=https://center.example.com \
  docker compose -f compose.center.yaml up -d

# 查看初始管理员密码
docker compose -f compose.center.yaml logs bp-center | grep -i "Initial center administrator password"
```

可选环境变量（可直接写入同目录 `.env`）：

| 变量 | 默认值 | 说明 |
| :--- | :--- | :--- |
| `BP_CENTER_ORIGIN` | `http://127.0.0.1:17990` | 中心对外访问 HTTPS 域名（务必与反代域名一致） |
| `BP_CENTER_DATA_DIR` | `./bp-center-data` | 中心数据目录（保存 `center.db`、CA、金库胶囊） |
| `BP_CENTER_HTTP_BIND` | `127.0.0.1:17990:17990` | 面板 HTTP 映射（前置反代时保持仅监听 `127.0.0.1`） |
| `BP_CENTER_MTLS_PORT` | `29900` | 节点双向 mTLS 接入端口 |
| `BP_TAG` | `v3` | 镜像标签（可固定为具体版本如 `v3.0.2`） |

### 方式 2：Linux 静态二进制（支持 Root 与非 Root）

**Root 部署（系统服务）**：

```bash
ARCH=$(uname -m | sed 's/x86_64/amd64/;s/aarch64/arm64/')
sudo install -d -m 755 /opt/bp-v3/bin /var/lib/bp-center
curl -fsSL "https://github.com/noticeping/browser-platform/releases/latest/download/bp-center-linux-${ARCH}.tar.gz" \
  | sudo tar -xz --no-same-owner -C /opt/bp-v3/bin

/opt/bp-v3/bin/bp-center serve \
  --dir /var/lib/bp-center \
  --listen 127.0.0.1:17990 \
  --mtls-listen 0.0.0.0:29900 \
  --origin https://center.example.com
```

**非 Root 部署（单目录收敛）**：无需 `sudo`，直接将二进制与数据放于 `$HOME/bp-center`：

```bash
ARCH=$(uname -m | sed 's/x86_64/amd64/;s/aarch64/arm64/')
mkdir -p "$HOME/bp-center"/{bin,data}
curl -fsSL "https://github.com/noticeping/browser-platform/releases/latest/download/bp-center-linux-${ARCH}.tar.gz" \
  | tar -xz -C "$HOME/bp-center/bin"

"$HOME/bp-center/bin/bp-center" serve \
  --dir "$HOME/bp-center/data" \
  --listen 127.0.0.1:17990 \
  --mtls-listen 0.0.0.0:29900 \
  --origin http://127.0.0.1:17990
```

### 前置 HTTPS 反向代理示例（需支持 WebSocket）

- **Caddy**：
  ```caddyfile
  center.example.com {
      reverse_proxy 127.0.0.1:17990
  }
  ```
- **Nginx**（核心片段）：
  ```nginx
  location / {
      proxy_pass http://127.0.0.1:17990;
      proxy_http_version 1.1;
      proxy_set_header Host $host;
      proxy_set_header X-Real-IP $remote_addr;
      proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
      proxy_set_header X-Forwarded-Proto $scheme;
      proxy_set_header Upgrade $http_upgrade;
      proxy_set_header Connection "upgrade";
      proxy_read_timeout 3600s;
  }
  ```

---

## 二、接入无头执行节点（`bp-node`）

> **推荐做法**：登录管理中心后直接打开 **节点管理 → 接入新节点（`/nodes/enroll`）**，签发一次性注册令牌后选择形态、显示驱动与看屏网络模式（默认中心转发 / 纯零监听 `--listen ""` / 预配直连），向导会自动填入中心地址、目录与令牌，并提供可一键下载的定制 `compose.yaml` 或 `bp-node.service`。
>
> **单机同机部署说明**：若 `bp-center` 与 `bp-node` 部署在同一台宿主机上，原生节点直接将 `--center` / `--mtls-url` 指向 `http://127.0.0.1:17990` 与 `https://127.0.0.1:29900`（Docker 容器节点可使用中心域名、宿主机局域网 IP 或 `host.docker.internal`），全流程与多机完全一致。

以下为 4 种接入方式的手动 Compose / 命令参考（先在中心 `/nodes/enroll` 签发一次性 `<TOKEN>`）：

### 1. Docker 兄弟容器（DooD · Tier 1 强隔离 · 生产首选）

```bash
curl -fsSLO https://raw.githubusercontent.com/noticeping/browser-platform/main/deploy/compose.node-dood.yaml
sudo mkdir -p /var/lib/bp-node

# 默认启动 Xvnc 驱动（仅回环映射 127.0.0.1:17980，无独立管理面板）：
BP_HOST_DATA_DIR=/var/lib/bp-node \
  docker compose -f compose.node-dood.yaml up -d

# 如仅需 Selkies 驱动：
# BP_HOST_DATA_DIR=/var/lib/bp-node BP_DOCKER_WORKER_IMAGE_XVNC= \
#   BP_DOCKER_WORKER_IMAGE_SELKIES=ghcr.io/noticeping/bp-worker:v3-selkies \
#   docker compose -f compose.node-dood.yaml up -d

# 如需单节点同时启用 Xvnc + Selkies 双驱动：
# BP_HOST_DATA_DIR=/var/lib/bp-node \
#   BP_DOCKER_WORKER_IMAGE_SELKIES=ghcr.io/noticeping/bp-worker:v3-selkies \
#   docker compose -f compose.node-dood.yaml up -d

# 执行一次性 mTLS 注册（注册后约 2 秒自动入网，无需重启容器）
docker compose -f compose.node-dood.yaml exec bp-node bp-node enroll \
  --dir /data --name "edge-node-01" \
  --center https://center.example.com \
  --mtls-url https://center.example.com:29900 \
  --token "<TOKEN>"
```

### 2. 单容器一体包（AIO · Tier 2 · 免 `docker.sock`）

```bash
curl -fsSLO https://raw.githubusercontent.com/noticeping/browser-platform/main/deploy/compose.node-aio.yaml

# Xvnc（默认）或 BP_DISPLAY=selkies
docker compose -f compose.node-aio.yaml up -d

docker compose -f compose.node-aio.yaml exec bp-node bp-node enroll \
  --dir /data --name "edge-aio-01" \
  --center https://center.example.com \
  --mtls-url https://center.example.com:29900 \
  --token "<TOKEN>"
```

### 3. 宿主机原生（Root · 自定义安装目录 + `systemd`）

支持 Debian 12/13 与 Ubuntu 24.04（`amd64` / `arm64`），程序安装目录与数据目录可自由指定：

```bash
ARCH=$(uname -m | sed 's/x86_64/amd64/;s/aarch64/arm64/')
INSTALL_DIR=/opt/bp-v3
DATA_DIR=/var/lib/bp-node
DISPLAY_DRV=xvnc   # 可选 xvnc / selkies / both

sudo install -d -m 755 "${INSTALL_DIR}/bin" "${DATA_DIR}"
curl -fsSL "https://github.com/noticeping/browser-platform/releases/latest/download/bp-node-linux-${ARCH}.tar.gz" \
  | sudo tar -xz --no-same-owner -C "${INSTALL_DIR}/bin"
sudo "${INSTALL_DIR}/bin/install-node.sh" --display "${DISPLAY_DRV}" --bin-dir "${INSTALL_DIR}/bin"

# 将中心向导生成的 bp-node.service 安装为系统服务并启动：
sudo install -m 644 bp-node.service /etc/systemd/system/bp-node.service
sudo systemctl daemon-reload && sudo systemctl enable --now bp-node

# 注册到中心（注册后约 2 秒自动入网，无需重启服务）
sleep 1 && sudo "${INSTALL_DIR}/bin/bp-node" enroll \
  --dir "${DATA_DIR}" --name "edge-native-01" \
  --center https://center.example.com \
  --mtls-url https://center.example.com:29900 \
  --token "<TOKEN>"
```

### 4. 宿主机原生（零 Root · 纯用户态 `sysroot` 单目录收敛）

支持 Debian 12/13 与 Ubuntu 24.04（`amd64` / `arm64`），**全程无需 `root`/`sudo`、无需 Docker、无需管理员预装 X11/GTK**；二进制、用户态 `sysroot`、数据、日志与临时目录全部收敛于 `$BP_ROOT`，卸载只需删除该目录：

```bash
export BP_ROOT="$HOME/bp-node"
DISPLAY_DRV=xvnc   # 可选 xvnc / selkies / both
mkdir -p "$BP_ROOT"/{bin,data,logs,tmp} ~/.config/systemd/user
ARCH=$(uname -m | sed 's/x86_64/amd64/;s/aarch64/arm64/')
curl -fsSL "https://github.com/noticeping/browser-platform/releases/latest/download/bp-node-linux-${ARCH}.tar.gz" \
  | tar -xz -C "$BP_ROOT/bin"
chmod +x "$BP_ROOT/bin/bp-node" "$BP_ROOT/bin/"bp-* "$BP_ROOT/bin/install-node.sh"

# 零 Root 自动构建纯用户态 sysroot（含 Xvnc/Xvfb 包装器、Selkies venv 包装器、env.sh 与 bp-node-user 启动器）
"$BP_ROOT/bin/install-node.sh" --user --prefix "$BP_ROOT" --bin-dir "$BP_ROOT/bin" --display "${DISPLAY_DRV}"

# 将中心向导生成的用户级 bp-node.service 放入 ~/.config/systemd/user/ 并启动（或用 nohup "$BP_ROOT/bin/bp-node-user" serve ...）：
cp bp-node.service ~/.config/systemd/user/bp-node.service
systemctl --user daemon-reload && systemctl --user enable --now bp-node

sleep 1 && "$BP_ROOT/bin/bp-node-user" enroll \
  --dir "$BP_ROOT/data" --name "edge-user-01" \
  --center https://center.example.com \
  --mtls-url https://center.example.com:29900 \
  --token "<TOKEN>"
```

> 非 Root 下若需退出 SSH 后保持 `systemd --user` 常驻，需开启 linger（`loginctl enable-linger "$USER"`）或使用 `nohup` / `tmux`。`--user` 模式仅对 `Xvnc`/`Xvfb` 套薄层 `proot` 解决 `/usr/bin/xkbcomp` 路径，浏览器内核与 Selkies 编码器均 100% 原生直跑（无需 `/tmp/.X11-unix` 目录写权限，自动兼容 Linux 抽象 X11 套接字）。若目标机器已由管理员预装系统依赖，可直接跳过 `install-node.sh --user` 用 `$BP_ROOT/bin/bp-node` 启动；非 Debian/Ubuntu（如 Alpine / RHEL）或禁用 `ptrace` 的受限容器建议选用 **AIO 单容器**（Docker / Rootless Podman）。

---

## 三、安装与登记浏览器内核

节点入网后，进入管理中心 **节点管理 → 引擎（`/nodes/<id>/engines`）** 提供两种独立方式（双子 Tab）：

- **方式 1：在线一键安装（推荐）**
  - 内置上游预编译基线清单（`xiaozhou26/Chromix v157.0.8103.78` 约 247 MB 与 `daijro/camoufox v159.0-beta.43` 约 1.25 GB），按节点架构自动匹配对应 `.zip` 包；
  - 点击 **一键安装** 后，节点自动完成「下载（含速率与 ETA）→ SHA-256 校验 → 安全解压与原子替换 → 自动写入 `node.db` 登记」，支持随时取消；
  - 点击右上角 **检查上游更新** 可实时查询 `xiaozhou26/Chromix` 与 `daijro/camoufox` 最新 Release 与 SHA-256，发现新版后直接点 **一键升级至新版**（可选配 `BP_GITHUB_TOKEN` 环境变量提升中心查询限额）；
  - 国内或内网环境可在卡片内展开 **自定义下载源 / 代理** 填写镜像加速 URL 或 `http://`/`socks5://` 代理。
- **方式 2：手动登记本地目录（离线兜底）**
  - 手动将上游预编译 `Chromix` / `Camoufox` 解压至 `<节点数据目录>/engines/<chromix|camoufox>/`，切换至 **手动登记本地目录** Tab 填写版本与路径登记即可。

---

## 四、常用运维操作

- **版本查看与升级（建议先升中心、再升节点）**：
  - 命令行可随时执行 `bp-center --version` / `bp-node --version` 查看当前精确版本与短 Commit；管理中心 **管理员设置 → 系统与更新（`/settings?tab=system`）** 与 **节点管理（`/nodes`）** 会实时对比 GitHub Releases 最新版本并标识各节点是否可升级。
  - **原生部署（进程对二进制目录可写，如普通用户单目录或 `User=root` 服务）**：可直接在中心点击 **一键升级管理中心 / 一键在线升级节点**（自动下载官方 `.tar.gz`、强制校验 `SHA256SUMS.txt` 与 ELF 文件头、原子替换并通过 `execve` 平滑原地重启，支持自定义国内镜像源与代理）。
  - **原生最小权限加固部署（如 `/opt/bp-v3/bin` 归 `root` 只读、服务降权运行）**：网页自动降级展示含实际目录与架构的一键复制 `sudo` 升级命令。
  - **Docker Compose（中心 / DooD / AIO）**：不在容器内覆盖二进制，按标准拉取新镜像重建（网页直接提供一键复制命令）：
    ```bash
    docker compose -f compose.center.yaml pull && docker compose -f compose.center.yaml up -d
    ```
    *(DooD 节点升级 `bp-node` 容器时会自动热认领运行中浏览器容器不中断会话；也可在中心节点升级弹窗内一键点击「刷新 DooD 底座镜像」经 `docker.sock` 拉取最新 `bp-relay`/`bp-worker` 镜像。)*
- **免重启切换看屏模式（中心转发 / 节点直连）**：
  - 节点默认监听 `127.0.0.1:17980`（每个节点只需 1 个端口 + 1 个域名，按 `/view/<browser_id>/*` 复用给该节点全部浏览器实例）。
  - 需要启用直连看屏时，在节点宿主机配置 HTTPS 反代指向 `127.0.0.1:17980`，并在中心 **节点管理 → 配置** 填写该直连域名保存；中心会立即经反向 mTLS 通道推送并持久化 `DirectOrigin`，**无需重启 `bp-node`，也不中断运行中浏览器**（离线节点重连心跳时自动补齐；清空域名即立即切回中心转发）。
  - 若确定永久只走中心转发且需零入站端口，可将节点启动参数设为 `--listen ""`（Docker 模式同步移除 `ports:`）。
- **中心全量加密热备与新机一键恢复（免节点重注册）**：
  - 管理中心的全部身份与状态仅由数据目录下的 4 个文件定义：`center.db`、`ca.json`、`secret.key`、`vault_key.json`。
  - 在 **管理员设置 → 密码与主口令** 显式设置恢复主口令并在 **云备份与灾备 → 异地云存储** 配置 S3 / Cloudflare R2（或本地目录）后，切换至 **中心全量灾备** 即可开启每 `1 / 6 / 12 / 24` 小时自动零信任加密热备（保留最近 `1–30` 份）或随时手动触发上传 / 下载 `.bpcenter` 加密包。
  - 新机整盘恢复时，执行页面预生成的单行恢复命令即可自动拉取云端最新快照、验签解密并原子落盘（重启 `bp-center serve` 后原管理员密码立即生效，全部存量节点自动恢复 mTLS 连接无需重注册）：
    ```bash
    BP_S3_SECRET_KEY="<SecretKey>" BP_RECOVERY_PASSPHRASE="<恢复主口令>" \
      bp-center restore --dir /var/lib/bp-center \
      --s3-endpoint "https://<endpoint>" --s3-region auto --s3-bucket "<bucket>" --s3-access-key "<AccessKey>"
    ```
    *(若从手动下载的离线包恢复，改为 `BP_RECOVERY_PASSPHRASE="<恢复主口令>" bp-center restore --dir /var/lib/bp-center --file ./bp-center-backup-*.bpcenter`；覆盖非空目录需显式加 `--force`。)*
- **将存量节点换绑到新中心**：在新中心签发令牌后，于节点执行 `bp-node enroll --replace-center --dir <数据目录> --center <新中心> --mtls-url <新mTLS> --token <TOKEN>`。
- **更多运维规格**：S3 / R2 异地备份、mTLS 双阶段证书轮换与 Vaultwarden `cred-broker` 接入详见 [docs/operations.md](../docs/operations.md)。

---

## 五、原生部署卸载与清理

> **卸载前提醒**：请先在管理中心停止或搬迁该节点上的浏览器实例，并确认所需胶囊与中心 `.bpcenter` 灾备包已备份；节点停服后可在管理中心 **节点管理** 删除对应节点记录。

### 1. 原生节点（零 Root · 纯用户态 `sysroot` 单目录）

```bash
export BP_ROOT="$HOME/bp-node"   # 替换为你的实际目录

# 若使用 systemd --user 常驻：
systemctl --user disable --now bp-node 2>/dev/null || true
rm -f ~/.config/systemd/user/bp-node.service
systemctl --user daemon-reload 2>/dev/null || true

# 若使用 nohup / tmux 后台运行：
pkill -f "$BP_ROOT/bin/bp-node serve" 2>/dev/null || true

# 彻底删除单目录（二进制、用户态 sysroot、数据、日志与内核一次性清空，宿主机零残留）
rm -rf "$BP_ROOT"
```

### 2. 原生节点（Root · 系统级 `systemd`）

```bash
INSTALL_DIR=/opt/bp-v3       # 替换为你的实际程序目录
DATA_DIR=/var/lib/bp-node    # 替换为你的实际数据目录

sudo systemctl disable --now bp-node
sudo rm -f /etc/systemd/system/bp-node.service
sudo systemctl daemon-reload

# 删除节点二进制（若同机还在运行 bp-center，只删节点文件，勿整目录删 ${INSTALL_DIR}）
sudo rm -f "${INSTALL_DIR}/bin/bp-node" "${INSTALL_DIR}/bin/bp-display" \
           "${INSTALL_DIR}/bin/bp-selkies" "${INSTALL_DIR}/bin/install-node.sh"
# 若该目录仅用于节点，可直接清理整个目录：
# sudo rm -rf "${INSTALL_DIR}"

# 确认无需保留本地胶囊、内核与配置后再删除数据目录（不可逆）：
sudo rm -rf "${DATA_DIR}"

# 可选：若安装过 Selkies 2.2.1 隔离包（/opt/selkies）或 Xvnc，可按需卸载：
# sudo apt-get purge -y selkies tigervnc-standalone-server novnc
# sudo apt-get autoremove -y   # 执行前请确认宿主机无其他程序依赖这些共享库
```

### 3. 原生管理中心（`bp-center`）

- **Root（`systemd`）**：
  ```bash
  sudo systemctl disable --now bp-center
  sudo rm -f /etc/systemd/system/bp-center.service
  sudo systemctl daemon-reload
  sudo rm -f /opt/bp-v3/bin/bp-center
  # 确认已备份 .bpcenter 与恢复主口令后，再删除中心数据目录（不可逆）：
  sudo rm -rf /var/lib/bp-center
  ```
- **非 Root（单目录）**：停止 `bp-center` 进程（或移除 `~/.config/systemd/user/bp-center.service`），确认备份妥当后直接执行 `rm -rf "$HOME/bp-center"`。
- 若曾配置 Caddy / Nginx 反代或防火墙端口，按需一并移除对应站点块与放行规则。
