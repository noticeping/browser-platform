# Browser Platform

[![Release](https://github.com/noticeping/browser-platform/actions/workflows/release.yml/badge.svg)](https://github.com/noticeping/browser-platform/actions/workflows/release.yml)
![Go 1.26+](https://img.shields.io/badge/Go-1.26%2B%20(CGO__ENABLED%3D0)-00ADD8?logo=go&logoColor=white)
![Platforms](https://img.shields.io/badge/Linux-amd64%20%7C%20arm64-2ea44f)
![Version](https://img.shields.io/badge/Version-v3.0-blue)

以**流式加密浏览器胶囊（`.bpbundle v1`）**为核心资产的自托管防关联浏览器与 AI 自动化平台。

系统采用纯 Go（`CGO_ENABLED=0`）无外部运行时依赖的双守护进程解耦架构：

- **自治节点（`bp-node`）**：自带完整 Web 控制台、本地 SQLite WAL、代理转发、看屏网关与 22 工具 `/mcp` 端点，**可 100% 脱离中心独立运行**。
- **管理中心（`bp-center`）**：可选多节点统一控制面，通过节点主动发起的**反向 `mTLS (:29900)` 通道**统一管理集群，边缘节点**无需独立域名与公网 Web 端口**即可实现新建、看屏转发、跨节点在线搬家、单写防双开租约与全局 26 工具 `/mcp` 路由。

---

## 核心特性

- **流式加密胶囊与异地盲恢复（`.bpbundle v1`）**
  - 采用 4 MiB 分块 `AES-256-GCM`、`Ed25519` 公开路由头签名、`X25519` 公钥双槽封装与 `Argon2id` 主口令灾备槽，内层 `manifest.json` 加密存储业务元数据，云端对象存储零明文暴露。
  - 支持本地秒停封存、异步镜像至中心金库与 S3 / Cloudflare R2 / MinIO；整盘损毁时凭单文件 `.bpbundle` + 恢复口令即可在新节点盲恢复。
  - 每实例支持最多 5 个命名里程碑快照与严格单调序号回滚。
- **三轴正交解耦部署（运行形态 × 显示驱动 × 浏览器内核）**
  - **运行形态**：`docker`（DooD 兄弟容器，Tier 1 内核防漏）、`aio`（单容器一体包，适配 Linux / macOS / Windows 桌面容器）、`native`（宿主机原生进程，区分非 Root 单目录与原生 Root 自定义安装/数据目录）。
  - **显示驱动**：`xvnc`（TigerVNC / noVNC，极简轻量，支持双向 UTF-8 文本与 PNG 图片剪贴板、中文 IME 桥接与移动端适配）与正版上游 **`selkies 2.2.1`**（WebCodecs H.264/VP9/AV1 高清串流 + 隔离 PulseAudio 音频 + 文件传输）。
  - **外置内核**：纯 Go 插件直驱官方预编译 **`Chromix`（Chromium 157）** 与 **`Camoufox`（Firefox 159）**，与节点安装解耦，支持跨节点版本对齐巡检。
- **指纹一致性、代理池与健康体检**
  - 内置 12 国地区 / 6 档显示模板，支持中心自定义地区、屏幕与全局模板库。
  - 结构化 `AES-256-GCM` 代理池，支持直连 / SOCKS5 / HTTP CONNECT、Resin 粘性多账号轮转模式（`account_round`，收轮即焚不污染基线胶囊）、多节点代理测速与纯 Go 离线 GeoIP MMDB 国家核验。
  - 内置 FP5 实时 JS 运行时指纹体检（22 项信号校验）与集群漂移告警总览。
- **单写租约、在线搬家与失联复活**
  - 基于 `owner_epoch` 线性化的四阶段受控跨节点搬家（前置校验目标内核并自动适配显示驱动）。
  - 支持按实例选择 `strict_lease`（断联超时 <1s 内数据面自动断流封存）或 `offline_autonomous`（断网自治）策略，支持旧节点重连自动围栏（`fenced`）。
- **原生 AI 自动化（`/mcp`）与人机协同**
  - 标准 Streamable HTTP `/mcp`（节点 22 工具 + 中心 4 编排工具 = 26 工具），支持手动 `bpai1.*` 与标准 OAuth 2.0 PKCE 授权、4 级作用域隔离与调用审计。
  - 看屏界面统一注入 Shadow DOM 双悬浮窗（人机协同交接/轮次悬浮条 + Vaultwarden `cred-broker` 凭据/TOTP 快捷卡片），AI 填表全程零明文密码返回。

---

## 系统拓扑

```text
  管理员浏览器 / AI MCP 客户端 (OAuth 2.0 PKCE 或 Bearer Token)
                     │ HTTPS (唯一必需域名)
                     ▼
          ┌─────────────────────┐          ┌─────────────────────────┐
          │   bp-center (中心)   │◄────────►│  cred-broker / Vaultwarden
          │  center.db · Vault  │  UnixSock└─────────────────────────┘
          └──────────┬──────────┘
                     ▲  节点主动建立反向 mTLS (:29900) 隧道
                     │  (NAT/内网边缘节点免域名、免公网入站端口)
        ┌────────────┴────────────┐
        ▼                         ▼
┌───────────────┐         ┌───────────────┐         ┌───────────────────┐
│   bp-node A   │         │   bp-node B   │────────►│ S3 / R2 / MinIO   │
│ Docker Tier 1 │         │ Native / AIO  │ 异步归档 │ 密文 .bpbundle 库 │
└───────────────┘         └───────────────┘         └───────────────────┘
```

---

## 节点部署矩阵（`3 × 2 = 6`）与隔离边界

| 运行形态 | `xvnc`（极简轻量 · TigerVNC/noVNC） | `selkies`（正版 Selkies 2.2.1 · WebCodecs + 音频） | 隔离等级 | 适用环境 |
| :--- | :--- | :--- | :--- | :--- |
| **`docker`（DooD 兄弟容器）** | `bp-node:v3` + `bp-relay:v3` + `bp-worker:v3-xvnc` | `bp-node:v3` + `bp-relay:v3` + `bp-worker:v3-selkies` | **Tier 1 · 内核级防漏** | Linux 宿主机 + Docker |
| **`aio`（单容器一体包）** | `bp-node-aio:v3-xvnc` | `bp-node-aio:v3-selkies` | Tier 2 · 应用层代理沙箱 | Linux / macOS / Windows（Docker / OrbStack / WSL2） |
| **`native`（宿主机原生进程）** | `bp-node` + `bp-display` | `bp-node` + `bp-selkies` | Tier 2 · 应用层代理沙箱 | Debian 12/13 · Ubuntu 24.04（支持非 Root 单目录 / Root `systemd`） |

> **隔离等级说明**：
> - **Tier 1（`docker`）**：每实例运行于独立 `internal: true` 隔离网段，浏览器 Worker 容器无公网出口且剥离 `NET_ADMIN`/`NET_RAW`，仅经双归属 `bp-relay` 出站，实现内核级 `fail-closed` 防漏。
> - **Tier 2（`aio` / `native`）**：通过本机 `localrelay` 与浏览器参数强制代理与远程 DNS、约束 WebRTC 走代理并关闭 DoH；适合常规多开与桌面容器场景，不承诺防御被攻陷进程的底层直连绕过。
> - 数据目录 `--dir` 必须位于本地文件系统（ext4/xfs/btrfs/apfs 等），启动时自动拒绝 NFS/SMB/CIFS 网络挂载盘以保障 SQLite WAL 安全。

---

## 快速开始

### 1. 单机最快体验（自治节点，无需部署中心）

使用单容器一体包（按需选 `v3-xvnc` 或 `v3-selkies`）：

```bash
docker run -d \
  --name bp-node \
  --restart unless-stopped \
  --shm-size=1g \
  -p 127.0.0.1:17980:17980 \
  -v ./bp-node-data:/data \
  ghcr.io/noticeping/bp-node-aio:v3-xvnc \
  serve --dir /data --listen 0.0.0.0:17980 --origin http://127.0.0.1:17980 --backend native

# 查看首次启动生成的初始管理员密码
docker logs bp-node | grep -i "Initial node administrator password"
```

访问 `http://127.0.0.1:17980` 登录节点工作台。

---

### 2. 部署统一管理中心（`bp-center`）

**方式 A：Docker 运行（推荐）**

```bash
docker run -d \
  --name bp-center \
  --restart unless-stopped \
  -p 127.0.0.1:17990:17990 \
  -p 29900:29900 \
  -v /var/lib/bp-center:/data \
  ghcr.io/noticeping/bp-center:v3 \
  serve \
    --dir /data \
    --listen 0.0.0.0:17990 \
    --mtls-listen 0.0.0.0:29900 \
    --origin https://center.example.com

docker logs bp-center | grep -i "Initial center administrator password"
```

**方式 B：Linux 静态二进制运行**

```bash
ARCH=$(uname -m | sed 's/x86_64/amd64/;s/aarch64/arm64/')
sudo install -d -m 755 /opt/bp-v3/bin /var/lib/bp-center
curl -fsSL "https://github.com/noticeping/browser-platform/releases/latest/download/bp-center-linux-${ARCH}.tar.gz" \
  | sudo tar -xz -C /opt/bp-v3/bin

/opt/bp-v3/bin/bp-center serve \
  --dir /var/lib/bp-center \
  --listen 127.0.0.1:17990 \
  --mtls-listen 0.0.0.0:29900 \
  --origin https://center.example.com
```

前置用 Caddy / Nginx 将 `https://center.example.com` 反向代理至 `127.0.0.1:17990`（放行 WebSocket `Upgrade` 即可），并开放节点入网所需的 TCP `29900` 端口。

---

### 3. 接入新节点到管理中心

登录管理中心后进入 **节点管理 → 接入新节点（`/nodes/enroll`）**：

1. 点击 **签发一次性注册令牌**（30 分钟有效，消费即失效）。
2. 选择 **安装形态**（DooD / AIO / 宿主机原生）与 **显示驱动**（`xvnc` / `selkies`）。
3. 填写节点名称与目录（宿主机原生支持显式切换 **非 Root 单目录** 或 **原生 Root 自定义安装/数据目录**）。
4. 一键复制命令，或直接下载自动生成的 `compose.yaml` / `bp-node.service`（系统级或 `systemd --user` 用户级）。

<details>
<summary>查看 3 种形态（DooD / 单容器一体包 AIO / 宿主机原生）接入中心命令示例</summary>

**1. Docker 兄弟容器（DooD · Tier 1 · Xvnc）：**

```bash
docker run -d --name edge-node-01 --restart unless-stopped \
  -p 127.0.0.1:17980:17980 \
  -v /var/lib/bp-node:/data \
  -v /var/run/docker.sock:/var/run/docker.sock \
  -e BP_HOST_DATA_DIR=/var/lib/bp-node \
  -e BP_DOCKER_RELAY_IMAGE=ghcr.io/noticeping/bp-relay:v3 \
  -e BP_DOCKER_WORKER_IMAGE_XVNC=ghcr.io/noticeping/bp-worker:v3-xvnc \
  -e BP_WAIT_DISPLAY_SOCKET=1 \
  ghcr.io/noticeping/bp-node:v3 \
  serve --dir /data --listen 0.0.0.0:17980 --origin http://127.0.0.1:17980 --backend docker

docker exec edge-node-01 bp-node enroll \
  --dir /data --name "edge-node-01" \
  --center https://center.example.com \
  --mtls-url https://center.example.com:29900 \
  --token "<一次性注册令牌>"
```

**2. 单容器一体包（AIO · Tier 2 · 免 `docker.sock`，按需选 `v3-xvnc` 或 `v3-selkies`）：**

```bash
docker run -d --name edge-aio-01 --restart unless-stopped --shm-size=1g \
  -p 127.0.0.1:17980:17980 \
  -v ./bp-node-data:/data \
  ghcr.io/noticeping/bp-node-aio:v3-xvnc \
  serve --dir /data --listen 0.0.0.0:17980 --origin http://127.0.0.1:17980 --backend native

docker exec edge-aio-01 bp-node enroll \
  --dir /data --name "edge-aio-01" \
  --center https://center.example.com \
  --mtls-url https://center.example.com:29900 \
  --token "<一次性注册令牌>"
```

**3. 宿主机原生（Root · 自定义目录）：**

```bash
ARCH=$(uname -m | sed 's/x86_64/amd64/;s/aarch64/arm64/')
sudo install -d -m 755 /opt/bp-v3/bin /var/lib/bp-node
curl -fsSL "https://github.com/noticeping/browser-platform/releases/latest/download/bp-node-linux-${ARCH}.tar.gz" \
  | sudo tar -xz -C /opt/bp-v3/bin
sudo /opt/bp-v3/bin/install-node.sh --display xvnc --bin-dir /opt/bp-v3/bin
# 搭配向导下载的 bp-node.service 启用 systemd 常驻服务后执行：
/opt/bp-v3/bin/bp-node enroll --dir /var/lib/bp-node --name "edge-native-01" \
  --center https://center.example.com --mtls-url https://center.example.com:29900 --token "<一次性注册令牌>"
```

**4. 宿主机原生（非 Root · 单目录收敛）：**

```bash
export BP_ROOT="$HOME/bp-node"
mkdir -p "$BP_ROOT"/{bin,data,novnc,logs,tmp}
ARCH=$(uname -m | sed 's/x86_64/amd64/;s/aarch64/arm64/')
curl -fsSL "https://github.com/noticeping/browser-platform/releases/latest/download/bp-node-linux-${ARCH}.tar.gz" \
  | tar -xz -C "$BP_ROOT/bin"
# 搭配向导下载的用户级 bp-node.service（systemd --user）或 nohup 启动后执行：
"$BP_ROOT/bin/bp-node" enroll --dir "$BP_ROOT/data" --name "edge-user-01" \
  --center https://center.example.com --mtls-url https://center.example.com:29900 --token "<一次性注册令牌>"
```

</details>

---

### 4. 准备浏览器内核

> 当前版本中心仅负责**远程登记元数据**（经反向 `mTLS` 写入节点 `node.db`），**不会从中心传输内核文件本体**。

1. 在目标节点将官方预编译的 `Chromix`（`v157+`）或 `Camoufox`（`v159+`）解压到节点数据目录下的 `<dir>/engines/<chromix|camoufox>/`。
2. 在中心进入 **节点管理 → 引擎**，填写引擎名、版本号与安装路径并点击「登记并下发节点」，中心即经 `mTLS` 写入该节点引擎表，随后便可创建与启动实例（详见 [docs/engines.md](docs/engines.md)）。

---

## 预构建镜像与发行包

每次推送 `v*` 标签或手动执行 [release.yml](.github/workflows/release.yml) 会自动完成 CI 验证并构建 `linux/amd64` + `linux/arm64` 双架构产物：

| 类型 | 产物地址 | 说明 |
| :--- | :--- | :--- |
| **GHCR 镜像** | `ghcr.io/noticeping/bp-center:v3` | 管理中心 |
| **GHCR 镜像** | `ghcr.io/noticeping/bp-node:v3` | DooD 节点控制器（纯静态 Go） |
| **GHCR 镜像** | `ghcr.io/noticeping/bp-relay:v3` | Tier 1 独立隔离代理容器 |
| **GHCR 镜像** | `ghcr.io/noticeping/bp-worker:v3-xvnc` / `:v3-selkies` | Tier 1 隔离显示 Worker 容器 |
| **GHCR 镜像** | `ghcr.io/noticeping/bp-node-aio:v3-xvnc` / `:v3-selkies` | 单容器一体包（免 `docker.sock`） |
| **Release 包** | `bp-node-linux-{amd64,arm64}.tar.gz` | 含 `bp-node`、`bp-display`、`bp-selkies`、`install-node.sh` |
| **Release 包** | `bp-center-linux-{amd64,arm64}.tar.gz` | 含 `bp-center` 静态二进制 |
| **Release 包** | `bp-docker-bins-linux-{amd64,arm64}.tar.gz` & `SHA256SUMS.txt` | 含 `bp-relay`、`bp-worker` 与校验清单 |

---

## 本地开发与验证

环境要求：Go `1.26+`、Node.js `22.18+`（用于文档笔记校验与前端语法检查）。

```bash
# 快速自检（Shell/JS 语法、文档门禁、三端 go vet、全包单测、代码约束检查）
./scripts/ci-check.sh --quick

# 完整自检（额外交叉编译全部 8 个目标二进制）
./scripts/ci-check.sh
```

---

## 文档导航

全仓常青文档位于 `docs/`，只描述当前生效设计与实现：

| 文档 | 内容 |
| :--- | :--- |
| [docs/README.md](docs/README.md) | 文档总入口与维护准则 |
| [docs/architecture.md](docs/architecture.md) | 解耦拓扑、`.bpbundle v1` 密码学规格、`owner_epoch` 租约状态机与 `v3.1` 预留接缝 |
| [docs/engines.md](docs/engines.md) | `Chromix` / `Camoufox` 内核契约、模板库、FP5 指纹体检、Resin 轮次与两级网络防漏 |
| [docs/automation-and-ui.md](docs/automation-and-ui.md) | 共享 `uikit` 双面板、看屏鉴权与双悬浮窗、26 工具 `/mcp` 与 `cred-broker` 凭据注入 |
| [docs/operations.md](docs/operations.md) | `--dir` 单目录规则、`3 × 2` 部署矩阵、S3/R2 异地备份与 mTLS 双阶段换证 |
| [docs/roadmap.md](docs/roadmap.md) | `v3.0`（纯 Linux 生产底座）交付基线与 `v3.1`（免自编译 Mac/Win 原生扩展）规划 |
