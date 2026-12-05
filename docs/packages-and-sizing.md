# 程序包体积与资源配置规范

本文档记录当前最新正式版本的中心端（`bp-center`）与执行节点（`bp-node`）在各部署方式下的**实测程序包 / 镜像下载体积**、外置浏览器引擎磁盘占用，以及「管理中心 / 纯跳板节点 / 算力节点」最低与推荐硬件配置。

> **维护规则**：每次正式发布新版本 Tag 并待 GitHub Actions `Release Binaries & GHCR Images` 全部通过后，执行 `./scripts/sync-release-sizes.sh <tag>` 原地刷新下方实测体积表与内置基线 [v3/internal/selfupdate/release_sizes.json](../v3/internal/selfupdate/release_sizes.json)，严禁追加历史版本流水账。

<!-- BEGIN:AUTO_PACKAGE_SIZES -->
## 一、当前正式版本实测程序包体积（`v3.1.8`）

### 1.1 中心端（`bp-center`）

| 部署方式 | 架构 / 平台 | 制品 / 镜像名称 | 压缩下载体积 | 说明 |
| :--- | :--- | :--- | :---: | :--- |
| 原生静态二进制 | Linux `amd64` | `bp-center-linux-amd64.tar.gz` | `6.7 MiB` | 单二进制含全部内嵌 UI，空载 RSS 约 31 MiB |
| 原生静态二进制 | Linux `arm64` | `bp-center-linux-arm64.tar.gz` | `6.1 MiB` | 单二进制含全部内嵌 UI |
| 原生静态二进制 | macOS `arm64` / `amd64` | `bp-center-darwin-{arm64,amd64}.tar.gz` | `6.2 MiB` / `6.7 MiB` | 免容器本机单二进制 |
| 原生静态二进制 | Windows `amd64` | `bp-center-windows-amd64.tar.gz` | `6.8 MiB` | 免容器单可执行文件 `bp-center.exe` |
| Docker 镜像 | Linux `amd64` / `arm64` | `ghcr.io/noticeping/bp-center:v3.1.8` | `7.5 MiB` / `7.0 MiB` | 纯静态二进制极简容器 |

### 1.2 执行节点（`bp-node`）按部署方式对比

> 浏览器内核（`Chromix` / `Camoufox`）均按需外置安装于宿主机数据目录 `<dir>/engines/`，**不包含在任何程序包或容器镜像中**。

| 部署方式 | 显示驱动 / 形态 | 架构 / 平台 | 制品 / 镜像清单 | 压缩下载体积（合计） | 说明 |
| :--- | :--- | :--- | :--- | :---: | :--- |
| **Linux 原生（`native`）** | `xvnc` / `selkies` / 纯跳板 | Linux `amd64` / `arm64` | `bp-node-linux-{amd64,arm64}.tar.gz` | **`9.4 MiB`** / **`8.5 MiB`** | 含 `bp-node`、`bp-display`、`bp-selkies` 与 `install-node.sh`；纯跳板仅需 `bp-node` 单文件（空载 RSS 约 26 MiB） |
| **macOS 原生桌面** | `direct` 免容器 | macOS `arm64` / `amd64` | `bp-node-darwin-{arm64,amd64}.tar.gz` | **`5.5 MiB`** / **`5.9 MiB`** | 仅含 `bp-node` 单二进制，本机弹窗直跑 |
| **Windows 原生桌面** | `direct` 免容器 | Windows `amd64` | `bp-node-windows-amd64.tar.gz` | **`6.0 MiB`** | 仅含 `bp-node.exe`，交互桌面直跑 |
| **AIO 单容器（`aio`）** | `xvnc`（TigerVNC / noVNC） | Linux `amd64` / `arm64` | `ghcr.io/noticeping/bp-node-aio:v3.1.8-xvnc` | **`333.2 MiB`** / **`324.4 MiB`** | 免挂 `docker.sock`，内置节点进程 + X11/GTK/中文字体 + TigerVNC |
| **AIO 单容器（`aio`）** | `selkies`（Selkies 2.2） | Linux `amd64` / `arm64` | `ghcr.io/noticeping/bp-node-aio:v3.1.8-selkies` | **`366.7 MiB`** / **`349.3 MiB`** | 免挂 `docker.sock`，内置节点进程 + Selkies WebCodecs + PulseAudio |
| **Docker 兄弟容器（`docker` DooD）** | `xvnc`（Tier 1 强隔离） | Linux `amd64` / `arm64` | `bp-node` (`36.2 MiB`/`35.4 MiB`) + `bp-relay` (`32.7 MiB`/`32.2 MiB`) + `bp-worker:xvnc` (`331.6 MiB`/`322.9 MiB`) | **`400.4 MiB`** / **`390.5 MiB`** | 首次拉取三镜像，支持热认领与每实例独立内网 |
| **Docker 兄弟容器（`docker` DooD）** | `selkies`（Tier 1 强隔离） | Linux `amd64` / `arm64` | `bp-node` (`36.2 MiB`/`35.4 MiB`) + `bp-relay` (`32.7 MiB`/`32.2 MiB`) + `bp-worker:selkies` (`365.1 MiB`/`347.8 MiB`) | **`433.9 MiB`** / **`415.4 MiB`** | 首次拉取三镜像，支持热认领与每实例独立内网 |
| **纯跳板容器（轻量）** | 无显示驱动（`--backend native`） | Linux `amd64` / `arm64` | `ghcr.io/noticeping/bp-node:v3.1.8` | **`36.2 MiB`** / **`35.4 MiB`** | 无需挂 `docker.sock`、无需拉 `aio`/`worker` |
<!-- END:AUTO_PACKAGE_SIZES -->

---

## 二、外置浏览器引擎磁盘占用（仅算力节点按需安装）

| 引擎 | Linux 原生解压占用（实测） | 说明 |
| :--- | :---: | :--- |
| **`Chromix 157`** | 约 **`723 MiB`** | 轻量化防检测 Chromium，单引擎部署最省空间 |
| **`Camoufox 159`** | 约 **`2.4 GiB`** | 高隐蔽 Firefox 内核；两套引擎全装合计约 **`3.2 GiB`** |

- **Linux 非 Root（`--user`）补充**：首次在无 X11/GTK 依赖的裸机构建用户态 `sysroot` 时，额外占用约 `120–250 MiB` 磁盘；`selkies` 显示驱动还会下载约 `25 MiB` 官方 `.deb` 包。

---

## 三、推荐硬件与资源配置对照表

### 3.1 管理中心与纯跳板节点

| 角色与部署形态 | 最低可运行配置 | 舒适推荐配置 | 选型重点 |
| :--- | :--- | :--- | :--- |
| **管理中心（`bp-center`）** | **1 vCPU / 512 MiB 内存 / 5 GiB 盘** | **1–2 vCPU / 1 GiB 内存 / 15 GiB 盘** | 本地 SSD（SQLite WAL + 中心热备），离管理员网络稳定即可 |
| **纯跳板节点 · 原生 `bp-node`（推荐）** | **1 vCPU / 256–512 MiB 内存 / 2 GiB 盘** | **1 vCPU / 512 MiB–1 GiB 内存 / 5 GiB 盘** | 零 Docker 与浏览器开销；**优先看互联路由质量、低丢包与双向流量配额** |
| **纯跳板节点 · 轻量容器 `bp-node`** | **1 vCPU / 512 MiB 内存 / 5 GiB 盘** | **1 vCPU / 1 GiB 内存 / 8 GiB 盘** | 仅拉取 `bp-node` 镜像（约 36 MiB），勿拉取 `aio` / `worker` |

### 3.2 算力节点（运行浏览器实例，可兼作跳板）

> 单实例运行参考：每个活跃浏览器 + 远程看屏编码通常占用 **0.5–1.5 vCPU（操作/视频峰值）+ 600 MiB–1.2 GiB 内存 + 0.5–2 GiB 磁盘 Profile/缓存**；停机状态的浏览器不占 CPU/内存。`bp-node` 默认内置 **`2048 MiB` 可用磁盘启动保护底线**。

| 部署形态 | 最低入门（1–2 个并发浏览器） | 舒适主力（3–6 个并发浏览器） | 关键运维注意事项 |
| :--- | :--- | :--- | :--- |
| **Linux 原生（`native`）** | **2 vCPU / 2 GiB（+2G swap）/ 15 GiB 盘** | **4 vCPU / 4–8 GiB / 40 GiB+ SSD** | 内存与磁盘利用率最高，无 Docker 守护进程额外占用 |
| **AIO 单容器（`aio`）** | **2 vCPU / 2 GiB（+2G swap）/ 15 GiB 盘** | **4 vCPU / 4–8 GiB / 40 GiB+ SSD** | 启动必须加 **`--shm-size=1g`**（3+ 并发建议 `2g`），否则 Chromium 易崩标签页 |
| **Docker DooD（`docker`）** | **2 vCPU / 2.5–3 GiB / 20 GiB 盘** | **4 vCPU / 8 GiB / 40–50 GiB+ SSD** | Tier 1 每实例独立内网 + 独立 Relay，支持升级热认领，多留容器层与镜像空间 |
| **macOS / Windows 桌面** | **2 核 / 4 GiB 内存 / 10 GiB 可用盘** | **4 核+ / 8–16 GiB / 20 GiB+ 可用盘** | 须在已登录图形桌面会话下运行（Direct 弹窗模式），本地 APFS / NTFS 磁盘 |
