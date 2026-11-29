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
  - 4 MiB 分块 `AES-256-GCM`、`Ed25519` 公开路由头签名、`X25519` 公钥双槽封装与 `Argon2id` 主口令灾备槽，内层 `manifest.json` 加密存储业务元数据，云端对象存储零明文暴露。
  - 支持本地秒停封存、异步归档至中心金库与 S3 / Cloudflare R2 / MinIO；每实例支持最多 5 个命名快照与单调回滚。
- **三轴正交解耦部署（运行形态 × 显示驱动 × 浏览器内核）**
  - **运行形态**：`docker`（DooD 兄弟容器，Tier 1 内核防漏）、`aio`（单容器一体包，适配 Linux / macOS / Windows 桌面容器）、`native`（宿主机原生进程，显式区分非 Root 单目录与原生 Root 自定义目录）。
  - **显示驱动**：`xvnc`（TigerVNC / noVNC，极简轻量，支持双向文本/图片剪贴板与中文 IME 桥接）与正版上游 **`selkies 2.2.1`**（WebCodecs H.264/VP9/AV1 高清串流 + 隔离 PulseAudio 音频 + 文件传输）。
  - **外置内核**：纯 Go 插件直驱社区上游预编译 **`Chromix`（`xiaozhou26/Chromix` · Chromium 157）** 与 **`Camoufox`（`daijro/camoufox` · Firefox 159）**，支持在管理中心一键远程下载、SHA-256 校验、解压并自动登记。
- **指纹一致性、代理池与健康体检**
  - 12 国地区 / 6 档显示内置模板 + 中心自定义模板库；结构化加密代理池支持直连 / SOCKS5 / HTTP CONNECT、Resin 粘性多账号轮转（`account_round`）与离线 GeoIP MMDB 核验；内置 FP5 实时 JS 指纹体检与漂移告警。
- **单写租约、在线搬家与失联复活**
  - 基于 `owner_epoch` 线性化的四阶段跨节点在线搬家（校验目标内核并自动适配显示驱动），支持 `strict_lease` 与 `offline_autonomous` 双档租约策略。
- **原生 AI 自动化（`/mcp`）与人机协同**
  - 标准 Streamable HTTP `/mcp`（节点 22 工具 + 中心 4 编排工具 = 26 工具），支持手动令牌与 OAuth 2.0 PKCE 授权、4 级作用域与调用审计；看屏统一注入 Shadow DOM 人机协同悬浮条与 Vaultwarden `cred-broker` 零明文凭据填表卡片。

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

## 节点部署矩阵（`3 × 2 = 6`）

| 运行形态 | `xvnc`（轻量 · TigerVNC/noVNC） | `selkies`（正版 Selkies 2.2.1 · WebCodecs + 音频） | 隔离等级 | Compose 模板 |
| :--- | :--- | :--- | :--- | :--- |
| **`docker`（DooD）** | `bp-node:v3` + `bp-relay:v3` + `bp-worker:v3-xvnc` | `bp-node:v3` + `bp-relay:v3` + `bp-worker:v3-selkies` | **Tier 1 · 内核级防漏** | [deploy/compose.node-dood.yaml](deploy/compose.node-dood.yaml) |
| **`aio`（单容器）** | `bp-node-aio:v3-xvnc` | `bp-node-aio:v3-selkies` | Tier 2 · 应用层沙箱 | [deploy/compose.node-aio.yaml](deploy/compose.node-aio.yaml) |
| **`native`（原生）** | `bp-node` + `bp-display` | `bp-node` + `bp-selkies` | Tier 2 · 应用层沙箱 | 见 [deploy/README.md](deploy/README.md) |

---

## 快速部署

> 完整部署步骤（含单机 AIO、中心反代配置、DooD / AIO / 宿主机原生 Root 与非 Root 接入、浏览器内核登记及排障）请直接阅读 **[部署指南（deploy/README.md）](deploy/README.md)**。

- **单机快速体验（AIO 单容器，无需中心）**：
  ```bash
  curl -fsSLO https://raw.githubusercontent.com/noticeping/browser-platform/main/deploy/compose.node-aio.yaml
  docker compose -f compose.node-aio.yaml up -d
  ```
- **部署统一管理中心（`bp-center`）**：
  ```bash
  curl -fsSLO https://raw.githubusercontent.com/noticeping/browser-platform/main/deploy/compose.center.yaml
  mkdir -p ./bp-center-data && sudo chown 65532:65532 ./bp-center-data
  BP_CENTER_ORIGIN=https://center.example.com docker compose -f compose.center.yaml up -d
  ```
- **接入边缘节点**：打开中心 **节点管理 → 接入新节点（`/nodes/enroll`）**，签发一次性令牌后可直接复制命令或一键下载定制 `compose.yaml` / `bp-node.service`。

---

## 预构建产物（`linux/amd64` + `linux/arm64`）

由 [.github/workflows/release.yml](.github/workflows/release.yml) 自动构建并发布：

- **GHCR 镜像**：`ghcr.io/noticeping/bp-center:v3`、`bp-node:v3`、`bp-relay:v3`、`bp-worker:v3-{xvnc,selkies}`、`bp-node-aio:v3-{xvnc,selkies}`
- **GitHub Releases 二进制包**：`bp-node-linux-{amd64,arm64}.tar.gz`（含 `bp-node`、`bp-display`、`bp-selkies`、`install-node.sh`）、`bp-center-linux-{amd64,arm64}.tar.gz`、`bp-docker-bins-linux-{amd64,arm64}.tar.gz`、`SHA256SUMS.txt`

---

## 本地开发与验证

环境要求：Go `1.26+`、Node.js `22.18+`。

```bash
# 快速自检（Shell/JS 语法、文档门禁、三端 go vet、全包单测、代码约束检查）
./scripts/ci-check.sh --quick

# 完整自检（含全部 8 个目标二进制交叉编译）
./scripts/ci-check.sh
```

---

## 文档导航

| 文档 | 内容 |
| :--- | :--- |
| [deploy/README.md](deploy/README.md) | **部署指南**（单机 AIO、中心反代、DooD / AIO / 原生 Root 与非 Root 接入、内核登记与升级） |
| [docs/README.md](docs/README.md) | 常青技术文档总入口 |
| [docs/architecture.md](docs/architecture.md) | 解耦拓扑、`.bpbundle v1` 密码学规格、`owner_epoch` 租约状态机与 `v3.1` 预留接缝 |
| [docs/engines.md](docs/engines.md) | `Chromix` / `Camoufox` 内核契约、模板库、FP5 指纹体检、Resin 轮次与两级网络防漏 |
| [docs/automation-and-ui.md](docs/automation-and-ui.md) | 共享 `uikit` 双面板、看屏鉴权与双悬浮窗、26 工具 `/mcp` 与 `cred-broker` 凭据注入 |
| [docs/operations.md](docs/operations.md) | `--dir` 单目录规则、`3 × 2` 部署矩阵、S3/R2 异地备份与 mTLS 双阶段换证 |
| [docs/roadmap.md](docs/roadmap.md) | `v3.0`（纯 Linux 生产底座）交付基线与 `v3.1`（免自编译 Mac/Win 原生扩展）规划 |
