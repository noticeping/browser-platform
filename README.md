# Browser Platform (v3.0)

以**流式加密浏览器胶囊（`.bpbundle`）**为唯一核心资产的自托管防关联浏览器与自动化平台。节点（`bp-node`）可 100% 脱离中心独立运行并提供完整现代化管理台与本地 `/mcp`；接入可选协调中心（`bp-center`）与 S3/R2 异地归档后，进一步获得全局目录、单写者防双开租约、跨节点搬家与源机损毁异地复活能力。

## 预构建镜像与二进制发行（GitHub Actions）

推送 `v*` 标签或手动运行 `.github/workflows/release.yml` 自动发布多架构（`linux/amd64` + `linux/arm64`）产物：

- **GHCR 容器镜像**：
  - `ghcr.io/noticeping/bp-center:v3`
  - `ghcr.io/noticeping/bp-node:v3`、`ghcr.io/noticeping/bp-relay:v3`
  - `ghcr.io/noticeping/bp-worker:v3-xvnc` / `ghcr.io/noticeping/bp-worker:v3-selkies`
  - `ghcr.io/noticeping/bp-node-aio:v3-xvnc` / `ghcr.io/noticeping/bp-node-aio:v3-selkies`
- **GitHub Releases 预编译静态包**：`bp-node-linux-{amd64,arm64}.tar.gz`（含 `bp-node`、`bp-display`、`bp-selkies`、`install-node.sh`）、`bp-center-linux-{amd64,arm64}.tar.gz` 与 `SHA256SUMS.txt`。

## 文档导航

开发与协作严格遵循 [AGENTS.md](AGENTS.md) 的「零堆积三件套」文档制度：

| 文档 | 职责 |
| --- | --- |
| [docs/README.md](docs/README.md) | 文档总入口与常青文档维护准则 |
| [docs/ACTIVE.md](docs/ACTIVE.md) | **当前唯一滚动施工板**（记录当前活跃任务的切片进度与检查点，结案后归位待命） |
| [docs/architecture.md](docs/architecture.md) | 核心架构、`.bpbundle v1` 加密格式、租约状态机与 `v3.1` 预留接缝 |
| [docs/engines.md](docs/engines.md) | `Chromix FP3` / `Camoufox` 内核契约、Resin 动态轮次与 Tier 1/2 防漏边界 |
| [docs/automation-and-ui.md](docs/automation-and-ui.md) | 共享 `uikit` 双面板、看屏鉴权、双入口 `/mcp` 与 `cred-broker` 短期票据 |
| [docs/operations.md](docs/operations.md) | 单目录免 Root 部署矩阵、Docker/Native 运行、S3 异地备份与安全换证 |
| [docs/roadmap.md](docs/roadmap.md) | 阶段演进路线（`v3.0` 路线 A 纯 Linux 底座 → `v3.1` 路线 B 免编译全平台原生） |
