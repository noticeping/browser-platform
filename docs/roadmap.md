# 阶段演进路线图

## 当前已交付基线：`v3.0`（路线 A · 纯 Linux 生产级解耦底座）

位于独立模块 `v3/` 下，提供零历史包袱的纯 Go（`CGO_ENABLED=0`）双守护进程解耦架构（`bp-node` 与 `bp-center`）：
- **流式加密胶囊（`.bpbundle v1`）**：4 MiB 分块 AES-256-GCM、`X25519` 单向公钥槽 + `Argon2id` 主口令灾备槽、加密内层 `manifest.json`（云端零业务元数据暴露）与 `os.OpenRoot` 防越界解包；
- **全矩阵无头执行节点（`bp-node`）**：三轴正交解耦运行形态（`native` / `aio` / `docker` Tier 1 DooD，含真实 Unix Socket Docker Engine 客户端、`bp-relay` 与 `bp-worker`）× 显示驱动（`xvnc` 经典 noVNC 图标轨 `bp-display` / 正版上游 `selkies 2.2.1` + `pixelflux` + 隔离 PulseAudio 桥接 `bp-selkies`）× 外置浏览器引擎（`Chromix v157.0.8103.78` / `Camoufox v159.0-beta.43`），按 `3 × 2 = 6` 标准部署组合交付（`v3/Dockerfile.{node,relay,worker,node-aio}` + `scripts/install-node.sh`），无独立管理面板与外部 `/mcp` 暴露面，默认回环 `127.0.0.1:17980` 支持直连域名免重启热同步（亦支持 `--listen ""` 纯零端口模式），经反向 `mTLS` 隧道承载中心远控、看屏转发（根页 `no-store` 与统一双悬浮窗）、内部 22 项 `/_center/mcp` 原生 Linux X11 执行能力、FP5 实时 JS 指纹体检、命名 `.bpbundle` 快照（最多 5 个）与单调回滚、多账号轮转（`account_round`）、空闲自动停止与 S3/本地备份槽；
- **多节点统一管理中心（`bp-center`）**：一次性节点注册与双阶段 mTLS 换证、宿主机内存/磁盘/引擎与可用显示驱动遥测、按节点能力联动过滤创建/编辑选项、`owner_epoch` 四阶段受控搬家（含目标引擎前置校验与跨驱动自动适配）与 `210s` 异地复活、离线分叉裁决与旧节点围栏、自定义地区/屏幕与全局指纹模板、指纹健康总览（跨节点版本对齐 + GeoIP 漂移 + 批量 FP5 体检）、结构化加密代理池（Resin 粘性 + 离线 GeoIP MMDB + 多节点巡检）、批量运维与克隆、实时 `cred-broker.service` Vaultwarden 集成与零明文 AI 填表、OAuth 2.0 PKCE + 全局 26 工具 `/mcp` 路由及调用审计、TOTP 2FA 与操作记录；
- **桌面端容器运行支持**：个人 Mac / Windows 用户通过 OrbStack / Docker Desktop / WSL2 一键运行 `v3/Dockerfile.node-aio`（`xvnc` / `selkies` 两档）容器，零跨系统指纹失真与密钥链锁死问题。

---

## 下一演进阶段：`v3.1`（路线 B · 免自编译 C++ 的 Mac / Windows 原生桌面扩展）

复用 `v3.0` 已落地的 6 处零返工接口（`osutil` 三端编译门禁、四元组引擎表、`.bpbundle` 逻辑 `session/` 槽、`AutomationTarget`、`WaitExit`、`DisplayDriver.Capabilities`）：
- **免自建 C++ 跨端编译机**：直接按插件契约接入上游官方六平台预编译 **`Camoufox`**（`v159+`）与 **`xiaozhou26/Chromix`**（`v157+`，已同步提供 `darwin-arm64` / `darwin-amd64` / `windows-amd64` 官方预编译包）；
- 实现 `direct` 本机桌面弹窗驱动、Windows JobObject / macOS 原生进程生命周期管控与关窗自动封存；
- 实现 `session/{cookies,local_storage}.json` 逻辑登录态提取注入（规避跨 OS 底层目录差异与系统密钥链绑定）及跨 `os_persona` 打开时的风控差异提醒；
- 实现 `bidiTarget`（WebDriver BiDi / 反检测内部协议）驱动，使 Mac / Windows 原生最小化窗口在后台执行 MCP 自动化时不抢占真机物理键鼠。
