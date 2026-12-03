# Agent Note: 真实版本号注入、集群版本遥测与分层在线自更新

Status: implemented

## Problem

在 [v3.0 解耦架构](../architecture/2026-11-28-v3-decoupled-architecture.md) 与 [无头执行节点收敛](../simplification/2026-11-30-headless-node-direct-origin-sync.md) 落地后，实际运维暴露出两个版本与升级短板：

1. 页面页脚与 `uikit` 写死 `"v3.0"`，二进制既没有 `--version` 命令也未在发版流水线和 Dockerfile 中注入 `VERSION` / Commit，节点心跳亦不上报自身二进制版本号，管理员无法直观判断中心及各边缘节点当前运行的精确版本与落后状态；
2. 原生部署（非 Root 单目录、Root 系统服务、最小权限加固服务）与容器部署（Docker DooD / AIO）权限边界差异显著：缺少统一的在线升级能力与形态感知提示，运维需人工核对压缩包、校验哈希并重启进程。

## Decision

引入 `v3/internal/buildinfo` 与 `v3/internal/selfupdate` 两个跨平台纯净内部包，将版本注入、集群遥测与分层安全升级贯穿到全链路：

1. **全产物真实版本注入与可观测性（`v3/internal/buildinfo`）**：
   - `.github/workflows/release.yml` 与 5 个 `v3/Dockerfile.*` 统一通过 `-ldflags` 注入 `buildinfo.Version`（取自根目录 `VERSION` / Tag）与 8 位短 `buildinfo.Commit`；
   - `bp-center` 与 `bp-node` 新增 `version` / `--version` / `-version` 输出完整版本；`uikit.RenderShell` 与 `uikit.RenderLogin` 默认渲染 `buildinfo.Short()`；
   - `bp-node` 心跳上报 `node_version`、`node_commit`、`deploy_mode`（`native`/`aio`/`docker`）、`bin_dir`、`self_update_supported` 与 `self_update_reason`，中心 `/nodes` 与 `/settings?tab=system` 非阻塞读取缓存的 GitHub Releases 信息并高亮可升级节点。
2. **按运行时真实可写性分层的全平台安全自更新（`v3/internal/selfupdate`）**：
   - 启动/探测时先检测容器标识（`/.dockerenv`、`/run/.containerenv`）与运行形态；当部署形态为宿主机 `native`（`linux` / `darwin` / `windows`）且实测能在 `filepath.Dir(os.Executable())` 创建并删除临时探测文件时，宣告 `Supported = true`（跨端桌面扩展见 [v3.1 免容器 Mac / Windows 原生桌面运行时](../architecture/2026-12-03-v3-1-native-desktop-runtime.md)）；
   - **原生可写部署**：支持在中心 `/settings?tab=system` 与 `/nodes` 发起网页一键升级（中心本地或经反向 `mTLS` 转发至节点 `POST /_center/upgrade`）。流程为：单飞锁 → 下载对应 `<goos>-<goarch>.tar.gz`（支持自定义镜像源与 `http`/`https`/`socks5` 代理，上限 `128 MiB`）→ 强制校验 `SHA256SUMS.txt`（或 GitHub asset `digest`）→ 白名单扁平文件名解包并按目标平台校验二进制魔数（Linux `\x7fELF`、macOS Mach-O、Windows PE `MZ`，拒绝路径穿越/软链/超限文件）→ Linux/macOS 同盘备份并原子 `os.Rename` 替换、优雅关闭监听与 SQLite 锁后经 Unix `syscall.Exec` 原地平滑重启；Windows 先将运行中 `.exe` 重命名为 `.old` 再落位新 `.exe`，关闭监听与 SQLite 锁后以脱离模式拉起新进程退出；
   - **原生只读加固部署与 Docker / AIO 部署**：不进行任何提权或容器层覆写，界面明确提示原因并提供按实际架构/目录/版本生成的一键复制宿主机升级命令；对于挂载了 `docker.sock` 的 **DooD 节点**，额外提供 `POST /_center/docker/pull-images` 一键刷新 `bp-relay` 与已配置的 `bp-worker` 底座镜像。

## Alternatives considered

- **在 Docker 容器内直接覆盖 `/bp-center` 或 `/usr/local/bin/bp-node` 实现容器一键自更新**：最强理由是容器与原生都能点同一个网页按钮升级；但 `bp-center` 基于 `distroless:nonroot` 物理上无写权限，`bp-node` 覆盖可写层会在任意 `docker compose up -d` 重建时静默回滚，还会遗漏 `selkies`/noVNC 系统依赖与 `bp-relay`/`bp-worker` 配套镜像。因此容器形态明确采用标准拉镜像重建，仅对 DooD 提供 `docker.sock` 底座镜像刷新。
- **在自更新代码内调用 `sudo` 或给低权限服务账号提权以覆盖 `root` 所有的 `/opt/bp-v3/bin`**：最强理由是最小权限加固主机也能直接点击网页一键更新；但等于打破了 `ProtectSystem=strict` 与非特权进程不得修改自身可执行文件的安全边界。采用运行时实测目录可写性自动分流：用户自行决定是保持只读加固（复制一行 `sudo` 命令升级），还是将二进制目录归属给服务账号以开启网页一键更新。
- **替换二进制后调用 `os.Exit(0)` 或 `os.Exit(1)` 依赖外部守护进程拉起**：最强理由是实现比 `syscall.Exec` 少几行跨平台封装；但现有 `bp-center.service` / `bp-node.service` 均配置 `Restart=on-failure`（`Exit(0)` 会导致服务彻底停机），而 `Exit(1)` 会污染 `systemd` 失败计数且在 `nohup`/`tmux` 下直接死掉。在优雅关闭监听套接字与 SQLite WAL 后执行 `syscall.Exec`（非 Unix 平台通过构建标签安全回退），在所有原生运行方式下均实现同 PID 无缝平滑重启。

## Consequences

- **可观测性与升级体验**：全集群中心与节点版本一目了然，原生单目录/Root 节点可在中心一键完成带 SHA-256 与 ELF 校验的远程平滑升级，只读加固主机与 Docker/AIO 节点获得精准升级命令，DooD 节点可一键刷新底座镜像。
- **实测验证**：全量 `./scripts/ci-check.sh`（含三端 `go vet`、22 个 Go 包单测、零 `else`/零 `any` 与 8 端编译）全部通过；并在独立临时目录完成真实编译版 `v3.0.1 -> v3.0.2` 多进程自更新 E2E 实测，验证了只读节点自动降级拒写（`HTTP 400`）、可写 `bp-node` 与 `bp-center` 各自保持原 PID 完成 `execve` 原地升级并自动恢复 `mTLS` 通道。
- **运维边界**：原生节点升级重启期间会先优雅停机并封存该节点运行中的浏览器（UI 已在弹窗中对 `ActiveBrowsers > 0` 显式告警）；GitHub Releases 匿名查询受 GitHub API 频控限制，高频场景可按既有约定配置 `BP_GITHUB_TOKEN`。
