# Agent Note: 极简裸机真·无 Root 免 Docker 节点运行时方案

Status: rejected — 被纯用户态 sysroot + 精准单进程 proot 方案替代，见 [2026-12-02-nonroot-userspace-sysroot.md](../../implemented/architecture/2026-12-02-nonroot-userspace-sysroot.md)

## Problem

在远端极简 Debian 12 裸机（仅 424 个基础包、无 `root`/`sudo`、无 Docker、未预装 X11 与桌面共享库）上对 [v3.0 架构](../../implemented/architecture/2026-11-28-v3-decoupled-architecture.md) 做 8 组正交实测时，验证了原生非 Root 单目录模式的两类边界：

1. **宿主机已由管理员预装系统显示运行时 + 普通用户无 `sudo` 单目录运行 `bp-node`**：`xvnc` 与 `selkies` 两组均 100% 跑通（`UID 1004` + `systemd --user` + Chromix 在线安装 + 看屏 + FP5 + 胶囊封存）。
2. **完全无 `root`/`sudo` 且未装 X11 的极简裸机**：单纯依靠 `apt download` + `dpkg-deb -x *.deb "$BP_ROOT/sysroot"` 加 `PATH`/`LD_LIBRARY_PATH` **无法启动浏览器显示会话**，存在三处硬阻塞：
   - Debian 预编译的 `Xtigervnc` 与 `Xvfb` 在编译期硬编码 `XKB_BIN_DIRECTORY="/usr/bin"`，即使 `xkbcomp` 位于 `$PATH`，启动仍致命报错 `sh: 1: /usr/bin/xkbcomp: not found` → `Fatal server error: Failed to activate virtual core keyboard: 2`（上游 TigerVNC `v1.16.2` 与 X.Org `xserver` 均未提供原生 `XKB_BINDIR` 环境变量）；
   - 上游 `selkies 2.2.1` `.deb` 入口脚本首行硬编码 `#!/opt/selkies/bin/python3`，解包至 `$BP_ROOT/selkies` 直接执行报错 `cannot execute: required file not found`；
   - `Chromix` / `Camoufox` 浏览器二进制本身在极简裸机上依赖约 100 个客户端系统共享库（`libgtk-3`、`libnss3`、`libgbm1`、`libasound2`、`libcups2`、`fontconfig` 及中文字体等），纯靠手工解包 `.deb` 缺少 `postinst` 缓存与模块路径注册。

当前已在文档与向导中收窄原生非 Root 模式的适用前提，并将极简裸机无 root 场景作为中长期议题记录在案，后续按演进优先级跟进。

## Proposal

采用双轨路线逐步补齐极简裸机的真·无 Root 免 Docker 运行能力：

1. **轨道 A（优先 · 复用 AIO 构建产物的非特权 UserNS Rootfs）**：
   - 在 GitHub Actions Release 流水线中，直接从现有 `v3/Dockerfile.node-aio`（`xvnc` / `selkies` 两档）导出包含完整 `Xvnc`/`Selkies`/`xkbcomp`/字体及全部浏览器 `.so` 的 rootfs 归档（`bp-node-rootfs-{xvnc,selkies}-linux-{amd64,arm64}.tar.zst`）；
   - 为 `bp-node` 或配套轻量启动脚本提供基于 Linux 非特权 User Namespace（`CLONE_NEWUSER | CLONE_NEWNS` + `pivot_root` / `unshare -rm`）的免 Docker 沙箱启动方式，将 `$BP_ROOT/rootfs` 映射为隔离根 `/`，同时绑定挂载 `$BP_ROOT/data` 到 `/data`；
   - 无需任何 X.Org 源码补丁、零 `ptrace` 性能损耗、不依赖宿主机 `/tmp/.X11-unix` 写权限，且天然跨 Debian / Rocky / Alma / Arch 等发行版兼容。
2. **轨道 B（跟进上游 · 接入 Selkies 新一代可重定位 Bundle）**：
   - 上游 `selkies-project/selkies` `main` 分支已落地约 44 MB 的全自包含可重定位 Bundle（`selkies-*-x86_64-linux-gnu.tar.gz` / `musl.tar.gz`、`AppImage`、`manylinux` wheel），内置打过相对路径补丁的 XLibre `Xvfb` + `xkbcomp` + `xkb-data` + `PulseAudio` + `dbus-daemon`（仅依赖宿主机 `glibc ≥ 2.17` / `musl 1.2`），彻底解除 `/opt/selkies` 与 `/usr/bin/xkbcomp` 硬编码；
   - 待上游正式发布带稳定版本标签的新一代 Bundle 后，评估将 `scripts/install-node.sh` 与非 Root `selkies` 形态切换为直接拉取上游官方 Bundle（宿主机已有浏览器客户端 `.so` 时即可实现零 `apt`/零 `/opt/selkies` 的纯净 Selkies 运行时）。

## Alternatives considered

- **继续完善 `apt download && dpkg-deb -x` + 手动打补丁/二进制替换 `/usr/bin/xkbcomp`**：最强理由是无需内核 UserNS 支持，且不额外发布数百 MB rootfs 产物；但二进制十六进制改写高度脆弱，同时仍要手工维护 `fontconfig`、`gdk-pixbuf`、`PulseAudio` 模块路径与上百个 `.so` 的跨发行版 glibc 兼容，维护成本与失效率极高。
- **自建 CI 编译打补丁的便携版 `Xvnc`（注入 `XKB_BINDIR`）并自维护全套 `.so` sysroot**：最强理由是可摆脱 UserNS 与 `PRoot`；但等于长期接管 X.Org Server + GTK/Mesa/NSS 整条 Linux 图形栈编译链，违背 `v3.0` 免自建 C++ 跨端编译链的架构原则。
- **内置 `PRoot` 拦截系统调用重写路径**：最强理由是在禁用非特权 UserNS 的环境（如默认开启 AppArmor 限制的 Ubuntu 24.04 或受限容器内）也能零 root 跑通 rootfs；但 `ptrace` 拦截所有系统调用会给浏览器渲染与高清串流带来 15%–40% 的 CPU 开销与明显帧率抖动，仅适合作为极端受限环境的可选兜底，不宜作主力方案。
- **引入 `nix-portable` 或 `conda-forge` (`micromamba`)**：最强理由是社区已维护好可重定位的 X server 派生包；但会向普通部署用户引入全新的 Nix/Conda 包管理体系与较大首次拉取体积，且仍需逐一补齐浏览器字体与 GUI 库，体验不如直接复用项目已有的 `bp-node-aio` rootfs。
- **仅依赖宿主机 Rootless Podman / Apptainer**：最强理由是零新代码改动直接运行现有 `bp-node-aio` 镜像；但前提仍是宿主机管理员预先安装了 Podman/Apptainer 与 `newuidmap` 配置，无法覆盖纯裸机无容器引擎场景。

## Acceptance criteria

1. 在全新无 `root`、无 Docker、未装 X11/GTK 库的 Debian 12 裸机上，仅以普通用户下载发布产物并在 `$HOME/bp-node` 内单条命令启动节点，无需 `sudo` 即可完成 `enroll`、在线安装 `Chromix`、打开 `xvnc`/`selkies` 看屏、`FP5` 检测与停机封存。
2. 进程停止后删除 `$HOME/bp-node` 即实现零残留，不修改宿主机任何系统目录或包数据库。
3. 若宿主机禁用了非特权 UserNS（如 Ubuntu 24.04 AppArmor 默认策略），启动前给出明确前置诊断提示并引导切换至容器或管理员放行，不出现含糊崩溃。

## Risks

- **Ubuntu 24.04+ AppArmor 策略限制**：Ubuntu 24.04 默认启用 `kernel.apparmor_restrict_unprivileged_userns=1`，会拦截普通用户创建非特权 UserNS，需要明确标注适用发行版范围或在文档给出管理员放行 AppArmor profile 的可选命令。
- **Release 产物与带宽体积**：导出两档 AIO rootfs 压缩包（约 200–450 MB/档）会增大 GitHub Release 单次构建产物与存储开销，需要控制压缩格式（`zstd`）与历史预发布清理策略。
- **上游 Selkies Bundle 稳定性与浏览器库缺口**：Selkies 新一代 44 MB Bundle 截至 2026-11-30 仍处于 `main` 预发布阶段（尚未发稳定 tag），且即便接入该 Bundle，极简裸机仍缺 `Chromix`/`Camoufox` 自身的 GTK/NSS/GBM 客户端共享库，因此轨道 B 只能优化有基础 GUI 库的非 Root 场景，不能替代轨道 A 解决极简无库裸机问题。
