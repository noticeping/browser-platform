# Agent Note: Debian/Ubuntu 零 Root 纯用户态 `sysroot` 节点运行时

Status: implemented

## Problem

在无 `root`/`sudo`、无 Docker/Podman、且宿主机未预装 X11/GTK/桌面共享库的极简 Debian/Ubuntu 裸机上，原生运行 `bp-node` 与 `Chromix`/`Camoufox` 存在四处具体阻塞（另见被替代提案 [2026-11-30-nonroot-bare-host-runtime.md](../../rejected/architecture/2026-11-30-nonroot-bare-host-runtime.md)）：

1. Debian/Ubuntu 预编译的 `Xtigervnc` 与 `Xvfb` 编译期硬编码 `/usr/bin/xkbcomp` 与 `/usr/share/X11/xkb`，且在默认启用 `kernel.apparmor_restrict_unprivileged_userns=1` 的 Ubuntu 24.04 或 `--cap-drop=ALL` 环境下无法使用 `unshare -rm` 建用户命名空间 bind-mount；
2. 上游 `selkies 2.2.1` `.deb` 的 `/opt/selkies/bin/selkies` 脚本首行写死 `#!/opt/selkies/bin/python3` 且 venv 软链指向 `/usr/bin/python3`，PulseAudio 默认按 `/usr/lib/pulse-*/modules` 查找模块；
3. 极简裸机缺少 `/usr/share/zoneinfo`（导致 Go `time.LoadLocation` 校验指纹时区失败）、缺少 `/etc/ssl/certs/ca-certificates.crt`，且无权创建 `/tmp/.X11-unix` 磁盘目录（X Server 退回 Linux 抽象套接字 `@/tmp/.X11-unix/X<N>`）；
4. 常规 `apt-get` 默认写 `/var/lib/apt`、触发 `/etc/apt/apt.conf.d/docker-clean` 等 root hook，且 Ubuntu 24.04 / Debian 13 引入了 `t64` 库包名迁移（如 `libasound2t64`、`libgtk-3-0t64`）。

## Decision

采用**纯用户态 `sysroot` + 精准单进程 `proot` 包装**落地零 Root 裸机节点安装（`scripts/install-node.sh --user`，完整支持 `--display xvnc|selkies|both`），浏览器进程与 Selkies 视频编码器 100% 原生直跑、零 `ptrace` 开销：

1. **零 Root `sysroot` 构建（`scripts/install-node.sh --user`）**：
   - 将 `apt-get` 的 `Dir::State::lists`、`Dir::Cache::archives`、`Dir::Etc::parts`（空目录屏蔽系统 hook）、`Dir::Log` 与 `APT::Sandbox::User=$(id -un)` 全部重定向至用户临时目录，并**只读复用宿主机 `/var/lib/dpkg/status`**；配合 `dpkg-deb -x` 跳过 `libc6_*`/`libc-bin_*`，避免解包冲突的 `glibc`/`ld-linux`；
   - 自动通过 `apt-cache show "${pkg}t64"` 探测 Debian 12 与 Debian 13/Ubuntu 24.04 包名差异（root 与 `--user` 模式共用），解包后自动合并 `mozilla/*.crt` 生成 `$SYSROOT/etc/ssl/certs/ca-certificates.crt` 并裁剪 `doc`/`man`/`info`。
2. **最小范围硬编码化解（浏览器与 Selkies 零 `proot`）**：
   - 仅对 `Xvnc`（`Xtigervnc`）与 `Xvfb` 两个包装脚本使用用户态 `proot -b "$SYSROOT/usr/bin/xkbcomp:/usr/bin/xkbcomp" -b "$SYSROOT/usr/share/X11/xkb:/usr/share/X11/xkb"`，并在安装期用 `proot -b /bin/true:/bp-proot-check /bin/true` 前置探针快速识别禁用 `ptrace` 的环境；
   - 包装脚本注册 `TERM`/`INT` 信号 `trap`，退出前先终止 `/proc/$PID/task/$PID/children` 再停止 `proot` 并 `wait`，避免 `proot` 退出孤立 `Xtigervnc`/`Xvfb` 持续持有 `bp-node` `displayLog` 管道写端导致优雅停机超时；
   - `selkies` 包装脚本仅在自身进程内设置 `PYTHONHOME`/`PYTHONPATH` 并直接用 `$SYSROOT/usr/bin/python3` 调用 `selkies.__main__.main()`（不污染宿主或浏览器 Python 环境）；`pulseaudio` 包装脚本传入 `--dl-search-path` 并将模块目录纳入 `LD_LIBRARY_PATH`；
   - 统一生成 `$BP_ROOT/env.sh` 与 `$BP_ROOT/bin/bp-node-user` 启动器（供 `nohup` 与 `systemd --user` 复用，且不破坏 `bp-node` 原地在线自更新）。
3. **Go 运行时 3 处最小补强**：
   - `v3/cmd/bp-node/main.go` 引入 `_ "time/tzdata"`，彻底消除裸机缺 `/usr/share/zoneinfo` 时的时区校验失败；
   - `v3/internal/noderuntime/native.go` 在 Linux 下解析 `/proc/net/unix` 跳过已被占用的抽象 X11 套接字 `@/tmp/.X11-unix/X<N>`，并在 `appendSystemCJKFonts` 中纳入 `$BP_SYSROOT/usr/share/fonts/{opentype,truetype}/noto`；
   - `v3/cmd/bp-selkies/main.go` 的 X11 就绪探测同时检查 `/tmp/.X11-unix/X<N>` 与 Linux 抽象套接字 `@/tmp/.X11-unix/X<N>`。

## Alternatives considered

- **通过非特权 UserNS（`unshare -rm` / `pivot_root`）挂载 CI 导出的 AIO Rootfs（见原提案 [2026-11-30-nonroot-bare-host-runtime.md](../../rejected/architecture/2026-11-30-nonroot-bare-host-runtime.md)）**：最强理由是零 `ptrace` 依赖且可跨 Alpine/RHEL 发行版统一交付；但在 Ubuntu 24.04+ 默认开启 `kernel.apparmor_restrict_unprivileged_userns=1` 与受限容器（`--cap-drop=ALL`）中直接不可用，且每次 Release 需额外构建并托管数百 MB 的多架构 rootfs 压缩包。
- **使用 `PRoot` 包裹整个 `bp-node` 与浏览器进程树**：最强理由是所有绝对路径一次性透明重定位、无需分别配置 `LD_LIBRARY_PATH`/包装脚本；但 `ptrace` 拦截浏览器多进程沙箱与高清视频帧编码会带来显著 CPU 损耗与稳定性风险，因此严格收窄至仅包裹 `Xvnc`/`Xvfb`。
- **支持 Alpine（`musl`）或 RHEL 零 Root `sysroot`**：最强理由是覆盖所有 Linux 发行版；但上游 `Chromix`/`Camoufox`/`Selkies 2.2.1` 均为 `glibc` 二进制（ELF 解释器写死 `/lib64/ld-linux-*`），在无 root 无法写 `/lib64` 的 `musl` 系统上子进程 `fork/exec` 会直接失败，而 RHEL 缺乏官方 Selkies `.deb` 且需维护第二套包名矩阵，因此明确收窄 `--user` 仅支持 Debian/Ubuntu，其余发行版沿用 AIO 单容器（Docker / Rootless Podman）。
- **继续要求管理员预装宿主机 X11/GTK 共享库**：最强理由是零脚本复杂度；但无法满足用户仅拥有普通账号的裸 Debian/Ubuntu VPS 场景。现状路径仍完全兼容——若宿主机已由管理员预装依赖，普通用户可跳过 `install-node.sh --user` 直接启动 `bp-node`。

## Consequences

- **能力提升**：在完全无 `root`/`sudo`、无 Docker、无预装 X11/GTK、甚至 `--cap-drop=ALL --security-opt=no-new-privileges` 的 Debian 12/13 与 Ubuntu 24.04 裸机上，单条 `install-node.sh --user` 即可收敛部署完整 `xvnc` 与 `selkies` 节点，卸载只需删除 `$BP_ROOT` 目录；
- **资源与适用边界**：`sysroot` 磁盘占用约 0.8–1.2 GB（单 `xvnc` 约 800 MB，`xvnc` + `selkies` 双栈约 1.2 GB，已裁剪 `doc/man/info`）；依赖宿主机具备 `apt-get`/`dpkg-deb`、可读 `/var/lib/dpkg/status` 及内核未禁用 `ptrace`；
- **维护面可控**：无自建 C/C++ 编译链、无额外 GitHub Release rootfs 产物，Go 侧仅增加约 90 行扁平代码及对应真实抽象套接字单测。
