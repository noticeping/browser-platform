# Agent Note: v3.1 免容器 Mac / Windows 原生桌面运行时与逻辑会话同步

Status: implemented

## Problem

在 [v3.0 胶囊核心与彻底解耦架构](./2026-11-28-v3-decoupled-architecture.md) 交付纯 Linux 生产底座后，个人与团队在 macOS / Windows 桌面端免 Docker 原生直跑 `bp-node` 与 `bp-center` 面临四项具体技术约束：

1. **进程树与系统文件锁竞态**：Chromium 与 Firefox 均为多进程架构；在 Windows 上杀死或关闭顶层浏览器进程后，渲染/网络子进程若尚未退出仍会独占持有 `Cookies` / `Local Storage` SQLite 文件句柄，直接触发 `.bpbundle` 封存或删除目录会报错 `ERROR_SHARING_VIOLATION`，且解压 `.zip` 产生的 `FILE_ATTRIBUTE_READONLY` 文件会导致 `os.RemoveAll` 失败。
2. **后台 MCP 与真机键鼠抢占冲突**：Linux 容器内 `xvnc`/`selkies` 拥有独立虚拟 X11 屏幕，X11 注入不会影响宿主机；但在用户正在使用的 macOS / Windows 真机桌面上调用系统级键鼠 API（CGEvent / SendInput）会直接抢占物理光标焦点，最小化窗口亦无法完成 X11 截屏，而开启不恰当的远程控制开关又可能把 `navigator.webdriver` 翻转为 `true` 或扩大浏览器父进程特权面。
3. **跨操作系统底层目录与密钥链死锁**：Windows Chromium 使用当前登录用户 DPAPI（及新版 App-Bound `v20`）加密 `Cookies`，macOS 默认访问系统 Keychain，Linux 使用 `peanuts`/明文；将某一系统的原始 `profile/engine-data` 原封不动解包到另一系统启动会导致 Cookie 无法解密、GPU 缓存与字体路径失配，同时 `account_round` 轮转模式的临时账号会话一旦混入 `session/` 槽就会污染基线胶囊。
4. **跨端构建、自更新与桌面守护边界**：macOS `.app` Bundle 若被安装器剥离顶层目录会破坏 `Contents/MacOS` 与 Frameworks 相对签名结构；Windows 无法覆盖正在运行的 `.exe`，且若将节点注册为无交互桌面的 Session 0 系统服务会导致原生窗口与 GPU/DPAPI 失效。

## Decision

在 `v3.0` 预留的 6 处正交接缝上，以纯 Go（`CGO_ENABLED=0`）落地免自建 C++ 编译机的 `v3.1` 全平台原生桌面扩展（协同 [临时自动化会话与回环控制底座](./2026-12-02-v3-ephemeral-session-runtime.md) 及 [全平台版本遥测与在线自更新](../feature/2026-11-30-versioning-and-online-self-update.md)）：

1. **三端遥测、Windows NTFS ACL 与全平台自更新（`v3/internal/osutil` + `v3/internal/selfupdate` + `v3/internal/engines`）**：
   - `bp-node` 与 `bp-center` 同步提供 `linux-{amd64,arm64}`、`darwin-{arm64,amd64}`、`windows-amd64` 十个发布产物，均支持 `--detach` 后台守护启动（父进程在 `Process.Release()` 前保存真实子进程 PID 并输出 `<dir>/daemon.log` 路径）；
   - `osutil` 补齐 macOS（`sysctl` + `vm_stat` + `ps` + `statfs` 本地盘校验）与 Windows（`GlobalMemoryStatusEx` + `GetDiskFreeSpaceExW` + `K32GetProcessMemoryInfo` + `GetDriveTypeW` 拦截网络映射盘），对 Windows `--dir` 自动施加当前登录用户 `SID` 专属 NTFS DACL（`PROTECTED_DACL_SECURITY_INFORMATION` 阻断继承），并在清理引擎或目录前递归剥离只读属性；
   - `engines` 内置 `Chromix v157.0.8103.78` 六平台与 `Camoufox v159.0-beta.43` 五平台 SHA-256 目录；`extractZip` 遇到顶层 `*.app/` Bundle 时完整保留目录层级与可执行权限；`Chromix` 在 `TargetOS=="darwin"` 注入 `--use-mock-keychain` 消除钥匙串弹窗阻塞，仅在 `TargetOS=="linux"` 追加 `--no-sandbox` 与 `FONTCONFIG_FILE`；
   - `selfupdate` 按目标平台校验 ELF / Mach-O / PE 魔数，Windows 采用“运行中 `.exe` 重命名为 `.old` → 新 `.exe` 原子落位 → 关闭监听与 SQLite 锁后脱离拉起新进程退出”完成在线升级。
2. **`DirectDriver` 本机弹窗与进程树零竞态排空（`v3/internal/noderuntime`）**：
   - macOS 与 Windows 原生节点默认启用 `DirectDriver`（Linux 可设 `BP_DIRECT_DISPLAY=1`），在已登录桌面直接弹出浏览器窗口，运行期间自动豁免“无人看屏空闲自停”；启动前 `cleanStaleProfileLocks` 一并清理残留 `DevToolsActivePort` 与 `WebDriverBiDiServer.json`；
   - Unix 采用独立进程组（`Setpgid`）排空；Windows 采用 `CREATE_SUSPENDED` 原子创建浏览器进程、先 `AssignProcessToJobObject`（配置 `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`）再 `ResumeThread`，停机先投递 `WM_CLOSE`（包级固定回调免耗尽 Go Windows 2000 槽位上限）并轮询 `QueryInformationJobObject` 确认 `ActiveProcesses == 0` 后再进入 `.bpbundle` 封存（超时由 `TerminateJobObject` 兜底）；受管进程统一设置有限 `Cmd.WaitDelay` 防止继承日志管道的子进程阻塞 `Wait()`，用户直接点击窗口 `❌` 关闭时由 `WaitExit()` 自动走完整排空与封存流水线。
3. **严格限域的回环 `ProtocolTarget` 与静默后台标签 FP5（`v3/internal/noderuntime/protocol_target.go` + `v3/internal/nodeweb`）**：
   - **零端口红线**：仅在 `direct` 原生桌面模式与 `/api/v1/sessions` 临时会话下开启 `127.0.0.1:0` 回环控制端点（`Chromix -> cdp` 经 `DevToolsActivePort`，`Camoufox -> bidi` 经 `WebDriverBiDiServer.json`）；**Linux `xvnc`/`selkies` 持久浏览器保持零远程调试端口**；
   - `ProtocolTarget` 按动作建立短连接（BiDi 显式执行 `session.new` 并在关闭前发送 `session.end` 释放单会话槽位，不注入 `MOZ_REMOTE_ALLOW_SYSTEM_ACCESS` 父进程特权，两内核均保持 `navigator.webdriver === false`），在后台无感执行截图、点击、键入、滚动、导航与 `fill_credential` 焦点输入，不抢占宿主机物理键鼠，且拒绝访问宿主机系统剪贴板；
   - `ProbeURLSilently` 通过隐藏后台标签页采集 FP5 实时指纹并在同一协议会话内关闭该隐藏标签，不切换用户当前前台页面。
4. **双轨 `session/` 提取、`account_round` 硬隔离与跨 OS 干净注入（`v3/internal/noderuntime/logical_session.go`）**：
   - 仅 `persistent` 模式执行会话提取：① 受控停机与 MCP 动作后经 `ProtocolTarget.ExportLogicalSession` 在浏览器退出前捕获全量明文 Cookie（含 `HttpOnly`、CHIPS `PartitionKey`）与已打开 HTTP(S) 标签页 `localStorage`，封存完毕立即 `clear()` 清零内存；② 用户直接点 `❌` 关窗或零端口停机时，在进程树排空后只读解析 SQLite 兜底提取 `cookies.json`（`Camoufox` 读 `cookies.sqlite`；`Chromix` 兼容 `Default/Cookies` 与 `Default/Network/Cookies`、`meta.version >= 24` 的 32 字节 `SHA256(host_key)` 前缀剥离、Linux `peanuts`、macOS `--use-mock-keychain` 及 Windows 当前用户 `CryptUnprotectData` `v10`，遇不可离线解开的 `v20` 条目仅脱敏计数跳过）；
   - **`account_round` 零污染硬隔离**：无论 `baselineSeq == 0` 初始建基线还是后续轮次，只要 `entry.roundProfileDir != ""` 或策略 `SessionMode == "account_round"`，一律禁止导出、禁止缓存并清空 `pending_session:<browserID>`，确保基线 `.bpbundle` 永远不含轮次登录态；
   - 四处解包/重封入口（`restoreProfile`、`RestoreNamedSnapshot`、`centerActivateCapsule`、`SealImportedLocalCapsule`）统一接入 `PrepareOpenedCapsule`：同 OS（`OriginPlatform == hostOS`）原样保留 `engine-data`；跨 OS（`OriginPlatform != hostOS`）清空异构 `engine-data` 并将 `SessionFiles` 加密暂存于 `node.db`（`ephemeral_cache` 与快照回滚重封时原样透传 `SessionFiles` 防丢失），下次启动自动通过协议或干净 SQLite 注入后即刻销毁暂存记录。
5. **控制台克制协同页、跨 `os_persona` 提示与五形态向导（`v3/internal/center` + `v3/internal/uikit`）**：
   - 对比节点 `GOOS` 与实例 `os_persona`，不一致时在新建、编辑、详情、搬家/灾备及 `/fingerprints/health` 给出清晰的非阻断风控差异提示（不将健康实例误判为红色高危）；
   - `direct` 实例在 `/view/<id>/` 直接由中心渲染轻量的本机桌面状态与人机协同/轮次控制页，凭据复制继续引导至 `/browsers/<id>?tab=accounts`，零新增凭据或剪贴板暴露面；
   - `/nodes/enroll` 新增 macOS（`--detach` + `LimitLoadToSessionType=Aqua` 的 `io.bp.node.plist` 下载）与 Windows（PowerShell `--detach` + `LogonType Interactive` 登录计划任务脚本下载，显式警示禁用 Session 0 服务）向导。

## Alternatives considered

- **在 Linux `xvnc`/`selkies` 持久浏览器上也统一开启 `127.0.0.1:0` CDP / BiDi 调试端口以合并两套 `AutomationTarget`**：最强理由是节点内可删除 X11 `AutomationTarget` 分支，所有环境共用单一协议栈；但在多实例持久养号 Linux 节点上常驻调试端口会增加同用户命名空间本地探测面，且 X11 视觉键鼠在虚拟屏幕内天然不留任何协议级自动化痕迹，因此保留双实现并严守 Linux 持久浏览器零调试端口。
- **为 `Camoufox` 注入 `MOZ_REMOTE_ALLOW_SYSTEM_ACCESS=1` 以绕过初始 `about:home` 页面脚本限制**：最强理由是在未导航的内置特权页上也可直接跑 `script.evaluate`；但该环境变量会向 BiDi 会话开放 Firefox 父进程 Chrome 特权上下文，扩大协议暴露面。直接在 `bidiSession.stabilityState` 识别非 `about:blank` 的 `about:*` 内置页即可在不开启任何系统特权的前提下 100% 通过真实 `Camoufox 159` 门禁。
- **在 Windows 上引入提权系统服务或注入浏览器进程内存以强解 Chrome `v20` App-Bound Cookie**：最强理由是用户直接点 `❌` 关窗时也能 100% 离线解出 `v20` 加密条目；但需要管理员权限安装常驻 SYSTEM 服务并执行跨进程注入，严重违背免管理员单目录收敛原则且易触发终端杀软拦截。采用“受控停机与 MCP 动作前经回环 CDP 实时导出明文内存镜像 + 关窗离线尝试 `v10` DPAPI 并优雅跳过 `v20`”在不引入特权组件的前提下覆盖绝大多数真实工作流。
- **跨 OS 迁移时原样保留 `profile/engine-data` 并仅覆盖 `Cookies` 表**：最强理由是能保留部分 IndexedDB 或扩展缓存；但跨 OS 的 GPU Shader 缓存、路径分隔符与加密密钥槽（`Local State` `os_crypt`）会导致新系统启动崩溃或整库作废，因此仅同 OS 保留 `engine-data`，跨 OS 统一重置干净 `engine-data` 再注入逻辑 `session/`。
- **为 macOS / Windows `bp-node` 增加系统托盘 GUI（CGO / WebView）**：最强理由是桌面用户可见状态栏图标；但会引入 CGO 与平台 GUI 库依赖、破坏纯静态跨端构建与无头服务器统一性，采用纯 CLI `--detach` + 中心控制台统一观测最精简稳健。

## Consequences

- **收益**：
  - 个人与团队可在 macOS（Apple Silicon / Intel）与 Windows（`amd64`）上免安装 Docker 直接运行 `bp-node`（或单机同时运行 `bp-center` + `bp-node`），真实桌面弹窗、后台无感 MCP、静默 FP5、关窗自动封存与跨端自更新开箱即用；
  - `.bpbundle` 胶囊可在 Linux 容器节点与 macOS / Windows 原生桌面节点之间双向受控搬家或盲恢复，同 OS 完整保留底层目录，跨 OS 自动干净重建并还原 Cookie 与已记录同源 `localStorage`，且 `account_round` 基线胶囊保持 100% 零会话污染。
- **代价与运维边界**：
  - macOS 与 Windows 原生 `direct` 模式属于 Tier 2 应用层代理沙箱（无 Linux Rootful Docker 独立网络命名空间与 `nftables`），强防漏场景仍应选用 Linux Tier 1 `docker` 节点；
  - Windows 节点必须运行在已登录交互式桌面用户会话（`--detach` 或 `LogonType Interactive` 计划任务），不支持无桌面的 Session 0 系统服务；
  - 跨 OS 迁移在重置 `engine-data` 后仅迁移逻辑 Cookie 与导出时打开标签页的同源 `localStorage`（不含 IndexedDB、Service Worker 与未打开站点 `localStorage`），且 Windows 用户若不经中心停机直接点 `❌` 关窗，可能因 `v20` App-Bound 加密跳过部分未在 MCP 动作中镜像的 Cookie。
- **验证证据**：
  - 全量门禁：`./scripts/ci-check.sh`（含 `linux`/`darwin`/`windows` 三端 `go vet`、22 个 Go 包单测、零 `else`/零 `any` 与 10 个跨平台静态发布产物编译）及 `npm run verify-notes` 全部通过；
  - 真实双内核单元测试：对本机预编译 `Chromix v157.0.8103.78` 与 `Camoufox v159.0-beta.43` 实测通过 `TestProtocolTargetRealDualKernel`（`navigator.webdriver === false`、DOM 交互、PNG 截图、静默后台标签 FP5 零切页、`close` 退出）与 `TestInstalledEnginesLogicalSessionFlows`（受控停机协议导出、跨 `OriginPlatform` 重置异构目录并还原 `HttpOnly` Cookie + `localStorage`、关窗离线 SQLite 解密提取及零端口 `xvnc` 干净 SQLite 注入）；
  - 隔离多进程真实二进制 E2E：在独立 `/tmp` 目录编译真实 `bp-center` 与 `bp-node`，验证 `--detach` 真实 PID 守护启动、`--listen=""` 纯出站 `mTLS` 注册、`Chromix` + `Camoufox` `direct` 启动、`webdriver === false`、`/mcp` 截图、静默 FP5、`/view/<id>/` 本机协同控制页与跨 `os_persona` 提示、`account_round` 收轮封存及原生关窗自动封存闭环，退出后进程与临时目录零残留。
