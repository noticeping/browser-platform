# 浏览器引擎、指纹模板与两级网络防漏

## 一、支持引擎与六平台预编译契约

系统采用纯 Go `engines.Plugin` 接口直接驱动社区上游六平台预编译反检测内核（零自建 C++ 跨端编译机、彻底移除历史 Python 启动包装层），并在管理中心 `/nodes/<id>/engines` 提供「在线一键安装（内置上游基线 + 检查上游 GitHub Releases 更新与一键升级 + SHA-256 校验 + 自定义源/代理 + 4 阶段实时进度）/ 手动登记本地目录」双子 Tab 远控安装能力：

1. **当前基线上游预编译内核矩阵（`v3/internal/engines/catalog.go`）**：
   - **`Chromix`（`xiaozhou26/Chromix v157.0.8103.78`，Chromium 157）**：内置 `linux-{amd64,arm64}`、`darwin-{arm64,amd64}`、`windows-{amd64,arm64}` 六平台官方 `.zip` 目录与 SHA-256 基线；macOS 解包完整保留 `Chromix.app` Bundle 层级与可执行位（禁止剥离单层目录破坏 `Contents/MacOS/Chromix` 与 Frameworks 相对路径），Windows 映射 `chrome.exe`。
   - **`Camoufox`（`daijro/camoufox v159.0-beta.43`，Firefox 159）**：内置 `linux-{amd64,arm64}`、`darwin-{arm64,amd64}`、`windows-amd64` 五平台官方 `.zip` 目录与 SHA-256 基线（内置 uBlock Origin `1.75.4`、`camoufox.cfg`、`properties.json` 与 `fonts/groups.json`）；macOS 完整保留 `Camoufox.app/Contents/MacOS/camoufox`，Windows 映射 `camoufox.exe`。
2. **原生 C++ 级启动指纹、跨平台沙箱与回环控制契约（[engines.go](../v3/internal/engines/engines.go) + [native.go](../v3/internal/noderuntime/native.go)）**：
   - **`Chromix 157`**：通过命令行注入 `--fingerprint=<seed>`、`--fingerprint-audio-seed=<seed>`、`--fingerprint-gpu-backend=native`、`--fingerprint-pixel-noise=seeded`、`--fingerprint-color-scheme=light`（默认亮色）、离散硬件标量（CPU 核数、内存档位、存储配额）、`--fingerprint-platform`、`--fingerprint-locale`、`--fingerprint-timezone` 与屏幕尺寸；仅在 `TargetOS=="linux"` 时追加 `--no-sandbox` 并物化随包 `FONTCONFIG_FILE`，在 `TargetOS=="darwin"` 时注入 `--use-mock-keychain` 消除 macOS 钥匙串授权弹窗阻塞且保留 macOS Seatbelt / Windows Job 沙箱。当运行于 `direct` 原生桌面模式（且未开启「纯净人工模式 `disable_control_port`」）或 `/api/v1/sessions` 临时会话（`ControlProtocol="cdp"`）时，注入 `--remote-debugging-port=0 --remote-debugging-address=127.0.0.1` 并通过严格校验后的 `DevToolsActivePort` 建立本地回环控制（Linux `xvnc`/`selkies` 持久浏览器以及开启纯净人工模式的 macOS / Windows 原生桌面实例保持零远程调试端口）。
   - **`Camoufox 159`**：按 `2047` 字节分块注入 `CAMOU_CONFIG_1..N`（供 C++ `MaskConfig.hpp` 读取 OS 人格、区域语言、时区、硬件并发与固定视口 DPR）及强类型 JSON `CAMOU_PREFS_1..N`（供 `camoufox.cfg` 在启动阶段原子设置 SOCKS5 远程 DNS、禁 DoH `network.trr.mode=5`、`intl.locale.requested` 与 `ui.systemUsesDarkTheme=0` 清爽亮色）；仅在 `TargetOS=="linux"` 时注入 `GTK_THEME=Adwaita` 与按 `OSPersona` 生成的隔离 `FONTCONFIG_FILE`，macOS / Windows 直接使用系统原生字体渲染栈。当运行于 `direct` 原生桌面模式（且未开启「纯净人工模式 `disable_control_port`」）或 `/api/v1/sessions` 临时会话（`ControlProtocol="bidi"`）时，追加 `--remote-debugging-port=0` 并在 `CAMOU_PREFS` 设置 `remote.active-protocols: 1`，通过 `WebDriverBiDiServer.json` 建立标准 WebDriver BiDi 回环连接（完整保持 `navigator.webdriver === false` 与 C++ 级指纹伪装，且不开启 `MOZ_REMOTE_ALLOW_SYSTEM_ACCESS` 父进程特权；Linux `xvnc`/`selkies` 持久实例以及开启纯净人工模式的 macOS / Windows 原生桌面实例均不开启任何远程控制端口）。
3. **内置与自定义模板库（`v3/internal/fptemplates` + `center.db`）**：内置 12 国区域模板（语言、`Accept-Language`、IANA 时区）与 6 档显示模板（固定分辨率与 `auto@system` 动态自适应），中心支持在 `/fingerprints` 增删改自定义地区与自定义屏幕预设并组合为全局指纹模板，创建/编辑实例时即时可用。
4. **FP5 实时 JS 指纹体检、静默后台标签与跨 `os_persona` 提示（`/fingerprints/health`）**：`direct` 原生桌面实例通过 `ProtocolTarget.ProbeURLSilently` 在后台新建隐藏标签页访问本地单次探针、采集 22 项 JS / HTTP / WebGL / Canvas / WebRTC 指纹信号后立即关闭该隐藏标签（全程不切换用户当前前台标签与焦点）；Linux `xvnc`/`selkies` 实例沿用 X11/Tier 1 Unix Socket 回环探针。中心汇总跨节点引擎版本对齐、代理声明/离线 GeoIP MMDB 实测国家漂移，并在节点底层 `GOOS` 与浏览器 `os_persona` 不一致时给出清晰的非阻断风控差异提示。
5. **浏览器空闲自停、分级停机清理与资源底线保护**：支持全局默认 `start_url`、无人看屏且无活跃 AI 租约/人工接管时的空闲自动停止超时、内核磁盘缓存上限（Chromix `--disk-cache-size` / Camoufox `browser.cache.disk.capacity`，上限 `16384 MiB`）、停机自动三级保 Cookie 缓存回收（按 `cache_stop_multiplier` 兜底回收 HTTP 缓存）、胶囊封存自动跳过 `Downloads` 及停机态独立清空 `Downloads`、全局与单实例覆写的 `ProfileDiskMiB` Home 目录软告警以及节点启动前最低空闲磁盘/可用内存保护。

---

## 二、两级网络防漏隔离边界（明码标价）

| 隔离等级 | 适用运行模式 | 实现机制 | 真实安全承诺边界 |
| --- | --- | --- | --- |
| **Tier 1 · 内核级 `fail-closed`** | `docker`（Rootful Docker + 专属 `Guard+Relay`） | 独立容器网络命名空间，`Guard` 持 `CAP_NET_ADMIN` 配置 IPv4/v6 `nftables` 默认丢包，仅放行 TCP 连往专属 `Relay`；Worker 容器显式剥离 `NET_ADMIN`/`NET_RAW`、禁特权与宿主机网络 | 代理断流、配置错误或浏览器子进程尝试直连/UDP/IPv6 时 **100% 在内核网卡层丢包阻断**。 |
| **Tier 2 · 应用层代理沙箱** | 免 Root `native` / `node-aio` 单容器 / Rootless | 进程内 `127.0.0.1:<随机端口>` `localrelay` 持密转发 + 浏览器参数强制远程 DNS（`--host-resolver-rules` / `socks_remote_dns`）并约束 WebRTC 仅走代理、关闭 DoH | 保护正常浏览器流量经受管代理出站并在断流时拒连；**不承诺防御失陷进程绕过代理直连宿主机回环、局域网或公网**（UI 显式标注）。 |

---

## 三、Resin 动态代理轮次状态机（`localrelay`）

`Guard+Relay` 与进程内 `localrelay` 共用同一套 Go 代理核心：
- 支持 `DIRECT`、`SOCKS5`、`HTTP/HTTPS CONNECT` 上游代理；
- 支持 **Resin 动态粘性轮次（`account_round`）**：粘性 `account_key` 后缀拼接、按 `(browser_id, engine, round_id, account_key)` 的确定性 SHA-256 轮次 persona 种子派生；
- **切换轮次与严格租约断流**：切换轮次立即重算出口后缀并主动切断旧代理隧道；启用 `strict_lease` 时按单调时钟在租约到期 `< 1s` 内切断全部存量连接并触发本地封存。
