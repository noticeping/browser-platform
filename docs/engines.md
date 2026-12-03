# 浏览器引擎、指纹模板与两级网络防漏

## 一、支持引擎与最新预编译契约（`v3.0`）

`v3.0` 采用纯 Go `engines.Plugin` 接口直接驱动社区上游预编译反检测内核（彻底移除历史 Python 启动包装层），并在管理中心 `/nodes/<id>/engines` 提供「在线一键安装（内置上游基线 + 检查上游 GitHub Releases 更新与一键升级 + SHA-256 校验 + 自定义源/代理 + 4 阶段实时进度）/ 手动登记本地目录」双子 Tab 远控安装能力：

1. **当前基线上游预编译内核版本**：
   - **`Chromix`（`xiaozhou26/Chromix v157.0.8103.78`，Chromium 157）**：上游预编译 `.zip` 解压至 `<dir>/engines/chromix/`（含 `chrome` 与随包 `fonts/fonts.conf.template`），同步提供 Linux / macOS / Windows（`x64` + `arm64`）六平台包。
   - **`Camoufox`（`daijro/camoufox v159.0-beta.43`，Firefox 159）**：上游预编译 `.zip` 解压至 `<dir>/engines/camoufox/`（含 `camoufox`、`camoufox.cfg`、`properties.json` 与按 OS 去重分组的 `fonts/groups.json`），内置 uBlock Origin `1.75.4`，同样提供全平台预编译包。
2. **原生 C++ 级启动指纹与外观契约（[engines.go](../v3/internal/engines/engines.go) + [native.go](../v3/internal/noderuntime/native.go)）**：
   - **`Chromix 157`**：通过命令行注入 `--fingerprint=<seed>`、`--fingerprint-audio-seed=<seed>`、`--fingerprint-gpu-backend=native`、`--fingerprint-pixel-noise=seeded`、`--fingerprint-color-scheme=light`（默认亮色）、离散硬件标量（CPU 核数、内存档位、存储配额）、`--fingerprint-platform`、`--fingerprint-locale`、`--fingerprint-timezone` 与屏幕尺寸；启动前在实例运行时目录自动物化随包 `FONTCONFIG_FILE`。当临时自动化会话传入 `LaunchInput.Headless=true` 与 `ControlProtocol="cdp"` 时，额外注入 `--headless=new --disable-gpu` 及 `--remote-debugging-port=0 --remote-debugging-address=127.0.0.1` 并通过严格校验后的 `DevToolsActivePort` 建立回环控制通道（持久浏览器默认不开启任何远程调试端口）。
   - **`Camoufox 159`**：按 `2047` 字节分块注入 `CAMOU_CONFIG_1..N`（供 C++ `MaskConfig.hpp` 读取 OS 人格、区域语言、时区、硬件并发与固定视口 DPR）及强类型 JSON `CAMOU_PREFS_1..N`（供 `camoufox.cfg` 在启动阶段原子设置 SOCKS5 远程 DNS、禁 DoH `network.trr.mode=5`、`intl.locale.requested` 与 `ui.systemUsesDarkTheme=0` 清爽亮色，配合 `GTK_THEME=Adwaita` 消除旧版黑夜皮肤 1px 高度差）；启动前按 `OSPersona` 解析 `fonts/groups.json`（`lin` / `mac` / `win` 专属字体组目录）生成隔离 `FONTCONFIG_FILE`，防止跨系统字体回退泄露。当临时自动化会话传入 `LaunchInput.Headless=true` 与 `ControlProtocol="bidi"` 时，追加 `--headless`、`--remote-debugging-port=0` 并在 `CAMOU_PREFS` 中设置 `remote.active-protocols: 1`，由浏览器原子写出 `WebDriverBiDiServer.json` 供回环与容器桥接建立 WebDriver BiDi 通道（同时完整保留 `navigator.webdriver === false` 与 C++ 级指纹伪装，持久 Camoufox 实例仍不开启任何远程控制端口）；`Camoufox` 显式拒绝不匹配的 `ControlProtocol="cdp"` 请求。
3. **内置与自定义模板库（`v3/internal/fptemplates` + `center.db`）**：内置 12 国区域模板（语言、`Accept-Language`、IANA 时区）与 6 档显示模板（固定分辨率与 `auto@system` 动态自适应），中心支持在 `/fingerprints` 增删改自定义地区与自定义屏幕预设并组合为全局指纹模板，创建/编辑实例时即时可用。
4. **FP5 实时 JS 指纹体检与集群健康总览（`/fingerprints/health`）**：节点通过本地临时回环探针（自动开启新标签页采集后立即关闭；Tier 2 由 `localrelay` 仅放行当前单次探针回环端口，Tier 1 Docker DooD 通过 `bp-worker` 自动化 Unix Socket 启动短命本地 TCP 桥并由 `bp-relay` 按单次 `fp5-probe.addr` 将回环连接路由至私有 Unix Socket，兼容 Chromix 与 Camoufox 且零外网暴露）采集 22 项浏览器 JS / HTTP / WebGL / Canvas / WebRTC 运行时指纹信号并与冻结配置逐项比对；中心汇总跨节点引擎版本对齐状态、代理声明/离线 GeoIP MMDB 实测国家与地区时区漂移告警，支持单实例与批量一键体检。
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
