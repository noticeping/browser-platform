# 阶段演进路线图

## 当前已交付基线：`v3.1`（全平台解耦底座 + 免容器 Mac / Windows 原生桌面扩展）

位于独立模块 `v3/` 下，提供零历史包袱的纯 Go（`CGO_ENABLED=0`）双守护进程解耦架构（`bp-node` 与 `bp-center`，均原生交付 `linux-{amd64,arm64}`、`darwin-{arm64,amd64}`、`windows-amd64` 静态产物与在线自更新）：
- **流式加密胶囊与跨系统逻辑会话（`.bpbundle v1`）**：4 MiB 分块 AES-256-GCM、`X25519` 单向公钥槽 + `Argon2id` 主口令灾备槽、加密内层 `manifest.json`（云端零业务元数据暴露）、`os.OpenRoot` 防越界解包，以及 `session/{cookies,local_storage}.json` 逻辑登录态提取与跨 OS 干净注入（同 OS 保留 `profile/engine-data`，跨 OS 自动重置异构 `engine-data` 防止 DPAPI/Keychain 死锁并注入逻辑会话；`account_round` 严格硬隔离绝不写入基线 `session/`）；
- **全矩阵执行节点（`bp-node`）**：正交解耦运行形态（Linux `docker` Tier 1 DooD / `aio` 单容器 / `native` 含零 Root 用户态 `sysroot`，以及 macOS / Windows 免容器原生桌面）× 显示驱动（`xvnc` / 正版上游 `selkies 2.2.1` / `direct` 本机桌面弹窗）× 六平台外置预编译引擎（`Chromix v157.0.8103.78` / `Camoufox v159.0-beta.43`，macOS 完整保留 `.app` Bundle）；支持 `--detach` 免黑框后台守护、Unix 进程组与 Windows `CREATE_SUSPENDED` `JobObject` 进程树零竞态排空、点窗口 `❌` 自动封存、回环 `ProtocolTarget`（`cdpTarget` + `bidiTarget`，保持 `navigator.webdriver === false` 且 Linux `xvnc`/`selkies` 持久浏览器保持零调试端口）后台无感 MCP 与静默后台标签 FP5 探针；
- **多节点统一管理中心（`bp-center`）**：一次性节点注册与双阶段 mTLS 换证、三端宿主机内存/磁盘/引擎与可用显示驱动遥测、按节点能力联动过滤创建/编辑选项、跨 `os_persona` 非阻断风控差异提示、`direct` 实例专属 `/view/<id>/` 本机协同与轮次控制页、`/nodes/enroll` 五形态接入向导（含 macOS `launchd` Aqua `plist` 与 Windows `Interactive` 计划任务脚本下载）、`owner_epoch` 四阶段受控搬家与 `210s` 异地复活、结构化加密代理池（Resin 粘性 + 离线 GeoIP MMDB）、实时 `cred-broker.service` Vaultwarden 零明文填表、OAuth 2.0 PKCE + 全局 26 工具 `/mcp` 路由及 `/api/v1/sessions` 临时自动化会话池。

---

## 后续可选演进边界（按真实需求驱动 · 暂未排期）

- **原生桌面（macOS / Windows）本机 VNC 桥接网页看屏（`127.0.0.1:5900` → 现有 noVNC + mTLS 隧道）**：
  - 统一覆盖无屏 **Mac mini**（配合 HDMI 显卡欺骗器与自动登录）、普通 **MacBook** 及任意 **Windows 电脑**，由 `bp-node` 将本机回环 RFB/VNC 服务（macOS 系统自带屏幕共享，或 Windows 仅监听 `127.0.0.1:5900` 的轻量 TightVNC / UltraVNC）经现有 `mTLS` 反向通道、中心 2FA 鉴权与 `noVNC` 网页界面直接转发至任意设备浏览器（零公网端口、零外部远程软件，并复用右下角账号凭据 / 2FA 一键复制悬浮窗）；
  - 默认关闭、按节点显式启用（兼顾日常主力机桌面隐私），打开指定浏览器画面时按进程 PID 将对应窗口置顶，与 **「纯净人工模式（零调试端口）」** 100% 兼容，并在 UI 明确标注单宿主机单桌面单光标（同一时间仅支持单人操控前台窗口）的物理边界；对于专机专用的无屏 Mac mini，后续亦可扩展基于本机 VNC 流的纯视觉键鼠零调试端口 MCP 能力；
- **双内核指纹真实度与区分度专项（Chromix + Camoufox）**：
  - **`Chromix`（Chromium 157）一致性补齐**：保留内核原生 `--fingerprint=<seed>`、`--fingerprint-gpu-backend=native` 与种子化像素/音频噪点，按实例 `Seed` 与地区/OS 模板确定性补充 `--fingerprint-platform-version`（OS 小版本）、`--fingerprint-taskbar-height`（真实 `availHeight` 差值）、跨 OS 时的 `--fingerprint-windows-font-metrics` / `--fingerprint-font-policy`、按地区对齐的 `--fingerprint-keyboard-layout` / `--fingerprint-sapi-voices`，以及可选的代理出口联动 `--fingerprint-geolocation` / `--fingerprint-webrtc-ip`（GPU 扩展仅采纳与目标 OS/ANGLE 能力实测一致的真机参数白名单，不破坏底层一致性）；
  - **`Camoufox`（Firefox 159）真实硬件画像池**：顺应上游 `156–159` 移除 `canvas:seed` / `fonts:spacing_seed` / `audio:seed` 后转向真实设备画像注入的路线，在纯 Go `CamoufoxPlugin` 中内置按 `OSPersona + Seed` 确定性抽签且跨重启固定的真实设备画像池（`webGl:vendor/renderer/parameters/extensions/shaderPrecisionFormats`、`AudioContext:*`、`mediaDevices:*`、`cpu:arch/manufacturer`、`fonts`、`voices`），并清理历史旧版 Camoufox 遗留种子字段；
  - **FP5 实测验证闭环**：扩展 `/fingerprints/health` FP5 探针覆盖高熵 `platformVersion`、`screen.availHeight`、WebGL 显卡特征、AudioContext 与媒体外设，确保全部画像项在真实内核中可观测、跨重启一致且无矛盾破绽；
- **浏览器扩展（Extensions）集中托管与批量分发**：在管理中心维护统一扩展仓库（上传 `.crx`/`.xpi` 或解包目录并做哈希校验），支持按浏览器或标签一键启用/同步常用扩展（钱包、翻译、业务插件等），避免逐实例手工维护并防止 `.bpbundle` 胶囊体量膨胀；
- **轻量多成员协作（RBAC + 标签隔离）**：在单管理员基础上扩展「管理员 + 运营成员」角色模型，复用标签作用域控制成员可见与看屏/使用范围，禁止普通成员导出 `.bpbundle`、删除实例或读取代理明文，并在操作记录与审计日志中精确归因到具体操作人；
- **Windows App-Bound Encryption (`v20`) 离线兜底演进**：当前受控停机与 MCP 动作镜像已通过回环 CDP 完整捕获全部明文 Cookie，用户直接点窗口 `❌` 关闭时仅同用户经典 `v10` DPAPI 记录可离线解密；后续若上游 `Chromix` 引入免系统特权的可移植密钥开关，可在不引入提权服务的前提下补齐关窗瞬间的 `v20` 离线提取；
- **独立权威 DNS 进程拆分**：`v3/internal/nodedns` 已通过正交 `Provider` / `Publisher` 接口与 `bp-center` 解耦，多中心集群场景下可零返工拆分为独立权威 DNS 守护进程；
- **跨平台桌面系统沙箱纵深加固**：在保持免 root / 免管理员安装体验的前提下，评估可选接入 macOS Seatbelt 自定义网络规则或 Windows Filtering Platform 用户态辅助策略以逼近 Tier 1 网络防漏边界。
